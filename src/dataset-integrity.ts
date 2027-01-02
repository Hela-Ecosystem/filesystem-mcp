import { createHash } from 'crypto';
import { constants, promises as fs } from 'fs';
import { extname } from 'path';
import { ZodError } from 'zod';
import { assertContained, PolicyDeniedError, type WorkspacePolicy } from './policy.js';
import type { VerifyDatasetIntegrityArgs } from './types.js';

export const VERIFY_DATASET_TOOL = 'verify_dataset_integrity';
export const MAX_DATASET_BYTES = 64 * 1024 * 1024;
export const MAX_DATASET_RECORDS = 1_000_000;
export const MAX_PAYLOAD_FIELDS = 128;
export const MAX_FIELD_NAME_LENGTH = 256;
export const MAX_DATASET_NESTING = 128;
export const MAX_LENGTH_BUCKETS = 1_000_000;
export const MAX_FAILURE_DETAILS = 128;
const SAMPLE_SIZE = 5;

export interface DatasetLimits {
  bytes: number;
  records: number;
  fields: number;
  nesting: number;
  lengthBuckets: number;
}

const DEFAULT_LIMITS: DatasetLimits = {
  bytes: MAX_DATASET_BYTES,
  records: MAX_DATASET_RECORDS,
  fields: MAX_PAYLOAD_FIELDS,
  nesting: MAX_DATASET_NESTING,
  lengthBuckets: MAX_LENGTH_BUCKETS,
};

export type DatasetFormat = 'json' | 'jsonl' | 'csv' | 'tsv' | 'fasta';
export type FileRole = 'source' | 'target';
export type DatasetRecord = Record<string, unknown>;

export interface LengthMetrics {
  min: number | null;
  median: number | null;
  total: number;
}

export interface FieldMetrics {
  missingCount: number;
  nullCount: number;
  emptyCount: number;
  invalidTypeCount: number;
  presentCount: number;
  chars: LengthMetrics;
  bytes: LengthMetrics;
}

export interface DatasetSample {
  recordIndex: number;
  recordSha256: string;
  payloadSha256: string;
}

export interface DatasetMetrics {
  path: string;
  format: DatasetFormat;
  fileBytes: number;
  sha256: string;
  recordCount: number;
  blankLinesSkipped: number;
  payloadFields: string[];
  payload: { chars: LengthMetrics; bytes: LengthMetrics };
  fields: Record<string, FieldMetrics>;
  samples: DatasetSample[];
}

export interface FieldRatios {
  byteRatio: number | null;
  charRatio: number | null;
  normalizedByteRatio: number | null;
  normalizedCharRatio: number | null;
}

export interface DatasetComparison {
  rowDelta: number;
  absoluteRowDelta: number;
  payloadByteRatio: number | null;
  payloadCharRatio: number | null;
  normalizedPayloadByteRatio: number | null;
  normalizedPayloadCharRatio: number | null;
  fields: Record<string, FieldRatios>;
  sampleAlignment: 'ordinal' | 'independent';
  matchingSamplePayloads: number | null;
}

export interface IntegrityCheck {
  name: string;
  passed: boolean;
  code: string;
  field?: string;
  fileRole?: FileRole;
  expected: string | number | boolean | null;
  actual: string | number | boolean | null;
}

export interface IntegrityFailure {
  code: string;
  message: string;
  field?: string;
  fileRole?: FileRole;
  recordIndex?: number;
  line?: number;
}

export interface DatasetIntegrityReport {
  tool: typeof VERIFY_DATASET_TOOL;
  schemaVersion: 1;
  status: 'ok' | 'failed';
  success: boolean;
  ok: boolean;
  message: string;
  error?: string;
  errorCode?: string;
  options: { requiredFields: string[] | null; minPayloadRatio: number; allowRowDelta: boolean | number } | null;
  source: DatasetMetrics | null;
  target: DatasetMetrics | null;
  comparison: DatasetComparison | null;
  checks: IntegrityCheck[];
  failures: IntegrityFailure[];
  failuresOmitted?: number;
  warnings: string[];
}

interface ErrorLocation {
  fileRole?: FileRole;
  field?: string;
  recordIndex?: number;
  line?: number;
}

/** Messages name positions and limits only; dataset content never appears in them. */
export class DatasetIntegrityError extends Error {
  constructor(readonly code: string, message: string, readonly location: ErrorLocation = {}) {
    super(message);
    this.name = 'DatasetIntegrityError';
  }
}

const limitExceeded = (what: string, limit: number, location?: ErrorLocation) =>
  new DatasetIntegrityError('RESOURCE_LIMIT_EXCEEDED', `${what} exceeds the limit of ${limit}`, location);

const FORMATS: Record<string, DatasetFormat> = {
  '.json': 'json',
  '.jsonl': 'jsonl',
  '.ndjson': 'jsonl',
  '.csv': 'csv',
  '.tsv': 'tsv',
  '.fa': 'fasta',
  '.fasta': 'fasta',
  '.faa': 'fasta',
  '.fna': 'fasta',
};

export function inferDatasetFormat(path: string): DatasetFormat {
  const format = FORMATS[extname(path).toLowerCase()];
  if (!format) {
    throw new DatasetIntegrityError('UNSUPPORTED_FORMAT', `Unsupported dataset suffix; use one of ${Object.keys(FORMATS).join(', ')} (uncompressed)`);
  }
  return format;
}

/* ── reading ───────────────────────────────────────────────────────────── */

export interface DatasetSnapshot {
  buffer: Buffer;
  identity: string;
}

const READ_ERRORS: Record<string, [code: string, message: string]> = {
  ENOENT: ['FILE_NOT_FOUND', 'File does not exist'],
  ENOTDIR: ['FILE_NOT_FOUND', 'File does not exist'],
  EACCES: ['ACCESS_DENIED', 'File is not readable'],
  EPERM: ['ACCESS_DENIED', 'File is not readable'],
  ELOOP: ['FILE_CHANGED_DURING_READ', 'File was replaced by a symbolic link while it was being opened'],
};

function readError(error: unknown): unknown {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  if (error instanceof DatasetIntegrityError || error instanceof PolicyDeniedError || typeof code !== 'string') return error;
  const [stable, message] = READ_ERRORS[code] ?? ['READ_ERROR', `File could not be read (${code})`];
  return new DatasetIntegrityError(stable, message);
}

type FileStats = Awaited<ReturnType<typeof statBig>>;
const statBig = (path: string) => fs.lstat(path, { bigint: true });
const identityOf = (stats: FileStats) => `${stats.dev}:${stats.ino}`;
const versionOf = (stats: FileStats) => `${identityOf(stats)}:${stats.size}:${stats.mtimeNs}:${stats.ctimeNs}`;

/**
 * Reads one stable version of a regular file. Changes seen around the read fail it; a hostile parent-directory race
 * is not fully closed, because Node offers no openat2-style resolution.
 */
export async function readDatasetSnapshot(path: string, policy: WorkspacePolicy, maxBytes = MAX_DATASET_BYTES): Promise<DatasetSnapshot> {
  const changed = () => new DatasetIntegrityError('FILE_CHANGED_DURING_READ', 'File changed while it was being read');
  try {
    const resolved = await assertContained(policy, path);
    const before = await statBig(resolved);
    if (!before.isFile()) throw new DatasetIntegrityError('NOT_A_REGULAR_FILE', 'Path is not a regular file');
    const handle = await fs.open(resolved, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    try {
      const opened = await handle.stat({ bigint: true });
      if (!opened.isFile() || versionOf(opened) !== versionOf(before)) throw changed();
      if (opened.size > BigInt(maxBytes)) throw limitExceeded('File size in bytes', maxBytes);

      // One spare byte reveals growth without reading further.
      const size = Number(opened.size);
      const buffer = Buffer.allocUnsafe(size + 1);
      let length = 0;
      while (length < buffer.length) {
        const { bytesRead } = await handle.read(buffer, length, buffer.length - length, length);
        if (bytesRead === 0) break;
        length += bytesRead;
      }
      if (length !== size || versionOf(await handle.stat({ bigint: true })) !== versionOf(opened)) throw changed();
      if (await assertContained(policy, path) !== resolved || versionOf(await statBig(resolved)) !== versionOf(opened)) throw changed();
      return { buffer: buffer.subarray(0, size), identity: identityOf(opened) };
    } finally {
      await handle.close();
    }
  } catch (error) {
    throw readError(error);
  }
}

/* ── parsing ───────────────────────────────────────────────────────────── */

export interface ParsedDataset {
  format: DatasetFormat;
  recordCount: number;
  blankLinesSkipped: number;
  /** Column names of a delimited file; null for the other formats. */
  header: string[] | null;
  /** Re-parses on each call, so a large file never has to be held as objects. */
  records(): Iterable<DatasetRecord>;
}

interface DelimitedRecord {
  cells: string[];
  line: number;
}

const QUOTE = 34;
const LF = 10;
const CR = 13;

export function* parseDelimitedRecords(text: string, delimiter: ',' | '\t'): Generator<DelimitedRecord> {
  const separator = delimiter.charCodeAt(0);
  const malformed = (message: string, at: number) => new DatasetIntegrityError('MALFORMED_DELIMITED', message, { line: at });
  let position = 0;
  let line = 1;

  while (position < text.length) {
    const startLine = line;
    const cells: string[] = [];
    let quotedRecord = false;

    for (let inRecord = true; inRecord;) {
      if (text.charCodeAt(position) === QUOTE) {
        quotedRecord = true;
        const openedAt = line;
        let value = '';
        let from = position + 1;
        for (;;) {
          const close = text.indexOf('"', from);
          if (close < 0) throw malformed('Quoted field is never closed', openedAt);
          value += text.slice(from, close);
          if (text.charCodeAt(close + 1) !== QUOTE) {
            position = close + 1;
            break;
          }
          value += '"';
          from = close + 2;
        }
        line += (value.match(/\r\n|\n|\r/g) ?? []).length;
        cells.push(value);
        const next = text.charCodeAt(position);
        if (position < text.length && next !== separator && next !== LF && next !== CR) {
          throw malformed('Text follows a closing quote', line);
        }
      } else {
        const start = position;
        for (; position < text.length; position++) {
          const code = text.charCodeAt(position);
          if (code === separator || code === LF || code === CR) break;
          if (code === QUOTE) throw malformed('Quote inside an unquoted field', line);
        }
        cells.push(text.slice(start, position));
      }

      if (position < text.length && text.charCodeAt(position) === separator) {
        position++;
        continue;
      }
      inRecord = false;
      if (position < text.length) {
        position += text.charCodeAt(position) === CR && text.charCodeAt(position + 1) === LF ? 2 : 1;
        line++;
      }
    }

    if (cells.length === 1 && cells[0] === '' && !quotedRecord) throw malformed('Blank record', startLine);
    yield { cells, line: startLine };
  }
}

function parseDelimited(text: string, format: 'csv' | 'tsv'): Omit<ParsedDataset, 'recordCount'> {
  const delimiter = format === 'csv' ? ',' : '\t';
  const first = parseDelimitedRecords(text, delimiter).next();
  if (first.done) throw new DatasetIntegrityError('MALFORMED_DELIMITED', 'Header record is missing', { line: 1 });
  const header = first.value.cells;
  if (header.some(name => name.trim() === '')) throw new DatasetIntegrityError('MALFORMED_DELIMITED', 'Header contains a blank column name', { line: 1 });
  if (new Set(header).size !== header.length) throw new DatasetIntegrityError('MALFORMED_DELIMITED', 'Header contains a duplicate column name', { line: 1 });

  function* records(): Generator<DatasetRecord> {
    let recordIndex = -1;
    for (const { cells, line } of parseDelimitedRecords(text, delimiter)) {
      if (recordIndex >= 0 && cells.length !== header.length) {
        throw new DatasetIntegrityError('MALFORMED_DELIMITED', `Record has ${cells.length} cells; the header has ${header.length}`, { line, recordIndex });
      }
      if (recordIndex >= 0) yield Object.fromEntries(header.map((name, column) => [name, cells[column]]));
      recordIndex++;
    }
  }
  return { format, header, blankLinesSkipped: 0, records };
}

interface FastaRecord extends DatasetRecord {
  id: string;
  description: string;
  sequence: string;
}

const FASTA_FIELDS = ['id', 'description', 'sequence'];

export function* parseFastaRecords(text: string, onBlankLine: () => void = () => {}): Generator<FastaRecord> {
  const lines = /([^\r\n]*)(\r\n|\n|\r|$)/g;
  let current: { id: string; description: string; body: string[] } | null = null;
  let recordIndex = -1;
  const finish = (record: { id: string; description: string; body: string[] }): FastaRecord =>
    ({ id: record.id, description: record.description, sequence: record.body.join('') });

  for (let line = 1; lines.lastIndex < text.length; line++) {
    const content = lines.exec(text)?.[1] ?? '';
    if (content.startsWith('>')) {
      if (current) yield finish(current);
      recordIndex++;
      const header = content.slice(1).trim();
      const id = /^\S*/.exec(header)?.[0] ?? '';
      if (!id) throw new DatasetIntegrityError('MALFORMED_FASTA', 'Header has no identifier', { line, recordIndex });
      current = { id, description: header.slice(id.length).trim(), body: [] };
      continue;
    }
    const residues = content.replace(/[ \t]+/g, '');
    if (!residues) {
      onBlankLine();
      continue;
    }
    if (!current) throw new DatasetIntegrityError('MALFORMED_FASTA', 'Sequence text precedes the first header', { line });
    if (!/^[A-Za-z*?.-]+$/.test(residues)) {
      throw new DatasetIntegrityError('MALFORMED_FASTA', 'Sequence line contains an unsupported symbol (comments and numbering are not supported)', { line, recordIndex });
    }
    current.body.push(residues);
  }
  if (current) yield finish(current);
}

const isRecord = (value: unknown): value is DatasetRecord => value !== null && typeof value === 'object' && !Array.isArray(value);
const notARecord = (location: ErrorLocation) => new DatasetIntegrityError('INVALID_RECORD', 'Record is not a JSON object', location);

function parseJson(text: string): Omit<ParsedDataset, 'recordCount'> {
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch (error) {
    // The engine's message quotes the input; only its offset is safe to use.
    const offset = /position (\d+)/.exec((error as Error).message)?.[1];
    const line = offset === undefined ? undefined : text.slice(0, Number(offset)).split('\n').length;
    throw new DatasetIntegrityError('MALFORMED_JSON', 'File is not valid JSON', line === undefined ? {} : { line });
  }
  const records: unknown[] = Array.isArray(root) ? root : [root];
  const invalid = records.findIndex(record => !isRecord(record));
  if (invalid >= 0) throw notARecord(Array.isArray(root) ? { recordIndex: invalid } : {});
  return { format: 'json', header: null, blankLinesSkipped: 0, records: () => records as DatasetRecord[] };
}

function* parseJsonLines(text: string, onBlankLine: () => void): Generator<DatasetRecord> {
  let recordIndex = 0;
  for (let start = 0, line = 1; start < text.length; line++) {
    const newline = text.indexOf('\n', start);
    const end = newline < 0 ? text.length : newline;
    const content = text.slice(start, end);
    start = end + 1;
    if (/^[ \t\r]*$/.test(content)) {
      onBlankLine();
      continue;
    }
    let value: unknown;
    try {
      value = JSON.parse(content);
    } catch {
      throw new DatasetIntegrityError('MALFORMED_JSON', 'Line is not valid JSON', { line, recordIndex });
    }
    if (!isRecord(value)) throw notARecord({ line, recordIndex });
    yield value;
    recordIndex++;
  }
}

/** Validates the whole file: every record is parsed once here, and malformed input never yields a partial result. */
export function parseDataset(buffer: Buffer, format: DatasetFormat, maxRecords = MAX_DATASET_RECORDS): ParsedDataset {
  let text: string;
  try {
    // Strips one leading BOM; hashes are taken from the raw bytes.
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
  } catch {
    throw new DatasetIntegrityError('INVALID_ENCODING', 'File is not valid UTF-8');
  }

  let blankLinesSkipped = 0;
  let dataset: Omit<ParsedDataset, 'recordCount'>;
  let firstPass: Iterable<DatasetRecord>;
  const countBlank = () => { blankLinesSkipped++; };
  const ignore = () => {};
  if (format === 'json') {
    dataset = parseJson(text);
    firstPass = dataset.records();
  } else if (format === 'csv' || format === 'tsv') {
    dataset = parseDelimited(text, format);
    firstPass = dataset.records();
  } else {
    const parse = format === 'jsonl' ? parseJsonLines : parseFastaRecords;
    dataset = { format, header: null, blankLinesSkipped: 0, records: () => parse(text, ignore) };
    firstPass = parse(text, countBlank);
  }

  let recordCount = 0;
  const pass = firstPass[Symbol.iterator]();
  while (!pass.next().done) {
    if (++recordCount > maxRecords) throw limitExceeded('Record count', maxRecords);
  }
  return { ...dataset, recordCount, blankLinesSkipped };
}

/* ── field selection and metrics ───────────────────────────────────────── */

/** The source decides the fields, so a field that vanishes from the target cannot drop out of the comparison. */
export function selectPayloadFields(
  source: ParsedDataset,
  requiredFields: string[] | undefined,
  targetFormat: DatasetFormat,
  maxFields = MAX_PAYLOAD_FIELDS,
): string[] {
  let fields: string[];
  if (requiredFields) {
    fields = [...requiredFields];
  } else if (source.format === 'fasta') {
    fields = ['sequence'];
  } else if (source.header) {
    fields = [...source.header];
  } else {
    const names = new Set<string>();
    for (const record of source.records()) {
      for (const [name, value] of Object.entries(record)) {
        if (typeof value !== 'string' || names.has(name)) continue;
        names.add(name);
        if (names.size > maxFields) throw limitExceeded('Payload field count', maxFields);
      }
    }
    fields = [...names].sort();
    if (fields.length === 0 && source.recordCount > 0) {
      throw new DatasetIntegrityError('NO_PAYLOAD_FIELDS', 'No top-level string field found; name scalar fields in requiredFields or normalize the records');
    }
  }
  if ((source.format === 'fasta' || targetFormat === 'fasta') && !fields.includes('sequence')) fields.push('sequence');
  if (fields.length > maxFields) throw limitExceeded('Payload field count', maxFields);
  if (fields.some(name => [...name].length > MAX_FIELD_NAME_LENGTH)) throw limitExceeded('Payload field name length', MAX_FIELD_NAME_LENGTH);
  return fields;
}

function requireFastaFields(format: DatasetFormat, fields: string[]): void {
  const unknown = format === 'fasta' ? fields.find(name => !FASTA_FIELDS.includes(name)) : undefined;
  if (unknown !== undefined) {
    throw new DatasetIntegrityError('UNKNOWN_FIELD', `FASTA records only have the fields ${FASTA_FIELDS.join(', ')}`, { field: unknown });
  }
}

type FieldState = 'missing' | 'null' | 'empty' | 'invalidType' | 'present';

interface FieldValue {
  state: FieldState;
  text: string;
  unsafeNumber: boolean;
}

function readField(record: DatasetRecord, name: string): FieldValue {
  const result = (state: FieldState, text = '', unsafeNumber = false): FieldValue => ({ state, text, unsafeNumber });
  if (!Object.hasOwn(record, name)) return result('missing');
  const value = record[name];
  if (value === null) return result('null');
  if (typeof value === 'string') return result(value.trim() === '' ? 'empty' : 'present', value);
  if (typeof value === 'boolean') return result('present', String(value));
  if (typeof value === 'number') {
    const safe = Number.isFinite(value) && (!Number.isInteger(value) || Number.isSafeInteger(value));
    return safe ? result('present', JSON.stringify(value)) : result('invalidType', '', true);
  }
  return result('invalidType');
}

function codePoints(text: string, bytes: number): number {
  if (bytes === text.length) return bytes;
  let count = text.length;
  for (let index = 0; index < text.length - 1; index++) {
    const high = text.charCodeAt(index);
    if (high < 0xd800 || high > 0xdbff) continue;
    const low = text.charCodeAt(index + 1);
    if (low >= 0xdc00 && low <= 0xdfff) {
      count--;
      index++;
    }
  }
  return count;
}

/** Exact min, median and total from a length-frequency map, within one shared entry budget. */
class LengthDistribution {
  private readonly counts = new Map<number, number>();
  private records = 0;
  private total = 0;

  constructor(private readonly budget: { left: number; limit: number }) {}

  add(length: number): void {
    const seen = this.counts.get(length);
    if (seen === undefined && --this.budget.left < 0) throw limitExceeded('Distinct payload length count', this.budget.limit);
    this.counts.set(length, (seen ?? 0) + 1);
    this.records++;
    this.total += length;
  }

  metrics(): LengthMetrics {
    if (this.records === 0) return { min: null, median: null, total: 0 };
    const lengths = [...this.counts.keys()].sort((a, b) => a - b);
    const at = (rank: number): number => {
      let passed = 0;
      for (const length of lengths) {
        passed += this.counts.get(length) ?? 0;
        if (rank < passed) return length;
      }
      return 0;
    };
    const median = (at(Math.floor((this.records - 1) / 2)) + at(Math.floor(this.records / 2))) / 2;
    return { min: lengths[0] ?? null, median, total: this.total };
  }
}

export function sampleRecordIndices(count: number): number[] {
  const size = Math.min(SAMPLE_SIZE, count);
  if (size <= 1) return size === 1 ? [0] : [];
  return Array.from({ length: size }, (_, position) => Math.floor(position * (count - 1) / (size - 1)));
}

const sha256 = (data: string | Buffer) => createHash('sha256').update(data).digest('hex');

function canonicalJson(value: unknown, depthLeft: number, limit: number): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (depthLeft === 0) throw limitExceeded('Record nesting depth', limit);
  const inner = (child: unknown) => canonicalJson(child, depthLeft - 1, limit);
  if (Array.isArray(value)) return `[${value.map(inner).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort().map(key => `${JSON.stringify(key)}:${inner(record[key])}`).join(',')}}`;
}

export function hashCanonicalRecord(record: DatasetRecord, maxNesting = MAX_DATASET_NESTING): string {
  return sha256(canonicalJson(record, maxNesting, maxNesting));
}

export function hashSelectedPayload(record: DatasetRecord, fields: string[]): string {
  const entries = [...fields].sort().map(name => {
    const { state } = readField(record, name);
    return [name, state, state === 'present' || state === 'empty' ? record[name] : null];
  });
  return sha256(JSON.stringify({ version: 1, fields: entries }));
}

interface FieldDefects {
  /** First record with each defect, for diagnostics. */
  first: Partial<Record<Exclude<FieldState, 'present'> | 'unsafeNumber', number>>;
  unsafeNumbers: number;
}

interface DatasetSummary {
  metrics: Pick<DatasetMetrics, 'payload' | 'fields' | 'samples'>;
  defects: Map<string, FieldDefects>;
}

export function summarizeDataset(dataset: ParsedDataset, fields: string[], limits: DatasetLimits = DEFAULT_LIMITS): DatasetSummary {
  const budget = { left: limits.lengthBuckets, limit: limits.lengthBuckets };
  const totals = { chars: new LengthDistribution(budget), bytes: new LengthDistribution(budget) };
  const columns = fields.map(name => ({
    name,
    counts: { missing: 0, null: 0, empty: 0, invalidType: 0, present: 0 },
    chars: new LengthDistribution(budget),
    bytes: new LengthDistribution(budget),
    defects: { first: {}, unsafeNumbers: 0 } as FieldDefects,
  }));
  const sampled = new Set(sampleRecordIndices(dataset.recordCount));
  const samples: DatasetSample[] = [];

  let recordIndex = 0;
  for (const record of dataset.records()) {
    let recordChars = 0;
    let recordBytes = 0;
    for (const column of columns) {
      const { state, text, unsafeNumber } = readField(record, column.name);
      const bytes = Buffer.byteLength(text);
      const chars = codePoints(text, bytes);
      column.counts[state]++;
      column.bytes.add(bytes);
      column.chars.add(chars);
      recordBytes += bytes;
      recordChars += chars;
      if (unsafeNumber) {
        column.defects.unsafeNumbers++;
        column.defects.first.unsafeNumber ??= recordIndex;
      } else if (state !== 'present') {
        column.defects.first[state] ??= recordIndex;
      }
    }
    totals.bytes.add(recordBytes);
    totals.chars.add(recordChars);
    if (sampled.has(recordIndex)) {
      samples.push({
        recordIndex,
        recordSha256: hashCanonicalRecord(record, limits.nesting),
        payloadSha256: hashSelectedPayload(record, fields),
      });
    }
    recordIndex++;
  }

  return {
    metrics: {
      payload: { chars: totals.chars.metrics(), bytes: totals.bytes.metrics() },
      // fromEntries defines own properties, so a column named "__proto__" stays data.
      fields: Object.fromEntries(columns.map(({ name, counts, chars, bytes }) => [name, {
        missingCount: counts.missing,
        nullCount: counts.null,
        emptyCount: counts.empty,
        invalidTypeCount: counts.invalidType,
        presentCount: counts.present,
        chars: chars.metrics(),
        bytes: bytes.metrics(),
      }])),
      samples,
    },
    defects: new Map(columns.map(({ name, defects }) => [name, defects])),
  };
}

/* ── comparison ────────────────────────────────────────────────────────── */

function ratio(numerator: number, denominator: number): number | null {
  return denominator > 0 ? numerator / denominator : null;
}

export function compareDatasetMetrics(source: DatasetMetrics, target: DatasetMetrics): DatasetComparison {
  // Cross-multiplied so equal means give exactly 1, which nested division does not guarantee.
  const normalized = (after: number, before: number) => ratio(after * source.recordCount, before * target.recordCount);
  const rowDelta = target.recordCount - source.recordCount;
  const aligned = rowDelta === 0;
  return {
    rowDelta,
    absoluteRowDelta: Math.abs(rowDelta),
    payloadByteRatio: ratio(target.payload.bytes.total, source.payload.bytes.total),
    payloadCharRatio: ratio(target.payload.chars.total, source.payload.chars.total),
    normalizedPayloadByteRatio: normalized(target.payload.bytes.total, source.payload.bytes.total),
    normalizedPayloadCharRatio: normalized(target.payload.chars.total, source.payload.chars.total),
    fields: Object.fromEntries(source.payloadFields.map(name => {
      const before = source.fields[name] as FieldMetrics;
      const after = target.fields[name] as FieldMetrics;
      return [name, {
        byteRatio: ratio(after.bytes.total, before.bytes.total),
        charRatio: ratio(after.chars.total, before.chars.total),
        normalizedByteRatio: normalized(after.bytes.total, before.bytes.total),
        normalizedCharRatio: normalized(after.chars.total, before.chars.total),
      }];
    })),
    sampleAlignment: aligned ? 'ordinal' : 'independent',
    matchingSamplePayloads: aligned
      ? source.samples.filter((sample, index) => sample.payloadSha256 === target.samples[index]?.payloadSha256).length
      : null,
  };
}

interface VerifiedSide {
  metrics: DatasetMetrics;
  defects: Map<string, FieldDefects>;
}

class Findings {
  readonly checks: IntegrityCheck[] = [];
  readonly failures: IntegrityFailure[] = [];

  check(check: Omit<IntegrityCheck, 'passed'>, passed: boolean, message?: string): void {
    const { name, code, field, fileRole, expected, actual } = check;
    const where = { ...(field !== undefined ? { field } : {}), ...(fileRole ? { fileRole } : {}) };
    this.checks.push({ name, passed, code, ...where, expected, actual });
    if (!passed && message) this.failures.push({ code, message, ...where });
  }
}

function checkCompleteness(findings: Findings, side: VerifiedSide, fileRole: FileRole): void {
  for (const field of side.metrics.payloadFields) {
    const metrics = side.metrics.fields[field] as FieldMetrics;
    const defects = side.defects.get(field) as FieldDefects;
    const unusable = side.metrics.recordCount - metrics.presentCount;
    findings.check({ name: 'field_complete', code: 'FIELD_INCOMPLETE', field, fileRole, expected: 0, actual: unusable }, unusable === 0);
    const kinds: Array<[code: string, count: number, what: string, first: number | undefined]> = [
      ['MISSING_FIELD', metrics.missingCount, 'without the field', defects.first.missing],
      ['NULL_FIELD', metrics.nullCount, 'with a null value', defects.first.null],
      ['EMPTY_FIELD', metrics.emptyCount, 'with an empty value', defects.first.empty],
      ['INVALID_FIELD_TYPE', metrics.invalidTypeCount - defects.unsafeNumbers, 'with an object or array value', defects.first.invalidType],
      ['UNSAFE_NUMBER', defects.unsafeNumbers, 'with a number JavaScript cannot represent exactly', defects.first.unsafeNumber],
    ];
    for (const [code, count, what, recordIndex] of kinds) {
      if (count > 0) {
        findings.failures.push({
          code,
          message: `${fileRole} has ${count} of ${side.metrics.recordCount} records ${what}`,
          field,
          fileRole,
          ...(recordIndex !== undefined ? { recordIndex } : {}),
        });
      }
    }
  }
}

function evaluate(source: VerifiedSide, target: VerifiedSide, comparison: DatasetComparison, args: VerifyDatasetIntegrityArgs): Findings {
  const findings = new Findings();
  const before = source.metrics;
  const after = target.metrics;
  findings.check({ name: 'source_not_empty', code: 'EMPTY_SOURCE', fileRole: 'source', expected: true, actual: before.recordCount > 0 },
    before.recordCount > 0, 'Source has no records, so there is no baseline to verify against');
  findings.check({ name: 'target_not_empty', code: 'EMPTY_TARGET', fileRole: 'target', expected: true, actual: after.recordCount > 0 },
    after.recordCount > 0, 'Target has no records');

  const tolerance = args.allowRowDelta === true ? null : Number(args.allowRowDelta);
  findings.check({ name: 'row_count', code: 'ROW_COUNT_MISMATCH', expected: tolerance ?? 'any', actual: comparison.absoluteRowDelta },
    tolerance === null || comparison.absoluteRowDelta <= tolerance,
    `Record count changed from ${before.recordCount} to ${after.recordCount}; the allowed difference is ${tolerance}`);

  checkCompleteness(findings, source, 'source');
  checkCompleteness(findings, target, 'target');

  const retention = (name: string, actual: number | null, baselineBytes: number, field?: string) => {
    const scope = { ...(field !== undefined ? { field } : {}) };
    if (before.recordCount > 0) {
      findings.check({ name: `${name}_baseline`, code: 'ZERO_PAYLOAD_BASELINE', ...scope, fileRole: 'source', expected: true, actual: baselineBytes > 0 },
        baselineBytes > 0, 'Source holds no payload bytes, so retention cannot be measured');
    }
    findings.check({ name, code: 'PAYLOAD_RATIO_BELOW_MINIMUM', ...scope, expected: args.minPayloadRatio, actual },
      actual !== null && actual >= args.minPayloadRatio,
      actual === null ? undefined : `Mean payload bytes per record fell to ${actual} of the source; the minimum is ${args.minPayloadRatio}`);
  };
  for (const field of before.payloadFields) {
    retention('field_payload_ratio', comparison.fields[field]?.normalizedByteRatio ?? null, before.fields[field]?.bytes.total ?? 0, field);
  }
  retention('payload_ratio', comparison.normalizedPayloadByteRatio, before.payload.bytes.total);
  return findings;
}

/* ── reporting ─────────────────────────────────────────────────────────── */

const BASELINE_CODES = new Set(['EMPTY_SOURCE', 'ZERO_PAYLOAD_BASELINE']);

function describeFailure({ message, fileRole, field, line, recordIndex }: IntegrityFailure): string {
  const where = [
    fileRole,
    field === undefined ? undefined : `field ${JSON.stringify(field)}`,
    line === undefined ? undefined : `line ${line}`,
    recordIndex === undefined ? undefined : `record ${recordIndex}`,
  ].filter(Boolean);
  return where.length ? `${message} (${where.join(', ')})` : message;
}

function buildReport(parts: {
  options: DatasetIntegrityReport['options'];
  source?: DatasetMetrics | null;
  target?: DatasetMetrics | null;
  comparison?: DatasetComparison | null;
  checks?: IntegrityCheck[];
  failures: IntegrityFailure[];
  errorCode?: string;
}): DatasetIntegrityReport {
  const { failures } = parts;
  const passed = failures.length === 0;
  const first = failures[0];
  const error = first && describeFailure(first) + (failures.length > 1 ? `; ${failures.length - 1} more failure(s)` : '');
  const errorCode = parts.errorCode ?? failures.find(failure => BASELINE_CODES.has(failure.code))?.code;
  return {
    tool: VERIFY_DATASET_TOOL,
    schemaVersion: 1,
    status: passed ? 'ok' : 'failed',
    success: passed,
    ok: passed,
    message: passed
      ? `Dataset integrity checks passed for ${parts.target?.recordCount ?? 0} records and ${parts.source?.payloadFields.length ?? 0} payload field(s)`
      : `Dataset integrity check failed: ${error}`,
    ...(error ? { error } : {}),
    ...(!passed && errorCode ? { errorCode } : {}),
    options: parts.options,
    source: parts.source ?? null,
    target: parts.target ?? null,
    comparison: parts.comparison ?? null,
    checks: parts.checks ?? [],
    failures: failures.slice(0, MAX_FAILURE_DETAILS),
    ...(failures.length > MAX_FAILURE_DETAILS ? { failuresOmitted: failures.length - MAX_FAILURE_DETAILS } : {}),
    warnings: [],
  };
}

function asFailure(error: unknown, fileRole?: FileRole): IntegrityFailure {
  const role = fileRole ? { fileRole } : {};
  if (error instanceof DatasetIntegrityError) return { code: error.code, message: error.message, ...role, ...error.location };
  if (error instanceof PolicyDeniedError) return { code: 'PATH_DENIED', message: error.message, ...role };
  if (error instanceof ZodError) {
    const details = error.issues.slice(0, 5).map(issue => `${issue.path.join('.') || 'arguments'}: ${issue.message}`).join('; ');
    return { code: 'INVALID_ARGUMENTS', message: `Invalid arguments: ${details}`, ...role };
  }
  return { code: 'INTERNAL_ERROR', message: 'Verification could not be completed', ...role };
}

/** The same report shape for anything that stops verification before it has two datasets to compare. */
export function failedIntegrityReport(error: unknown): DatasetIntegrityReport {
  const failure = asFailure(error);
  return buildReport({ options: null, failures: [failure], errorCode: failure.code });
}

export class DatasetIntegrityOperations {
  static async verifyDatasetIntegrity(
    args: VerifyDatasetIntegrityArgs,
    policy: WorkspacePolicy,
    overrides: Partial<DatasetLimits> = {},
  ): Promise<DatasetIntegrityReport> {
    const limits = { ...DEFAULT_LIMITS, ...overrides };
    const failures: IntegrityFailure[] = [];
    let fields = args.requiredFields;
    let sourceIdentity: string | undefined;

    const attempt = async <T>(fileRole: FileRole, run: () => T | Promise<T>): Promise<T | null> => {
      try {
        return await run();
      } catch (error) {
        failures.push(asFailure(error, fileRole));
        return null;
      }
    };
    const verifySide = (path: string, format: DatasetFormat, choose: (dataset: ParsedDataset) => string[], accept: (identity: string) => void): Promise<VerifiedSide> =>
      readDatasetSnapshot(path, policy, limits.bytes).then(({ buffer, identity }) => {
        accept(identity);
        const dataset = parseDataset(buffer, format, limits.records);
        const payloadFields = choose(dataset);
        requireFastaFields(format, payloadFields);
        const { metrics, defects } = summarizeDataset(dataset, payloadFields, limits);
        const { recordCount, blankLinesSkipped } = dataset;
        return { metrics: { path, format, fileBytes: buffer.length, sha256: sha256(buffer), recordCount, blankLinesSkipped, payloadFields, ...metrics }, defects };
      });

    const sourceFormat = await attempt('source', () => inferDatasetFormat(args.sourcePath));
    const targetFormat = await attempt('target', () => inferDatasetFormat(args.targetPath));
    const source = sourceFormat && targetFormat && await attempt('source', () => verifySide(
      args.sourcePath,
      sourceFormat,
      dataset => (fields = selectPayloadFields(dataset, args.requiredFields, targetFormat, limits.fields)),
      identity => { sourceIdentity = identity; },
    ));
    // Without a source, the target can only be measured against fields the caller named.
    const target = sourceFormat && targetFormat && fields && await attempt('target', () => verifySide(
      args.targetPath,
      targetFormat,
      () => fields ?? [],
      identity => {
        if (identity === sourceIdentity) {
          throw new DatasetIntegrityError('SAME_INPUT_FILE', 'Source and target are the same file; verify against a preserved source snapshot');
        }
      },
    ));

    const options = { requiredFields: fields ?? null, minPayloadRatio: args.minPayloadRatio, allowRowDelta: args.allowRowDelta };
    if (!source || !target) {
      return buildReport({ options, source: source?.metrics, target: target?.metrics, failures, errorCode: failures[0]?.code });
    }
    const comparison = compareDatasetMetrics(source.metrics, target.metrics);
    const findings = evaluate(source, target, comparison, args);
    return buildReport({ options, source: source.metrics, target: target.metrics, comparison, checks: findings.checks, failures: findings.failures });
  }
}
