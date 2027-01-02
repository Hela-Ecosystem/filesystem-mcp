import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { FileSystemMCPServer } from '../dist/server.js';
import {
  DatasetIntegrityOperations,
  hashCanonicalRecord,
  hashSelectedPayload,
  inferDatasetFormat,
  parseDataset,
  sampleRecordIndices,
} from '../dist/dataset-integrity.js';
import { VerifyDatasetIntegritySchema } from '../dist/types.js';

const base = await fs.mkdtemp(join(tmpdir(), 'hela-dataset-'));
after(() => fs.rm(base, { recursive: true, force: true }));
const OPEN = { enforced: false, roots: [] };

let counter = 0;
async function put(name, content) {
  const directory = join(base, String(counter++));
  await fs.mkdir(directory);
  const path = join(directory, name);
  await fs.writeFile(path, content);
  return path;
}
async function verify(source, target, options = {}, { formats = ['jsonl', 'jsonl'], limits } = {}) {
  const sourcePath = await put(`source.${formats[0]}`, source);
  const targetPath = await put(`target.${formats[1]}`, target);
  return DatasetIntegrityOperations.verifyDatasetIntegrity(VerifyDatasetIntegritySchema.parse({ sourcePath, targetPath, ...options }), OPEN, limits);
}
const jsonl = (records) => records.map((record) => JSON.stringify(record)).join('\n') + '\n';
const rows = (text, format) => { const parsed = parseDataset(Buffer.from(text), format); return { ...parsed, rows: [...parsed.records()] }; };
const rejects = (text, format, code, location = {}) => assert.throws(() => parseDataset(Buffer.from(text), format), (error) => {
  assert.equal(error.code, code, error.message);
  for (const [key, value] of Object.entries(location)) assert.equal(error.location[key], value, key);
  return true;
}, JSON.stringify(text));
const codes = (report) => report.failures.map((failure) => failure.code);

/* ── parsing ── */

test('formats come from the suffix only', () => {
  const expected = { 'a.json': 'json', 'a.JSONL': 'jsonl', 'a.ndjson': 'jsonl', 'a.csv': 'csv', 'a.tsv': 'tsv', 'a.fa': 'fasta', 'a.fasta': 'fasta', 'a.faa': 'fasta', 'a.FNA': 'fasta', 'target.tmp.json': 'json' };
  for (const [path, format] of Object.entries(expected)) assert.equal(inferDatasetFormat(path), format);
  for (const path of ['a', 'a.json.gz', 'a.parquet', '.json', 'a.txt']) assert.throws(() => inferDatasetFormat(path), { code: 'UNSUPPORTED_FORMAT' });
});

test('JSON: arrays of objects or one object; everything else is rejected without echoing content', () => {
  assert.equal(rows('[{"a":1},{"a":2}]', 'json').recordCount, 2);
  assert.equal(rows('{"data":[1,2]}', 'json').recordCount, 1, 'a wrapper object is one record, not guessed at');
  assert.equal(rows('[]', 'json').recordCount, 0);
  assert.equal(rows('\uFEFF[{"a":1}]', 'json').recordCount, 1);
  for (const text of ['null', '3', '"x"', 'true']) rejects(text, 'json', 'INVALID_RECORD');
  rejects('[{"a":1},null]', 'json', 'INVALID_RECORD', { recordIndex: 1 });
  rejects('[{"a":1},[1]]', 'json', 'INVALID_RECORD', { recordIndex: 1 });
  rejects('[1]', 'json', 'INVALID_RECORD', { recordIndex: 0 });
  rejects('', 'json', 'MALFORMED_JSON');
  assert.throws(() => parseDataset(Buffer.from('[\n{"sequence": SECRETPAYLOAD}]'), 'json'), (error) => {
    assert.equal(error.code, 'MALFORMED_JSON');
    assert.ok(!error.message.includes('SECRET'));
    return true;
  });
  assert.deepEqual(rows('{"a":1,"a":2}', 'json').rows, [{ a: 2 }], 'documented limitation: duplicate keys keep the last value');
});

test('JSONL: blank lines are counted, a final newline is not a record, a late bad line fails', () => {
  const parsed = rows('{"a":1}\n\n  \t\r\n{"a":2}\r\n', 'jsonl');
  assert.equal(parsed.recordCount, 2);
  assert.equal(parsed.blankLinesSkipped, 2);
  assert.equal(rows('{"a":1}', 'jsonl').recordCount, 1);
  assert.equal(rows('', 'jsonl').recordCount, 0);
  rejects('{"a":1}\n\n{"a":', 'jsonl', 'MALFORMED_JSON', { line: 3, recordIndex: 1 });
  for (const line of ['null', '1', '[]']) rejects(`{"a":1}\n${line}\n`, 'jsonl', 'INVALID_RECORD', { line: 2 });
});

test('CSV/TSV: quoting, separators and meaningful spaces', () => {
  const parsed = rows('\uFEFFid,note\r\n1,"a, ""b""\nc"\r\n2, x \r3,""\n', 'csv');
  assert.deepEqual(parsed.header, ['id', 'note']);
  assert.deepEqual(parsed.rows, [{ id: '1', note: 'a, "b"\nc' }, { id: '2', note: ' x ' }, { id: '3', note: '' }]);
  assert.equal(rows('a\n1', 'csv').recordCount, 1, 'no final newline');
  assert.equal(rows('a\n""\n', 'csv').recordCount, 1, 'a quoted empty cell is a record');
  assert.deepEqual(rows('a,b\n1,', 'csv').rows, [{ a: '1', b: '' }]);
  assert.equal(rows('a,b\n', 'csv').recordCount, 0, 'header only');
  assert.deepEqual(rows('a\tb\n"x\ty"\t1,2\n', 'tsv').rows, [{ a: 'x\ty', b: '1,2' }]);
  assert.deepEqual(rows('a\nnull\n', 'csv').rows, [{ a: 'null' }], 'null is literal text');
});

test('CSV/TSV: malformed input is rejected with a position', () => {
  rejects('', 'csv', 'MALFORMED_DELIMITED');
  rejects('a,a\n1,2\n', 'csv', 'MALFORMED_DELIMITED', { line: 1 });
  rejects('a, \n1,2\n', 'csv', 'MALFORMED_DELIMITED', { line: 1 });
  rejects('a,b\n1,2\n3\n', 'csv', 'MALFORMED_DELIMITED', { line: 3, recordIndex: 1 });
  rejects('a,b\n1,2,3\n', 'csv', 'MALFORMED_DELIMITED', { line: 2, recordIndex: 0 });
  rejects('a\n1\n\n', 'csv', 'MALFORMED_DELIMITED', { line: 3 });
  rejects('a\n"x', 'csv', 'MALFORMED_DELIMITED', { line: 2 });
  rejects('a\n"x"y\n', 'csv', 'MALFORMED_DELIMITED', { line: 2 });
  rejects('a\nx"y\n', 'csv', 'MALFORMED_DELIMITED', { line: 2 });
  rejects('a,b\n"1\n2",3\nshort\n', 'csv', 'MALFORMED_DELIMITED', { line: 4 });
});

test('FASTA: multiline bodies, symbols and headers', () => {
  const parsed = rows('\n>id1 some  text\r\nACgt AC\r\nNN*-.?\r\n\r\n> id2\n>id3\nA', 'fasta');
  assert.deepEqual(parsed.rows, [
    { id: 'id1', description: 'some  text', sequence: 'ACgtACNN*-.?' },
    { id: 'id2', description: '', sequence: '' },
    { id: 'id3', description: '', sequence: 'A' },
  ]);
  assert.equal(parsed.blankLinesSkipped, 2);
  assert.equal(rows('', 'fasta').recordCount, 0);
  rejects('ACGT\n>x\nA', 'fasta', 'MALFORMED_FASTA', { line: 1 });
  rejects('>x\nA\n>  \nA', 'fasta', 'MALFORMED_FASTA', { line: 3, recordIndex: 1 });
  rejects('>x\n; comment\nA', 'fasta', 'MALFORMED_FASTA', { line: 2 });
  rejects('>x\n10 ACGT\n', 'fasta', 'MALFORMED_FASTA', { line: 2 });
});

test('invalid UTF-8 is an error in every format', () => {
  for (const format of ['json', 'jsonl', 'csv', 'tsv', 'fasta']) {
    assert.throws(() => parseDataset(Buffer.from([0x7b, 0xff, 0x7d]), format), { code: 'INVALID_ENCODING' });
  }
});

/* ── hashes and samples ── */

test('sample indices are unique, sorted and include both ends', () => {
  assert.deepEqual([0, 1, 2, 3, 4, 5, 6].map(sampleRecordIndices), [[], [0], [0, 1], [0, 1, 2], [0, 1, 2, 3], [0, 1, 2, 3, 4], [0, 1, 2, 3, 5]]);
  assert.deepEqual(sampleRecordIndices(1_000_000), [0, 249999, 499999, 749999, 999999]);
});

test('canonical hashes ignore key order only, and payload hashes separate every state', () => {
  assert.equal(hashCanonicalRecord({ b: [1, { d: 1, c: 2 }], a: 'x' }), hashCanonicalRecord({ a: 'x', b: [1, { c: 2, d: 1 }] }));
  assert.notEqual(hashCanonicalRecord({ a: [1, 2] }), hashCanonicalRecord({ a: [2, 1] }));
  assert.notEqual(hashCanonicalRecord({ a: '1' }), hashCanonicalRecord({ a: 1 }));
  const variants = [{}, { a: null }, { a: '' }, { a: 'x' }, { a: 'X' }, { a: 1 }, { a: '1' }, { a: [] }];
  assert.equal(new Set(variants.map((record) => hashSelectedPayload(record, ['a']))).size, variants.length);
  assert.equal(hashSelectedPayload({ a: 'x', b: 'y' }, ['a', 'b']), hashSelectedPayload({ b: 'y', a: 'x', c: 1 }, ['b', 'a']));
  let deep = {};
  for (let level = 0; level < 200; level++) deep = { deep };
  assert.throws(() => hashCanonicalRecord(deep), { code: 'RESOURCE_LIMIT_EXCEEDED' });
});

/* ── policy ── */

const SOURCE = Array.from({ length: 20 }, (_, index) => ({ id: `p${index}`, label: 'kinase', sequence: 'MKV'.repeat(10 + index) }));

test('an identical dataset passes with complete, repeatable evidence and no warnings', async () => {
  const text = jsonl(SOURCE);
  const report = await verify(text, text, { requiredFields: ['sequence'], minPayloadRatio: 1 });
  assert.equal(report.status, 'ok');
  assert.equal(report.ok, true);
  assert.equal(report.success, true);
  assert.equal(report.error, undefined);
  assert.deepEqual(report.warnings, [], 'a warning would turn the gate into a degraded step');
  assert.deepEqual(report.failures, []);
  assert.ok(report.checks.every((check) => check.passed));
  assert.equal(report.source.sha256, createHash('sha256').update(text).digest('hex'));
  assert.equal(report.source.fileBytes, Buffer.byteLength(text));
  assert.equal(report.comparison.normalizedPayloadByteRatio, 1);
  assert.equal(report.comparison.sampleAlignment, 'ordinal');
  assert.equal(report.comparison.matchingSamplePayloads, 5);
  assert.deepEqual(report.options, { requiredFields: ['sequence'], minPayloadRatio: 1, allowRowDelta: false });
  const again = await verify(text, text, { requiredFields: ['sequence'], minPayloadRatio: 1 });
  assert.deepEqual(again.source.samples, report.source.samples);
});

test('stripped payloads fail although JSON and row counts stay valid', async () => {
  const strip = {
    MISSING_FIELD: ({ sequence, ...rest }) => rest,
    NULL_FIELD: (record) => ({ ...record, sequence: null }),
    EMPTY_FIELD: (record) => ({ ...record, sequence: ' ' }),
    INVALID_FIELD_TYPE: (record) => ({ ...record, sequence: { removed: true } }),
  };
  for (const [code, transform] of Object.entries(strip)) {
    for (const requiredFields of [['sequence'], undefined]) {
      const report = await verify(jsonl(SOURCE), jsonl(SOURCE.map(transform)), { minPayloadRatio: 0, ...(requiredFields ? { requiredFields } : {}) });
      assert.equal(report.status, 'failed', code);
      assert.ok(codes(report).includes(code), `${code}: ${codes(report)}`);
      assert.equal(report.comparison.rowDelta, 0);
      assert.equal(report.target.recordCount, 20, 'metrics survive the failure');
      const failure = report.failures.find((entry) => entry.code === code);
      assert.equal(failure.field, 'sequence');
      assert.equal(failure.fileRole, 'target');
      assert.equal(failure.recordIndex, 0);
    }
  }
});

test('a defect already in the source fails the baseline, even at ratio 0', async () => {
  const broken = SOURCE.map((record, index) => (index === 7 ? { ...record, sequence: '' } : record));
  const report = await verify(jsonl(broken), jsonl(SOURCE), { requiredFields: ['sequence'], minPayloadRatio: 0 });
  assert.deepEqual(report.failures.map(({ code, fileRole, recordIndex }) => ({ code, fileRole, recordIndex })), [{ code: 'EMPTY_FIELD', fileRole: 'source', recordIndex: 7 }]);
  assert.equal(report.source.fields.sequence.presentCount, 19);
});

test('growth in one field cannot hide the collapse of another', async () => {
  const target = SOURCE.map((record) => ({ ...record, label: 'x'.repeat(5000), sequence: 'M' }));
  const report = await verify(jsonl(SOURCE), jsonl(target));
  assert.deepEqual(codes(report), ['PAYLOAD_RATIO_BELOW_MINIMUM']);
  assert.equal(report.failures[0].field, 'sequence');
  assert.ok(report.comparison.normalizedPayloadByteRatio > 1);
});

test('ratio threshold: equal passes, just below fails, and equal means give exactly 1', async () => {
  const make = (length, count = 2) => jsonl(Array.from({ length: count }, () => ({ s: 'x'.repeat(length) })));
  assert.equal((await verify(make(100), make(50))).status, 'ok', 'default 0.5 is inclusive');
  assert.deepEqual(codes(await verify(make(100), make(49))), ['PAYLOAD_RATIO_BELOW_MINIMUM', 'PAYLOAD_RATIO_BELOW_MINIMUM'], 'field and aggregate');
  assert.equal((await verify(make(100), make(1), { minPayloadRatio: 0 })).status, 'ok');
  assert.equal((await verify(make(100), make(99), { minPayloadRatio: 1 })).status, 'failed');
  for (const [before, after] of [[49, 3], [7, 3], [3, 10], [11, 9]]) {
    const report = await verify(make(7, before), make(7, after), { minPayloadRatio: 1, allowRowDelta: true });
    assert.equal(report.comparison.normalizedPayloadByteRatio, 1, `${before} to ${after}`);
    assert.equal(report.status, 'ok');
    assert.equal(report.comparison.payloadByteRatio, after / before, 'the raw total ratio is reported, not gated');
    assert.equal(report.comparison.sampleAlignment, 'independent');
    assert.equal(report.comparison.matchingSamplePayloads, null);
  }
});

test('row tolerance', async () => {
  const some = (count) => jsonl(SOURCE.slice(0, count));
  const status = async (from, to, allowRowDelta) => (await verify(some(from), some(to), { requiredFields: ['label'], allowRowDelta })).status;
  assert.equal(await status(10, 9, false), 'failed');
  assert.equal(await status(10, 9, 0), 'failed');
  assert.equal(await status(10, 9, 1), 'ok');
  assert.equal(await status(10, 11, 1), 'ok');
  assert.equal(await status(10, 8, 1), 'failed');
  assert.equal(await status(10, 1, true), 'ok');
  assert.equal(await status(10, 0, true), 'failed', 'any tolerance still needs a non-empty target');
});

test('empty inputs never pass', async () => {
  const some = jsonl(SOURCE);
  const cases = [['', some, 'EMPTY_SOURCE'], ['', '', 'EMPTY_SOURCE'], [some, '', 'EMPTY_TARGET']];
  for (const [source, target, code] of cases) {
    const report = await verify(source, target, { requiredFields: ['sequence'], allowRowDelta: true, minPayloadRatio: 0 });
    assert.equal(report.status, 'failed');
    assert.ok(codes(report).includes(code));
    assert.equal(report.comparison.normalizedPayloadByteRatio, null);
    assert.ok(!/NaN|Infinity/.test(JSON.stringify(report)));
  }
  assert.equal((await verify('', '', {})).errorCode, 'EMPTY_SOURCE');
  const zero = await verify(jsonl([{ s: '' }]), jsonl([{ s: '' }]), { minPayloadRatio: 0 });
  assert.equal(zero.errorCode, 'ZERO_PAYLOAD_BASELINE');
  assert.equal((await verify('a,b\n', 'a,b\n', {}, { formats: ['csv', 'csv'] })).errorCode, 'EMPTY_SOURCE');
  const none = await verify(jsonl([{ n: 1 }]), jsonl([{ n: 1 }]));
  assert.equal(none.errorCode, 'NO_PAYLOAD_FIELDS');
  assert.equal(none.target, null);
  assert.equal((await verify(jsonl([{ n: 1 }]), jsonl([{ n: 1 }]), { requiredFields: ['n'] })).status, 'ok');
});

test('scalars: zero and false are values, unsafe numbers are not', async () => {
  const good = jsonl([{ n: 0, b: false }, { n: 1.5, b: true }]);
  const report = await verify(good, good, { requiredFields: ['n', 'b'] });
  assert.equal(report.status, 'ok');
  assert.equal(report.source.fields.n.bytes.total, 4);
  for (const number of ['9007199254740993', '1e999']) {
    const unsafe = await verify(`{"n":${number}}\n`, `{"n":${number}}\n`, { requiredFields: ['n'] });
    assert.ok(codes(unsafe).includes('UNSAFE_NUMBER'), number);
    assert.equal(unsafe.source.fields.n.invalidTypeCount, 1);
  }
});

test('field names that collide with object internals are plain data', async () => {
  const names = ['__proto__', 'constructor', 'toString', 'hasOwnProperty'];
  const text = `${names.join(',')}\n1,2,3,4\n`;
  const report = await verify(text, text, {}, { formats: ['csv', 'csv'] });
  assert.equal(report.status, 'ok');
  assert.deepEqual(Object.keys(JSON.parse(JSON.stringify(report.source.fields))).sort(), [...names].sort());
  const inherited = await verify(jsonl([{ a: 'x' }]), jsonl([{ a: 'x' }]), { requiredFields: ['toString'] });
  assert.equal(inherited.source.fields.toString.missingCount, 1);
  assert.equal(inherited.status, 'failed');
});

test('lengths are code points and UTF-8 bytes, with exact medians', async () => {
  const text = jsonl(['a', 'é€', '😀😀😀', 'abcd'].map((s) => ({ s })));
  const { chars, bytes } = (await verify(text, text)).source.fields.s;
  assert.deepEqual(chars, { min: 1, median: 2.5, total: 10 });
  assert.deepEqual(bytes, { min: 1, median: 4.5, total: 22 });
  const odd = jsonl(['a', 'bbb', 'cc'].map((s) => ({ s })));
  assert.equal((await verify(odd, odd)).source.fields.s.chars.median, 2);
});

test('reformatting alone passes: hashes of the files differ, the payload does not', async () => {
  const records = [{ id: '1', s: 'abc' }, { id: '2', s: 'defg' }];
  const reordered = `\uFEFF${JSON.stringify(records.map(({ id, s }) => ({ s, id })), null, 2)}`;
  const report = await verify(JSON.stringify(records), reordered, { minPayloadRatio: 1 }, { formats: ['json', 'json'] });
  assert.equal(report.status, 'ok');
  assert.notEqual(report.source.sha256, report.target.sha256);
  assert.deepEqual(report.source.samples, report.target.samples);
  const changed = await verify(jsonl([{ s: 'abc' }]), jsonl([{ s: 'xyz' }]), { minPayloadRatio: 1 });
  assert.equal(changed.status, 'ok', 'documented limit: same-length substitution is not detected');
  assert.equal(changed.comparison.matchingSamplePayloads, 0);
});

test('formats can differ, and FASTA always verifies the sequence', async () => {
  const csv = 'id,sequence\na,ACGT\nb,GGCC\n';
  const fasta = '>a\nAC\nGT\n>b\nGGCC\n';
  const across = await verify(csv, fasta, { minPayloadRatio: 1 }, { formats: ['csv', 'fasta'] });
  assert.equal(across.status, 'ok', across.error);
  assert.equal(across.comparison.matchingSamplePayloads, 2);
  const stripped = await verify(fasta, '>a\n>b\n', { requiredFields: ['id'] }, { formats: ['fasta', 'fasta'] });
  assert.deepEqual(stripped.options.requiredFields, ['id', 'sequence']);
  assert.ok(codes(stripped).includes('EMPTY_FIELD'));
  const unknown = await verify(fasta, fasta, { requiredFields: ['organism'] }, { formats: ['fasta', 'fasta'] });
  assert.equal(unknown.errorCode, 'UNKNOWN_FIELD');
  assert.equal((await verify(csv, csv, { requiredFields: ['Sequence'] }, { formats: ['csv', 'csv'] })).source.fields.Sequence.missingCount, 2, 'names are literal');
});

test('one unreadable side keeps the metrics of the other', async () => {
  const good = jsonl(SOURCE);
  const badTarget = await verify(good, good + '{"sequence": "SECRETPAYLOAD');
  assert.equal(badTarget.source.recordCount, 20);
  assert.equal(badTarget.target, null);
  assert.equal(badTarget.comparison, null);
  assert.equal(badTarget.errorCode, 'MALFORMED_JSON');
  assert.deepEqual([badTarget.failures[0].fileRole, badTarget.failures[0].line, badTarget.failures[0].recordIndex], ['target', 21, 20]);
  assert.ok(!JSON.stringify(badTarget).includes('SECRETPAYLOAD'));
  const badSource = await verify('{', good, { requiredFields: ['sequence'] });
  assert.equal(badSource.source, null);
  assert.equal(badSource.target.recordCount, 20);
});

test('limits fail loudly instead of shortening the scan', async () => {
  const text = jsonl(SOURCE);
  for (const limits of [{ bytes: 100 }, { records: 19 }, { fields: 2 }, { lengthBuckets: 10 }]) {
    const report = await verify(text, text, {}, { limits });
    assert.equal(report.errorCode, 'RESOURCE_LIMIT_EXCEEDED', JSON.stringify(limits));
    assert.match(report.error, new RegExp(`limit of ${Object.values(limits)[0]}\\b`));
  }
  assert.equal((await verify(text, text, {}, { limits: { records: 20, fields: 3, bytes: Buffer.byteLength(text) } })).status, 'ok');
  const nested = jsonl([{ s: 'x', deep: { a: { b: 1 } } }]);
  assert.equal((await verify(nested, nested, {}, { limits: { nesting: 2 } })).errorCode, 'RESOURCE_LIMIT_EXCEEDED');
  const header = `${'n'.repeat(300)}\nx\n`;
  assert.equal((await verify(header, header, {}, { formats: ['csv', 'csv'] })).errorCode, 'RESOURCE_LIMIT_EXCEEDED');
});

test('failure details are capped and say so; counts stay exhaustive', async () => {
  const wide = Object.fromEntries(Array.from({ length: 100 }, (_, index) => [`f${index}`, 'x']));
  const report = await verify(jsonl([wide]), jsonl([{}]));
  assert.equal(report.failures.length, 128);
  assert.equal(report.failuresOmitted, 73, '100 missing fields, 100 field ratios and the aggregate ratio');
  assert.equal(report.checks.filter((check) => check.name === 'field_complete' && !check.passed).length, 100);
});

test('a file that changes during the read is rejected', async (t) => {
  const text = jsonl(SOURCE);
  const open = fs.open;
  t.after(() => { fs.open = open; });
  for (const change of [(path) => fs.appendFile(path, '{"sequence":"late"}\n'), async (path) => { await fs.writeFile(`${path}.new`, text); await fs.rename(`${path}.new`, path); }]) {
    fs.open = async (path, ...rest) => {
      const handle = await open.call(fs, path, ...rest);
      if (!String(path).endsWith('target.jsonl')) return handle;
      const read = handle.read.bind(handle);
      let done = false;
      handle.read = async (...args) => {
        const result = await read(...args);
        if (!done) { done = true; fs.open = open; await change(path); }
        return result;
      };
      return handle;
    };
    const report = await verify(text, text);
    assert.equal(report.errorCode, 'FILE_CHANGED_DURING_READ');
    assert.equal(report.target, null);
  }
});

/* ── MCP boundary ── */

async function withClient({ roots, envelope }, callback) {
  const previous = { HELA_ALLOWED_ROOTS: process.env.HELA_ALLOWED_ROOTS, ALLOWED_ROOTS: process.env.ALLOWED_ROOTS, HELA_ENVELOPE: process.env.HELA_ENVELOPE };
  const set = (values) => { for (const [key, value] of Object.entries(values)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } };
  set({ HELA_ALLOWED_ROOTS: roots?.join(':'), ALLOWED_ROOTS: undefined, HELA_ENVELOPE: envelope ? 'true' : undefined });
  const client = new Client({ name: 'dataset-integrity', version: '1.0.0' });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  try {
    await Promise.all([new FileSystemMCPServer().createMcpServer().connect(serverTransport), client.connect(clientTransport)]);
    await callback(async (args) => {
      const result = await client.callTool({ name: 'verify_dataset_integrity', arguments: args });
      assert.ok(result.content.every((item) => item.type === 'text' && typeof item.text === 'string'), 'no malformed content');
      const body = JSON.parse(result.content[0].text);
      assert.deepEqual(body, JSON.parse(JSON.stringify(result.structuredContent)));
      const report = envelope ? body.data : body;
      for (const key of ['status', 'success', 'ok', 'error']) assert.deepEqual(body[key], report[key], key);
      assert.equal(result.isError, report.ok ? undefined : true);
      assert.equal(report.status, report.ok ? 'ok' : 'failed');
      if (envelope) assert.deepEqual(body.sideEffects, []);
      return report;
    }, client);
  } finally {
    await client.close();
    set(previous);
  }
}

for (const envelope of [false, true]) {
  test(`MCP: pass, mismatch and every refusal share one shape (envelope ${envelope ? 'on' : 'off'})`, async () => {
    const root = join(base, `root-${envelope}`);
    const outside = join(base, `outside-${envelope}`);
    await fs.mkdir(root);
    await fs.mkdir(outside);
    const at = (name) => join(root, name);
    await fs.writeFile(at('source.jsonl'), jsonl(SOURCE));
    await fs.writeFile(at('good.jsonl'), jsonl(SOURCE));
    await fs.writeFile(at('stripped.jsonl'), jsonl(SOURCE.map(({ sequence, ...rest }) => rest)));
    await fs.writeFile(at('broken.jsonl'), '{');
    await fs.writeFile(join(outside, 'secret.jsonl'), jsonl(SOURCE));
    await fs.symlink(join(outside, 'secret.jsonl'), at('link.jsonl'));
    await fs.symlink(outside, at('linked'));
    await fs.symlink(at('good.jsonl'), at('inner-link.jsonl'));
    await fs.link(at('source.jsonl'), at('hardlink.jsonl'));
    await fs.mkdir(at('directory.jsonl'));
    execFileSync('mkfifo', [at('fifo.jsonl')]);
    const listing = (await fs.readdir(root)).sort();

    await withClient({ roots: [root], envelope }, async (call) => {
      const pair = (source, target, extra = {}) => call({ sourcePath: source, targetPath: target, ...extra });
      const source = at('source.jsonl');

      const good = await pair(source, at('good.jsonl'), { requiredFields: ['sequence'], minPayloadRatio: 1, prev: { status: 'ok', stdout: 'x' } });
      assert.equal(good.ok, true, 'the prev argument a pipe injects is ignored');
      assert.equal((await pair(source, at('inner-link.jsonl'))).ok, true, 'a link that stays inside the root is fine');

      const stripped = await pair(source, at('stripped.jsonl'), { requiredFields: ['sequence'] });
      assert.equal(stripped.target.fields.sequence.missingCount, 20);
      assert.ok(stripped.error.includes('sequence'));

      const refusals = [
        ['MALFORMED_JSON', source, at('broken.jsonl')],
        ['FILE_NOT_FOUND', source, at('absent.jsonl')],
        ['NOT_A_REGULAR_FILE', source, at('directory.jsonl')],
        ['NOT_A_REGULAR_FILE', source, at('fifo.jsonl')],
        ['UNSUPPORTED_FORMAT', source, at('target.jsonl.gz')],
        ['SAME_INPUT_FILE', source, source],
        ['SAME_INPUT_FILE', source, at('hardlink.jsonl')],
        ['PATH_DENIED', source, join(outside, 'secret.jsonl')],
        ['PATH_DENIED', join(outside, 'secret.jsonl'), source],
        ['PATH_DENIED', source, at('link.jsonl')],
        ['PATH_DENIED', source, at('linked/secret.jsonl')],
        ['PATH_DENIED', source, join(root, '..', `outside-${envelope}`, 'secret.jsonl')],
      ];
      for (const [code, from, to] of refusals) {
        const report = await pair(from, to);
        assert.equal(report.errorCode, code, `${to}: ${report.error}`);
        assert.equal(report.ok, false);
      }

      const invalid = [
        {}, { sourcePath: source },
        ...[[], ['a', 'a'], [' '], ['x'.repeat(257)], Array.from({ length: 129 }, (_, index) => `f${index}`), 'sequence']
          .map((requiredFields) => ({ sourcePath: source, targetPath: at('good.jsonl'), requiredFields })),
        ...[-0.1, 1.1, '0.5', null].map((minPayloadRatio) => ({ sourcePath: source, targetPath: at('good.jsonl'), minPayloadRatio })),
        ...[-1, 1.5, 2 ** 53, '1', null].map((allowRowDelta) => ({ sourcePath: source, targetPath: at('good.jsonl'), allowRowDelta })),
      ];
      for (const args of invalid) {
        const report = await call(args);
        assert.equal(report.errorCode, 'INVALID_ARGUMENTS', JSON.stringify(args).slice(0, 120));
        assert.equal(report.options, null);
      }
      if (process.getuid?.() !== 0) {
        await fs.chmod(at('good.jsonl'), 0o000);
        assert.equal((await pair(source, at('good.jsonl'))).errorCode, 'ACCESS_DENIED');
        await fs.chmod(at('good.jsonl'), 0o644);
      }
    });
    assert.deepEqual((await fs.readdir(root)).sort(), listing, 'the verifier writes nothing');
  });
}

test('MCP: blank and NUL paths are invalid arguments', async () => {
  await withClient({}, async (call) => {
    for (const sourcePath of ['', ' ', 'a\0b.json']) {
      assert.equal((await call({ sourcePath, targetPath: 'b.json' })).errorCode, 'INVALID_ARGUMENTS', JSON.stringify(sourcePath));
    }
  });
});

test('MCP: the tool is advertised read-only and its schema accepts pipe extras', async () => {
  await withClient({}, async (_call, client) => {
    const { tools } = await client.listTools();
    assert.equal(tools.length, 17);
    const tool = tools.find((entry) => entry.name === 'verify_dataset_integrity');
    assert.deepEqual(tool.annotations, { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });
    assert.deepEqual(tool.inputSchema.required, ['sourcePath', 'targetPath']);
    assert.notEqual(tool.inputSchema.additionalProperties, false);
    const defaults = VerifyDatasetIntegritySchema.parse({ sourcePath: 'a', targetPath: 'b' });
    for (const [name, schema] of Object.entries(tool.inputSchema.properties)) {
      if ('default' in schema) assert.equal(schema.default, defaults[name], name);
    }
  });
});
