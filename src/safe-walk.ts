import { constants, promises as fs } from 'fs';
import { join } from 'path';
import { Minimatch, braceExpand } from 'minimatch';
import { assertContained, type WorkspacePolicy } from './policy.js';

const MAX_PATTERN_LENGTH = 1024;
const MAX_PATTERN_ALTERNATIVES = 1000;
const PARENT_SEGMENT = /(^|[\\/(|])\.\.($|[\\/)|])/;

export class InvalidPatternError extends Error {
  readonly code = 'INVALID_PATTERN';
  constructor(reason: string) {
    super(`INVALID_PATTERN: ${reason}`);
    this.name = 'InvalidPatternError';
  }
}

export interface EntryMatcher {
  matches(relativePath: string, isDirectory: boolean): boolean;
  /** False when nothing below this directory can match, so it need not be read. */
  mayContain(relativeDirectory: string): boolean;
}

/**
 * Compiles a glob that only ever filters names produced by the walker. It
 * performs no I/O, so syntax that slips past the checks below still cannot
 * name anything outside the walked directory.
 */
export function compilePattern(pattern: string, options: { includeHidden: boolean; caseSensitive: boolean }): EntryMatcher {
  if (pattern.length > MAX_PATTERN_LENGTH) throw new InvalidPatternError(`pattern is longer than ${MAX_PATTERN_LENGTH} characters`);
  if (pattern.includes('\0')) throw new InvalidPatternError('pattern contains NUL');
  const alternatives = braceExpand(pattern, { braceExpandMax: MAX_PATTERN_ALTERNATIVES + 1 });
  if (alternatives.length > MAX_PATTERN_ALTERNATIVES) throw new InvalidPatternError(`pattern expands to more than ${MAX_PATTERN_ALTERNATIVES} alternatives`);
  for (const candidate of [pattern, ...alternatives]) {
    if (/^([\\/]|[A-Za-z]:)/.test(candidate)) throw new InvalidPatternError('pattern must be relative to the directory');
    if (PARENT_SEGMENT.test(candidate)) throw new InvalidPatternError("pattern must not contain '..' segments");
  }

  const matchers = alternatives.map(alternative => {
    const relative = alternative.replace(/^(\.\/+)+/, '');
    return {
      directoriesOnly: relative.endsWith('/'),
      glob: new Minimatch(relative.replace(/\/+$/, ''), {
        dot: options.includeHidden,
        nocase: !options.caseSensitive,
        nobrace: true,
        nocomment: true,
        nonegate: true,
      }),
    };
  });
  return {
    matches: (path, isDirectory) => matchers.some(({ glob, directoriesOnly }) => (isDirectory || !directoriesOnly) && glob.match(path)),
    mayContain: path => matchers.some(({ glob }) => glob.match(path, true)),
  };
}

export interface ScanLimits {
  entries: number;
  files: number;
  matches: number;
  fileBytes: number;
  responseBytes: number;
  milliseconds: number;
}

export const UNLIMITED_SCAN: ScanLimits = {
  entries: Infinity, files: Infinity, matches: Infinity, fileBytes: Infinity, responseBytes: Infinity, milliseconds: Infinity,
};

/** Bounds for scans a client can trigger by only reading a resource. */
export const RESOURCE_SCAN_LIMITS: ScanLimits = {
  entries: 10_000, files: 1_000, matches: 10_000, fileBytes: 1024 * 1024, responseBytes: 8 * 1024 * 1024, milliseconds: 5_000,
};

/** Shared accounting for one scan; the first limit hit stops it and is reported. */
export class ScanBudget {
  limitReached: keyof ScanLimits | undefined;
  unreadable = 0;
  oversized = 0;
  private readonly used = { entries: 0, files: 0, matches: 0, responseBytes: 0 };
  private readonly startedAt = Date.now();

  constructor(readonly limits: ScanLimits = UNLIMITED_SCAN) {}

  spend(kind: keyof ScanBudget['used'], amount = 1): boolean {
    if (this.expired()) return false;
    if (this.used[kind] + amount > this.limits[kind]) {
      this.limitReached = kind;
      return false;
    }
    this.used[kind] += amount;
    return true;
  }

  expired(): boolean {
    if (!this.limitReached && Date.now() - this.startedAt > this.limits.milliseconds) this.limitReached = 'milliseconds';
    return this.limitReached !== undefined;
  }
}

export interface WalkedEntry {
  /** Canonical path to use for I/O. */
  path: string;
  /** Path relative to the walked directory, with forward slashes. */
  relative: string;
  isDirectory: boolean;
}

/**
 * Yields the matching descendants of `root` (a canonical directory). Links are
 * skipped before descent, and every directory read and entry yielded is
 * re-resolved, so the walk stays below `root` and inside the policy.
 */
export async function* walkMatches(
  root: string,
  matcher: EntryMatcher,
  policy: WorkspacePolicy,
  budget: ScanBudget,
  maxDepth = Infinity,
): AsyncGenerator<WalkedEntry> {
  const pending: Array<{ path: string; relative: string; depth: number }> = [{ path: root, relative: '', depth: 0 }];
  const unlinked = async (path: string): Promise<boolean> => await assertContained(policy, path) === path;

  for (let directory = pending.pop(); directory; directory = pending.pop()) {
    if (budget.expired()) return;
    let handle;
    try {
      if (!await unlinked(directory.path)) { budget.unreadable++; continue; }
      handle = await fs.opendir(directory.path);
    } catch {
      budget.unreadable++;
      continue;
    }
    try {
      for await (const entry of handle) {
        if (!budget.spend('entries')) return;
        if (entry.isSymbolicLink()) continue;
        const path = join(directory.path, entry.name);
        const relative = directory.relative ? `${directory.relative}/${entry.name}` : entry.name;
        const isDirectory = entry.isDirectory();
        if (isDirectory && directory.depth + 1 < maxDepth && matcher.mayContain(relative)) {
          pending.push({ path, relative, depth: directory.depth + 1 });
        }
        if (!matcher.matches(relative, isDirectory)) continue;
        if (await unlinked(path).catch(() => false)) yield { path, relative, isDirectory };
        else budget.unreadable++;
      }
    } catch {
      budget.unreadable++;
    }
  }
}

/** Text of a regular file, or undefined when it exceeds the limit. Never follows a final link or blocks on a FIFO. */
export async function readRegularFile(path: string, maxBytes: number): Promise<string | undefined> {
  const handle = await fs.open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) throw new Error('Not a regular file');
    return stats.size > maxBytes ? undefined : await handle.readFile('utf8');
  } finally {
    await handle.close();
  }
}
