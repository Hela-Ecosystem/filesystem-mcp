import { constants, promises as fs, type Stats } from 'fs';
import { dirname, join } from 'path';
import { Transform, type Readable } from 'stream';
import { pipeline } from 'stream/promises';
import { assertContained, type WorkspacePolicy } from './policy.js';

export interface ExtractionLimits {
  entries: number;
  memberBytes: number;
  totalBytes: number;
}

export const EXTRACTION_LIMITS: ExtractionLimits = {
  entries: 10_000,
  memberBytes: 128 * 1024 * 1024,
  totalBytes: 512 * 1024 * 1024,
};

export interface ExtractionResult {
  entries: string[];
  skipped: Array<{ entry: string; reason: string }>;
}

interface ZipMember {
  path: string;
  flags: number;
  uncompressedSize: number;
  externalFileAttributes: number;
  stream(): Readable;
}

const ENCRYPTED_FLAG = 0x1;
const FILE_TYPE_MASK = 0o170000;
const REGULAR_FILE = 0o100000;
const DIRECTORY = 0o040000;

class SkipEntry extends Error {}

/** Path components of a member that is safe to create, or a thrown SkipEntry naming the reason. */
function memberSegments(member: ZipMember): { segments: string[]; isDirectory: boolean } {
  const { path } = member;
  if (!path || path.includes('\0')) throw new SkipEntry('invalid name');
  if (path.includes('\\')) throw new SkipEntry('ambiguous path separator');
  if (path.startsWith('/') || /^[A-Za-z]:/.test(path)) throw new SkipEntry('path traversal (absolute path)');

  const isDirectory = path.endsWith('/');
  const parts = path.replace(/\/$/, '').split('/');
  if (parts.includes('..')) throw new SkipEntry('path traversal');
  if (parts.includes('')) throw new SkipEntry('ambiguous path separator');
  const segments = parts.filter(part => part !== '.');
  if (segments.length === 0 && !isDirectory) throw new SkipEntry('invalid name');

  // Archives written without Unix attributes carry no type bits at all.
  const type = (member.externalFileAttributes >>> 16) & FILE_TYPE_MASK;
  if (type !== 0 && type !== (isDirectory ? DIRECTORY : REGULAR_FILE)) throw new SkipEntry('link or special file entry');
  if (isDirectory && member.uncompressedSize !== 0) throw new SkipEntry('directory entry with content');
  if (member.flags & ENCRYPTED_FLAG) throw new SkipEntry('encrypted entry');
  return { segments, isDirectory };
}

async function lstatOrUndefined(path: string): Promise<Stats | undefined> {
  try {
    return await fs.lstat(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw error;
  }
}

/** Creates one directory level at a time, because a recursive mkdir follows links that are already there. */
async function ensureDirectory(path: string): Promise<void> {
  let stats = await lstatOrUndefined(path);
  if (!stats) {
    await ensureDirectory(dirname(path));
    await fs.mkdir(path).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'EEXIST') throw error;
    });
    stats = await fs.lstat(path);
  }
  if (stats.isSymbolicLink()) throw new SkipEntry('destination path contains a symbolic link');
  if (!stats.isDirectory()) throw new SkipEntry('destination path contains a file where a directory is needed');
}

async function createExclusive(path: string): Promise<fs.FileHandle> {
  try {
    return await fs.open(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW ?? 0), 0o666);
  } catch (error) {
    const { code } = error as NodeJS.ErrnoException;
    if (code === 'EEXIST' || code === 'ELOOP') throw new SkipEntry('destination already exists');
    throw error;
  }
}

/** Removes files this extraction created, leaving alone anything that has replaced them since. */
async function removeCreated(created: Array<{ path: string; dev: number; ino: number }>): Promise<void> {
  for (const { path, dev, ino } of created) {
    const stats = await lstatOrUndefined(path).catch(() => undefined);
    if (stats && stats.dev === dev && stats.ino === ino) await fs.unlink(path).catch(() => {});
  }
}

/**
 * Extracts a ZIP file below `destination`. Members are judged before anything is written; unsafe ones and ones that
 * would replace an existing file are skipped with a reason. Exceeding a limit, or a damaged member, fails the whole
 * extraction and removes the files it had created.
 */
export async function extractZip(
  archivePath: string,
  destination: string,
  policy: WorkspacePolicy,
  limits: ExtractionLimits = EXTRACTION_LIMITS,
): Promise<ExtractionResult> {
  const archive = await assertContained(policy, archivePath);
  const root = await assertContained(policy, destination);
  if ((await lstatOrUndefined(destination.replace(/(?<=.)[\\/]+$/, '')))?.isSymbolicLink()) {
    throw new Error('Destination is a symbolic link');
  }

  const unzipper = await import('unzipper');
  const members = (await unzipper.Open.file(archive)).files as unknown as ZipMember[];
  if (members.length > limits.entries) throw new Error(`Archive has more than ${limits.entries} entries`);

  const skipped: ExtractionResult['skipped'] = [];
  const accepted: Array<{ member: ZipMember; segments: string[]; isDirectory: boolean }> = [];
  const seen = new Set<string>();
  for (const member of members) {
    try {
      const { segments, isDirectory } = memberSegments(member);
      const name = segments.join('/');
      if (!isDirectory && seen.has(name)) throw new SkipEntry('duplicate entry');
      if (!isDirectory) seen.add(name);
      accepted.push({ member, segments, isDirectory });
    } catch (error) {
      if (!(error instanceof SkipEntry)) throw error;
      skipped.push({ entry: member.path, reason: error.message });
    }
  }

  const entries: string[] = [];
  const created: Array<{ path: string; dev: number; ino: number }> = [];
  let totalBytes = 0;
  try {
    await ensureDirectory(root);
    for (const { member, segments, isDirectory } of accepted) {
      try {
        const target = join(root, ...segments);
        const parent = isDirectory ? target : dirname(target);
        await ensureDirectoriesBelow(root, isDirectory ? segments : segments.slice(0, -1));
        if (await assertContained(policy, parent) !== parent) throw new SkipEntry('destination path contains a symbolic link');
        if (isDirectory) continue;

        const handle = await createExclusive(target);
        const { dev, ino } = await handle.stat();
        created.push({ path: target, dev, ino });
        let memberBytes = 0;
        const limiter = new Transform({
          transform(chunk: Buffer, _encoding, done) {
            memberBytes += chunk.length;
            totalBytes += chunk.length;
            if (memberBytes > limits.memberBytes) done(new Error(`Entry '${member.path}' expands beyond ${limits.memberBytes} bytes`));
            else if (totalBytes > limits.totalBytes) done(new Error(`Archive expands beyond ${limits.totalBytes} bytes`));
            else done(null, chunk);
          },
        });
        await pipeline(member.stream(), limiter, handle.createWriteStream());
        entries.push(member.path);
      } catch (error) {
        if (!(error instanceof SkipEntry)) throw error;
        skipped.push({ entry: member.path, reason: error.message });
      }
    }
  } catch (error) {
    await removeCreated(created);
    throw error;
  }
  return { entries, skipped };
}

/** Checks every component below `root`, so a link that is already in the destination is refused rather than followed. */
async function ensureDirectoriesBelow(root: string, segments: string[]): Promise<void> {
  let path = root;
  for (const segment of segments) {
    path = join(path, segment);
    await ensureDirectory(path);
  }
}
