import { promises as fs, realpathSync, statSync } from 'fs';
import { basename, dirname, resolve, sep } from 'path';

/**
 * Membrane workspace policy (P0-A1).
 *
 * Opt-in root containment for filesystem tools and resources. When neither
 * HELA_ALLOWED_ROOTS nor ALLOWED_ROOTS is set, the server keeps its
 * historical full-access behavior (solo-operator default) and logs that
 * fact once at startup. When roots are configured, every path that is read or
 * written must resolve inside one of them — symlink-aware via realpath, so
 * `..` and symlink escapes are denied. A configured but unusable value is a
 * startup error, never full access.
 *
 * Checks and the I/O that follows are separate system calls. Node offers no
 * openat2-style resolution, so a hostile local process that swaps a parent
 * directory in between is not fully excluded.
 */

export class PolicyDeniedError extends Error {
  constructor(path: string, reason = 'escapes configured workspace roots') {
    super(`path '${path}' ${reason}`);
    this.name = 'PolicyDeniedError';
  }
}

export interface WorkspacePolicy {
  readonly enforced: boolean;
  readonly roots: readonly string[];
}

let loggedProfile = false;

function logProfileOnce(message: string): void {
  if (loggedProfile) return;
  loggedProfile = true;
  console.error(`[membrane-policy] ${message}`);
}

function canonicalRoot(variable: string, root: string): string {
  try {
    const canon = realpathSync(resolve(root));
    if (statSync(canon).isDirectory()) return canon;
  } catch (error) {
    throw new Error(`${variable}: workspace root '${root}' cannot be resolved (${(error as NodeJS.ErrnoException).code ?? 'unknown error'})`);
  }
  throw new Error(`${variable}: workspace root '${root}' is not a directory`);
}

/** HELA_ALLOWED_ROOTS wins over its alias ALLOWED_ROOTS; an empty string counts as unset. */
export function loadWorkspacePolicy(): WorkspacePolicy {
  const variable = process.env['HELA_ALLOWED_ROOTS'] ? 'HELA_ALLOWED_ROOTS' : 'ALLOWED_ROOTS';
  const raw = process.env[variable];
  if (!raw) {
    logProfileOnce('no workspace roots configured — full-access profile (by design)');
    return Object.freeze({ enforced: false, roots: Object.freeze([]) });
  }
  const configured = raw.split(':').map(root => root.trim()).filter(root => root.length > 0);
  if (configured.length === 0) throw new Error(`${variable} is set but names no workspace root`);
  const roots = [...new Set(configured.map(root => canonicalRoot(variable, root)))];
  logProfileOnce(`enforcing workspace roots: ${roots.join(', ')}`);
  return Object.freeze({ enforced: true, roots: Object.freeze(roots) });
}

function isMissing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException).code === 'ENOENT';
}

/**
 * Canonical location of a path whose tail may not exist yet. Only a genuinely
 * missing component counts as absent: permission, loop and I/O errors
 * propagate, and a dangling link is refused because creating it would write
 * wherever the link points.
 */
async function canonical(target: string): Promise<string> {
  const missing: string[] = [];
  let cursor = resolve(target);
  for (;;) {
    try {
      return resolve(await fs.realpath(cursor), ...missing);
    } catch (error) {
      if (!isMissing(error)) throw error;
    }
    const exists = await fs.lstat(cursor).then(() => true, error => {
      if (isMissing(error)) return false;
      throw error;
    });
    if (exists) throw new PolicyDeniedError(target, 'goes through a dangling symbolic link');
    const parent = dirname(cursor);
    if (parent === cursor) return resolve(cursor, ...missing);
    missing.unshift(basename(cursor));
    cursor = parent;
  }
}

/** True when `target` is `root` or below it; both must already be canonical. */
export function isInside(target: string, root: string): boolean {
  return target === root || target.startsWith(root.endsWith(sep) ? root : root + sep);
}

export async function assertContained(policy: WorkspacePolicy, target: string): Promise<string> {
  if (!target || target.includes('\0')) throw new PolicyDeniedError(target.replace(/\0/g, '\\0'), 'is empty or contains NUL');
  const canon = await canonical(target);
  if (!policy.enforced || policy.roots.some(root => isInside(canon, root))) return canon;
  throw new PolicyDeniedError(target);
}

/** Directories an unscoped scan may cover: the outermost configured roots, or the working directory without roots. */
export async function scanRoots(policy: WorkspacePolicy): Promise<string[]> {
  if (!policy.enforced) return [await fs.realpath(process.cwd())];
  const outermost = policy.roots.filter(root => !policy.roots.some(other => other !== root && isInside(root, other)));
  return Promise.all(outermost.map(root => assertContained(policy, root)));
}

/** Capability risk metadata per tool (P0-A6 contract, Membrane facet). */
export type MembraneRisk = 'read' | 'write' | 'destructive';
export const TOOL_RISK: Record<string, { risk: MembraneRisk; idempotent: boolean }> = {
  read_file: { risk: 'read', idempotent: true },
  get_file_info: { risk: 'read', idempotent: true },
  list_directory: { risk: 'read', idempotent: true },
  find_files: { risk: 'read', idempotent: true },
  search_in_files: { risk: 'read', idempotent: true },
  compare_files: { risk: 'read', idempotent: true },
  verify_dataset_integrity: { risk: 'read', idempotent: true },
  get_directory_size: { risk: 'read', idempotent: true },
  watch_file: { risk: 'read', idempotent: true },
  stop_watching: { risk: 'read', idempotent: true },
  write_file: { risk: 'write', idempotent: false },
  copy_file: { risk: 'write', idempotent: false },
  move_file: { risk: 'write', idempotent: false },
  create_directory: { risk: 'write', idempotent: false },
  archive_files: { risk: 'write', idempotent: false },
  extract_archive: { risk: 'write', idempotent: false },
  delete_file: { risk: 'destructive', idempotent: false },
};

/** Path-bearing argument keys per tool. */
const TOOL_PATH_KEYS: Record<string, string[]> = {
  read_file: ['path'],
  write_file: ['path'],
  copy_file: ['source', 'destination'],
  move_file: ['source', 'destination'],
  delete_file: ['path'],
  get_file_info: ['path'],
  create_directory: ['path'],
  list_directory: ['path'],
  find_files: ['directory'],
  search_in_files: ['directory'],
  watch_file: ['path'],
  stop_watching: ['path'],
  compare_files: ['file1', 'file2'],
  verify_dataset_integrity: ['sourcePath', 'targetPath'],
  archive_files: ['files', 'archivePath'],
  extract_archive: ['archivePath', 'destination'],
  get_directory_size: ['path'],
};

/** `..` after a link means something else to the kernel than to a lexical check, so it never reaches I/O. */
function withoutParentSegments(path: string): string {
  return path.split(/[\\/]/).includes('..') ? resolve(path) : path;
}

/**
 * Enforce the workspace policy for one tool call on its parsed arguments and
 * return the arguments to execute with. A no-op when the policy is not
 * enforced (full-access profile). Throws PolicyDeniedError on escape.
 */
export async function policyCheck<T extends Record<string, unknown>>(policy: WorkspacePolicy, tool: string, args: T): Promise<T> {
  if (!policy.enforced) return args;
  const checked: Record<string, unknown> = { ...args };
  const check = async (path: unknown): Promise<string> => {
    if (typeof path !== 'string') throw new PolicyDeniedError(String(path), 'is not a string');
    const target = withoutParentSegments(path);
    await assertContained(policy, target);
    return target;
  };
  for (const key of TOOL_PATH_KEYS[tool] ?? []) {
    const value = args[key];
    checked[key] = Array.isArray(value) ? await Promise.all(value.map(check)) : await check(value);
  }
  return checked as T;
}
