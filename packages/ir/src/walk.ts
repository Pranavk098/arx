import { lstat, readdir } from 'node:fs/promises';
import path from 'node:path';
import { IngestError } from './errors.js';

/** Directory names never treated as part of a capability. */
export const IGNORED_DIRS: ReadonlySet<string> = new Set(['.git', 'node_modules']);

/**
 * Recursively lists regular files under `root` as sorted POSIX-relative paths.
 * Symlinks fail closed: they could point outside the capability root.
 */
export async function listFiles(root: string): Promise<string[]> {
  const out: string[] = [];
  async function walk(rel: string): Promise<void> {
    const entries = await readdir(path.join(root, rel), { withFileTypes: true });
    for (const e of entries) {
      const childRel = rel ? `${rel}/${e.name}` : e.name;
      if (e.isSymbolicLink()) {
        throw new IngestError('SYMLINK_UNSUPPORTED', `symlinks are not ingested: ${childRel}`, childRel);
      }
      if (e.isDirectory()) {
        if (!IGNORED_DIRS.has(e.name)) await walk(childRel);
      } else if (e.isFile()) {
        out.push(childRel);
      }
    }
  }
  const st = await lstat(root).catch(() => null);
  if (!st?.isDirectory()) throw new IngestError('NOT_A_DIRECTORY', `not a directory: ${root}`, root);
  await walk('');
  return out.sort();
}
