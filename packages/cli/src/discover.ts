/** Capability auto-discovery: find project skill directories (those containing `SKILL.md`). */
import { existsSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';

export const DEFAULT_DISCOVERY_ROOTS = ['.agents/skills', '.claude/skills', 'skills'] as const;

const SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', '.skillforge']);
const MAX_DEPTH = 8;

function walk(dir: string, depth: number, out: Set<string>): void {
  if (existsSync(path.join(dir, 'SKILL.md'))) {
    out.add(dir);
    return; // a skill's own subfolders (references/, scripts/) are part of that skill
  }
  if (depth >= MAX_DEPTH) return;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    // Dirent.isDirectory() is false for symlinks, so links out of the project are never followed.
    if (e.isDirectory() && !SKIP_DIRS.has(e.name)) walk(path.join(dir, e.name), depth + 1, out);
  }
}

/**
 * Recursively finds skill directories under the default roots plus any configured `discoveryRoots`
 * (resolved against `cwd`), skipping `.git`, `node_modules`, `dist` and `.skillforge`.
 * Returns absolute, de-duplicated paths in deterministic (sorted) order.
 */
export function discoverSkillDirs(cwd: string, configuredRoots: readonly string[] = []): string[] {
  const found = new Set<string>();
  for (const root of [...DEFAULT_DISCOVERY_ROOTS, ...configuredRoots]) {
    const abs = path.resolve(cwd, root);
    if (!existsSync(abs) || !statSync(abs).isDirectory()) continue;
    walk(abs, 0, found);
  }
  return [...found].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}
