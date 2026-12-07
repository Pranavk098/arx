/** Shared fixtures + an injectable-io helper for the CLI test suites. */
import { cpSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { CliIo } from '../src/io.js';

export const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
export const FIXTURES = path.join(REPO_ROOT, 'spike', 'gate3', 'fixtures');
export const ADVERSARIAL = path.join(REPO_ROOT, 'spike', 'gate3', 'adversarial');
export const DECOYS = path.join(REPO_ROOT, 'spike', 'gate3', 'decoys');

export function fixture(name: string): string {
  return path.join(FIXTURES, name);
}

export function makeIo(overrides: Partial<CliIo> = {}) {
  let out = '';
  let err = '';
  const io: CliIo = {
    stdout: { write: (s: string) => void (out += s) },
    stderr: { write: (s: string) => void (err += s) },
    cwd: REPO_ROOT,
    ...overrides,
  };
  return { io, out: () => out, err: () => err };
}

const tempDirs: string[] = [];

export function tmpDir(prefix: string): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

/** Copies a pinned fixture to a fresh temp dir (the "customer's local copy"). */
export function localCopy(name: string): string {
  const dir = path.join(tmpDir('sf-copy-'), name);
  cpSync(fixture(name), dir, { recursive: true });
  return dir;
}

export function cleanupTempDirs(): void {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
}
