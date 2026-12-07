/** Shared command helpers: path resolution, multi-dir ingestion, cheap failure returns. */
import { resolve } from 'node:path';
import { ingestSkillDir, type CapabilityIR } from '@skillforge/ir';
import type { CliIo } from '../io.js';

export function resolvePath(cwd: string, p: string): string {
  return resolve(cwd, p);
}

/** Ingests every dir and records its absolute root keyed by IR slug (for low-level raw-text scans). */
export async function ingestDirs(dirs: string[], cwd: string): Promise<{ irs: CapabilityIR[]; roots: Record<string, string> }> {
  const irs: CapabilityIR[] = [];
  const roots: Record<string, string> = {};
  for (const d of dirs) {
    const root = resolvePath(cwd, d);
    const ir = await ingestSkillDir(root);
    irs.push(ir);
    roots[ir.identity.slug] = root;
  }
  return { irs, roots };
}

/** Writes an error to stderr and returns the usage/runtime exit code. */
export function fail(io: CliIo, message: string): 1 {
  io.stderr.write(`error: ${message}\n`);
  return 1;
}
