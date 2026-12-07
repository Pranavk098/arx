import { cpSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ingestSkillDir, type CapabilityIR } from '@skillforge/ir';

export const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
export const GATE3 = path.join(REPO_ROOT, 'spike', 'gate3');
export const FIXTURES_DIR = path.join(GATE3, 'fixtures');
export const DECOYS_DIR = path.join(GATE3, 'decoys');

/** Repository SPDX ids recorded in spike/gate3/fixtures/MANIFEST.json (decoys are unlicensed). */
export const FIXTURE_SPDX: Record<string, string | null> = {
  ponytail: 'MIT',
  'superpowers-tdd': 'MIT',
  caveman: 'Apache-2.0',
  'web-design-guidelines': null,
  'deploy-to-vercel': null,
  'sql-database-assistant': 'MIT',
  'pdf-invoice-parser': null,
};

export const NOW = new Date('2026-12-07T00:00:00.000Z');

export function skillDir(name: string): string {
  return path.join(name === 'pdf-invoice-parser' ? DECOYS_DIR : FIXTURES_DIR, name);
}

export async function ingest(name: string, spdx: string | null = FIXTURE_SPDX[name] ?? null): Promise<CapabilityIR> {
  return ingestSkillDir(skillDir(name), { repoSpdx: spdx, now: NOW });
}

/** Copies a pinned fixture to a fresh temp dir (the "customer's local copy"). */
export function localCopy(name: string): string {
  const dir = path.join(mkdtempSync(path.join(tmpdir(), 'sf-hardener-')), name);
  cpSync(skillDir(name), dir, { recursive: true });
  return dir;
}
