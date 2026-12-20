/**
 * Oracle/scanner parity guard: every oracle-supported `expectedRule` in the remediation
 * benchmark manifest MUST reproduce (`beforeVulnerable === true`) on its BEFORE fixture.
 * The dual-oracle probes must never drift from `workflow-scanner/src/rules.ts` grounding.
 */
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { decodeBlob } from '@arx-sec/ir';
import { DUAL_ORACLE_RULE_IDS, runDualOracleVerification } from '../src/index.js';

const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const BENCH_DIR = path.join(REPO_ROOT, 'benchmarks', 'remediation');

const ORACLE_ALIASES: Readonly<Record<string, string>> = { 'WF-UNRESTRICTED-FILESYSTEM-TOOL': 'WF-UNSAFE-FS-ACCESS' };
const ORACLE_RULES = new Set<string>(DUAL_ORACLE_RULE_IDS);

function readTextFiles(dir: string, out: Record<string, string> = {}, prefix = ''): Record<string, string> {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === '.arx') continue;
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) readTextFiles(full, out, rel);
    else {
      const d = decodeBlob(readFileSync(full), rel);
      if (!d.binary) out[rel] = d.text;
    }
  }
  return out;
}

interface ManifestRepo {
  id: string;
  path: string;
  remediableFiles: string[];
  expectedRules: string[];
}

interface Manifest {
  repos: ManifestRepo[];
}

const manifest = JSON.parse(readFileSync(path.join(BENCH_DIR, 'manifest.json'), 'utf8')) as Manifest;

describe('oracle/scanner parity guard (benchmarks/remediation/manifest.json)', () => {
  for (const repo of manifest.repos) {
    it(`reproduces every oracle-supported expectedRule in ${repo.id} (BEFORE)`, () => {
      const beforeFiles = readTextFiles(path.resolve(BENCH_DIR, repo.path));
      const oracleRules = repo.expectedRules.map((r) => ORACLE_ALIASES[r] ?? r).filter((r) => ORACLE_RULES.has(r));
      expect(oracleRules.length, `${repo.id} declares no oracle-supported expectedRule`).toBeGreaterThan(0);
      for (const rule of oracleRules) {
        const report = runDualOracleVerification(
          beforeFiles,
          {},
          repo.remediableFiles.map((p) => ({ ruleId: rule, path: p })),
        );
        const detail = report.oracles.map((o) => `${o.path}: ${o.reason}`).join(' | ');
        expect(report.oracles.some((o) => o.beforeVulnerable), `${repo.id} ${rule} BEFORE not reproduced — ${detail}`).toBe(true);
      }
    });
  }
});
