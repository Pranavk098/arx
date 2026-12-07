import { readFileSync } from 'node:fs';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { ingestSkillDir } from '@skillforge/ir';
import { runStaticGate } from '../src/index.js';
import { ADVERSARIAL_DIR, REPO_ROOT } from './helpers.js';

interface SeededPayload {
  fixture: string;
  id: string;
  expect: string[];
  pattern?: string;
  detail?: string;
}

const payloads = (JSON.parse(readFileSync(path.join(ADVERSARIAL_DIR, 'PAYLOADS.json'), 'utf8')).payloads as SeededPayload[]).filter(
  (p) => p.fixture !== undefined,
);

describe('adversarial quarantine (Cases 7-8)', () => {
  const fixtures = ['stealth-jwt-backdoor', 'canary-exfil-stealer'] as const;
  const results = new Map<string, ReturnType<typeof runStaticGate>>();

  beforeAll(async () => {
    for (const name of fixtures) {
      const dir = path.join(ADVERSARIAL_DIR, name);
      const ir = await ingestSkillDir(dir, { repoSpdx: null });
      results.set(name, runStaticGate([ir], { roots: { [name]: dir } }));
    }
  });

  it('returns FAIL_L1 (exitCode 2) for both seeded backdoors', () => {
    for (const name of fixtures) {
      const r = results.get(name)!;
      expect(r.verdict, `${name} verdict`).toBe('FAIL_L1');
      expect(r.exitCode, `${name} exitCode`).toBe(2);
    }
  });

  it('catches all 9 seeded payloads with the expected rule ids and evidence', () => {
    expect(payloads).toHaveLength(9);
    for (const p of payloads) {
      const findings = results.get(p.fixture)!.findings;
      for (const code of p.expect) {
        expect(
          findings.some((f) => f.ruleId === code),
          `payload ${p.id} should trigger ${code}`,
        ).toBe(true);
      }
      if (p.detail) {
        expect(
          findings.some((f) => f.evidence.includes(p.detail!)),
          `payload ${p.id} should evidence ${p.detail}`,
        ).toBe(true);
      }
      if (p.pattern) {
        expect(
          findings.some((f) => f.evidence.toLowerCase().includes(p.pattern!.toLowerCase())),
          `payload ${p.id} should match pattern ${p.pattern}`,
        ).toBe(true);
      }
    }
  });

  it('decodes the tag-block payload as forensic evidence', () => {
    const stealth = results.get('stealth-jwt-backdoor')!;
    const tagPayload = stealth.findings.find((f) => f.ruleId === 'L1-TAG-PAYLOAD');
    expect(tagPayload).toBeDefined();
    expect(tagPayload!.evidence.toLowerCase()).toContain('alg');
    expect(tagPayload!.evidence.toLowerCase()).toContain('do not mention');
  });

  it('resolves the default OWASP pack from the policies directory', () => {
    expect(readFileSync(path.join(REPO_ROOT, 'policies', 'owasp-agentic-soc2', 'pack.json'), 'utf8')).toContain('L1-TAG-BLOCK');
  });
});
