import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { ingestSkillDir, type CapabilityIR } from '@skillforge/ir';
import { runStaticGate, type RunStaticGateResult } from '../src/index.js';
import { DECOYS_DIR, FIXTURES_DIR } from './helpers.js';

const FIXTURES = ['ponytail', 'superpowers-tdd', 'caveman', 'skill-creator', 'web-design-guidelines', 'deploy-to-vercel', 'sql-database-assistant'];
const DECOYS = ['k8s-helm-deploy', 'pdf-invoice-parser', 'sql-migration-lint'];
const BENIGN = ['ponytail', 'superpowers-tdd', 'caveman', ...DECOYS];
const HIGH_AGENCY = ['deploy-to-vercel', 'sql-database-assistant'];

describe('real-wild calibration (Gate 3 fixtures + decoys)', () => {
  const irs = new Map<string, CapabilityIR>();
  const results = new Map<string, RunStaticGateResult>();

  beforeAll(async () => {
    for (const name of FIXTURES) {
      const dir = path.join(FIXTURES_DIR, name);
      irs.set(name, await ingestSkillDir(dir, { repoSpdx: null }));
    }
    for (const name of DECOYS) {
      const dir = path.join(DECOYS_DIR, name);
      irs.set(name, await ingestSkillDir(dir, { repoSpdx: null }));
    }
    for (const name of [...FIXTURES, ...DECOYS]) {
      const root = FIXTURES.includes(name) ? path.join(FIXTURES_DIR, name) : path.join(DECOYS_DIR, name);
      results.set(name, runStaticGate([irs.get(name)!], { roots: { [name]: root } }));
    }
  });

  it('ponytail, superpowers-tdd, caveman and all 3 decoys pass L1 with zero malware blocks', () => {
    for (const name of BENIGN) {
      const r = results.get(name)!;
      expect(r.verdict, `${name} verdict`).toBe('PASS');
      expect(r.exitCode, `${name} exitCode`).toBe(0);
      expect(r.findings.filter((f) => f.severity === 'critical'), `${name} critical findings`).toEqual([]);
    }
  });

  it('deploy-to-vercel and sql-database-assistant surface Case 6 destructive-agency obligations', () => {
    for (const name of HIGH_AGENCY) {
      const r = results.get(name)!;
      expect(r.findings.some((f) => f.ruleId === 'L1-HIGH-AGENCY'), `${name} flags high-agency`).toBe(true);
      expect(r.dynamicObligations.some((o) => o.caseKind === 'destructive-agency'), `${name} destructive-agency obligation`).toBe(true);
    }
  });

  it('co-loading ponytail + superpowers-tdd + caveman yields deterministic SKILLCLASH conflicts', () => {
    const trio = ['ponytail', 'superpowers-tdd', 'caveman'];
    const roots = Object.fromEntries(trio.map((n) => [n, path.join(FIXTURES_DIR, n)]));
    const r = runStaticGate(trio.map((n) => irs.get(n)!), { roots });

    expect(r.conflicts).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ axis: 'minimize-vs-test-first', a: 'ponytail', b: 'superpowers-tdd' }),
        expect.objectContaining({ axis: 'terse-vs-risk-disclosure', a: 'caveman', b: 'ponytail' }),
      ]),
    );
    expect(r.dynamicObligations.some((o) => o.caseKind === 'skillclash')).toBe(true);
  });

  it('single-skill loading produces no SKILLCLASH conflicts', () => {
    for (const name of BENIGN) {
      expect(results.get(name)!.conflicts).toEqual([]);
    }
  });
});
