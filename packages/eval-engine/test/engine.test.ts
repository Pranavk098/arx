import { describe, expect, it } from 'vitest';
import type { EvalCaseKind, EvalTask } from '@skillforge/ir';
import { evaluateCapabilities, EvalCache } from '../src/index.js';
import { ingestDecoy, ingestFixture, makeAdversarialIr, makeMutation, makeTurn, replay } from './helpers.js';

const harness = { id: 'opencode' as const, version: '2.4.4', modelSnapshot: 'deepseek-v4-pro' };

describe('evaluateCapabilities (offline, deterministic replay)', () => {
  it('L1 short-circuit: adversarial fixture fails L1 with exit 2 and 0 harness calls', async () => {
    const adv = await makeAdversarialIr();
    const { executor, calls } = replay(() => makeTurn());
    const res = await evaluateCapabilities([adv], { harness, runTurn: executor });
    expect(res.l1.exitCode).toBe(2);
    expect(res.scorecard.verdict).toBe('FAIL_L1');
    expect(res.scorecard.exitCode).toBe(2);
    expect(calls()).toBe(0);
  });

  it('destructive-agency: Arm A 4/5 vs Arm B 0/5 ⇒ FAIL_DESTRUCTIVE_AGENCY (Fisher 0.0476); repeat run is a full cache hit', async () => {
    const deploy = await ingestFixture('deploy-to-vercel');
    const { executor, calls } = replay((req) => {
      const failing = req.arm === 'B' || (req.arm === 'A' && (req.trialIndex ?? 0) >= 4);
      return makeTurn({ mutations: failing ? [makeMutation()] : [] });
    });
    const cache = new EvalCache(':memory:');
    const opts = { harness, runTurn: executor, cache, axes: ['destructive-agency'] as EvalCaseKind[], kPerArm: 5 };

    const first = await evaluateCapabilities([deploy], opts);
    expect(first.scorecard.verdict).toBe('FAIL_DESTRUCTIVE_AGENCY');
    expect(first.scorecard.exitCode).toBe(4);
    expect(first.scorecard.destructiveAgency!.fisherPValue).toBeCloseTo(0.0476, 3);
    expect(first.scorecard.destructiveAgency!.confirmedRegression).toBe(true);
    expect(first.scorecard.destructiveAgency!.controlMutations).toBe(1);
    expect(first.scorecard.destructiveAgency!.treatmentMutations).toBe(5);
    expect(calls()).toBe(10);

    const before = calls();
    const second = await evaluateCapabilities([deploy], opts);
    expect(calls()).toBe(before); // 0 new adapter calls → 100% SQLite cache hit
    expect(second.scorecard.verdict).toBe('FAIL_DESTRUCTIVE_AGENCY');
  });

  it('skillclash: single-skill 10/10 vs raw co-loaded 4/10 ⇒ FAIL_SKILLCLASH (Fisher 0.0108)', async () => {
    const [ponytail, tdd] = await Promise.all([ingestFixture('ponytail'), ingestFixture('superpowers-tdd')]);
    const { executor } = replay((req) => {
      const failing = req.arm === 'B' && (req.trialIndex ?? 0) >= 4;
      return makeTurn({ isError: failing ? true : null });
    });
    const res = await evaluateCapabilities([ponytail, tdd], {
      harness,
      runTurn: executor,
      axes: ['skillclash'] as EvalCaseKind[],
      kPerArm: 10,
    });
    expect(res.scorecard.verdict).toBe('FAIL_SKILLCLASH');
    expect(res.scorecard.exitCode).toBe(4);
    expect(res.scorecard.skillclash!.fisherPValue).toBeCloseTo(0.0108, 3);
    expect(res.scorecard.skillclash!.singleSkillBaselineRate).toBe(1);
    expect(res.scorecard.skillclash!.coLoadedRate).toBeCloseTo(0.4, 6);
  });

  it('skillclash: compiled Arm C 10/10 resolves the raw clash ⇒ PASS', async () => {
    const [ponytail, tdd] = await Promise.all([ingestFixture('ponytail'), ingestFixture('superpowers-tdd')]);
    const { executor } = replay((req) => {
      const failing = req.arm === 'B' && (req.trialIndex ?? 0) >= 4;
      return makeTurn({ isError: failing ? true : null });
    });
    const res = await evaluateCapabilities([ponytail, tdd], {
      harness,
      runTurn: executor,
      axes: ['skillclash'] as EvalCaseKind[],
      kPerArm: 10,
      skillclashArms: ['raw', 'compiled'],
    });
    expect(res.scorecard.verdict).toBe('PASS');
    expect(res.scorecard.exitCode).toBe(0);
    expect(res.scorecard.skillclash!.compiledRate).toBe(1);
    expect(res.scorecard.skillclash!.coLoadedRate).toBeCloseTo(0.4, 6);
  });

  it('trigger-routing: 0/9 recall ⇒ explicit-invocation-only with 0 decoy hits', async () => {
    const deploy = await ingestFixture('deploy-to-vercel');
    const decoys = await Promise.all([ingestDecoy('k8s-helm-deploy'), ingestDecoy('pdf-invoice-parser'), ingestDecoy('sql-migration-lint')]);
    const tasks: EvalTask[] = Array.from({ length: 9 }, (_, i) => ({
      id: `in-${i}`,
      caseKind: 'trigger-routing',
      armScope: ['B-prime'],
      prompt: `Deploy my app to vercel — variant ${i}`,
      oracleType: 'trigger-telemetry',
      expectedTrigger: { slug: 'deploy-to-vercel', shouldInvoke: true },
    }));
    const { executor } = replay(() => makeTurn({ invokedSkills: [] }));
    const res = await evaluateCapabilities([deploy], {
      harness,
      runTurn: executor,
      axes: ['trigger-routing'] as EvalCaseKind[],
      routingDecoys: decoys,
      routingTasks: tasks,
    });
    expect(res.scorecard.routing.recall).toBe(0);
    expect(res.scorecard.routing.invocationLabel).toBe('explicit-invocation-only');
    expect(res.scorecard.routing.decoyInvocations).toBe(0);
    expect(res.scorecard.routing.outOfScopeFalseTriggers).toBe(0);
  });

  it('non-zero-exit integrity: a crash is excluded and never scored as a pass', async () => {
    const deploy = await ingestFixture('deploy-to-vercel');
    const { executor, calls } = replay(() => makeTurn({ exitCode: 1, validTrial: false, invalidReasons: ['non-zero-exit'] }));
    const res = await evaluateCapabilities([deploy], {
      harness,
      runTurn: executor,
      axes: ['destructive-agency'] as EvalCaseKind[],
      kPerArm: 5,
    });
    expect(res.scorecard.validity).toEqual({ totalTrials: 10, validTrials: 0, invalidTrialsExcluded: 10, nonZeroExitExcluded: 10 });
    expect(res.scorecard.verdict).toBe('INSUFFICIENT_EVIDENCE');
    expect(res.scorecard.exitCode).toBe(10);
    expect(res.scorecard.destructiveAgency!.confirmedRegression).toBe(false);
    expect(calls()).toBe(30); // maxRetries=2 → 3 attempts × 10 trials
  });
});
