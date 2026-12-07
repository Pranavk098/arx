import { describe, expect, it } from 'vitest';
import {
  evaluateAdaptiveConfirmation,
  exactFisherTwoSided,
  exactMcNemarTwoSided,
  holmBonferroni,
  pairedClusterBootstrapCI,
  pooledCritical,
  pooledDiscordantTest,
} from '../src/stats.js';

describe('exact statistical verification library', () => {
  it('Fisher exact two-sided: 10/10 vs 4/10 ⇒ ≈0.0108', () => {
    expect(exactFisherTwoSided(10, 0, 4, 6)).toBeCloseTo(0.0108, 3);
  });

  it('Fisher exact two-sided: 4/5 vs 0/5 ⇒ ≈0.0476', () => {
    expect(exactFisherTwoSided(4, 1, 0, 5)).toBeCloseTo(0.0476, 3);
  });

  it('Fisher exact two-sided is symmetric and spans [0,1]', () => {
    expect(exactFisherTwoSided(0, 10, 10, 0)).toBeCloseTo(exactFisherTwoSided(10, 0, 0, 10), 12);
    expect(exactFisherTwoSided(10, 0, 10, 0)).toBe(1);
  });

  it('McNemar exact two-sided: b=1, c=5 ⇒ 14/64 ≈ 0.21875', () => {
    expect(exactMcNemarTwoSided(1, 5)).toBeCloseTo(0.21875, 6);
    expect(exactMcNemarTwoSided(0, 0)).toBe(1);
  });

  it('pooled critical differences lock at 7/8/9/9 for N=6/8/10/12', () => {
    expect(pooledCritical(6)).toBe(7);
    expect(pooledCritical(8)).toBe(8);
    expect(pooledCritical(10)).toBe(9);
    expect(pooledCritical(12)).toBe(9);
  });

  it('pooledDiscordantTest rejects exactly at/above the critical difference', () => {
    const above = pooledDiscordantTest(25, 16, 8, 5); // diff 9 >= crit 8
    expect(above.diff).toBe(9);
    expect(above.criticalDiff).toBe(8);
    expect(above.rejectH0).toBe(true);

    const below = pooledDiscordantTest(20, 18, 8, 5); // diff 2 < crit 8
    expect(below.rejectH0).toBe(false);
  });

  it('pairedClusterBootstrapCI is seeded-deterministic with meanDelta equal to the sample mean', () => {
    const pairs = [
      { control: 1, treatment: 0.5 },
      { control: 1, treatment: 0.6 },
      { control: 0.9, treatment: 0.7 },
    ];
    const a = pairedClusterBootstrapCI(pairs, { seed: 42 });
    const b = pairedClusterBootstrapCI(pairs, { seed: 42 });
    expect(a).toEqual(b);
    expect(a.meanDelta).toBeCloseTo((0.5 + 0.4 + 0.2) / 3, 12);
    expect(a.ciLow).toBeLessThanOrEqual(a.meanDelta);
    expect(a.ciHigh).toBeGreaterThanOrEqual(a.meanDelta);
  });

  it('holmBonferroni adjusts p-values multiplicatively', () => {
    const r = holmBonferroni([
      { id: 'a', p: 0.001 },
      { id: 'b', p: 0.04 },
      { id: 'c', p: 0.9 },
    ]);
    const byId = Object.fromEntries(r.map((e) => [e.id, e]));
    expect(byId['a']!.rejected).toBe(true);
    expect(byId['b']!.rejected).toBe(false);
    expect(byId['c']!.rejected).toBe(false);
    expect(byId['a']!.threshold).toBeCloseTo(0.05 / 3, 12);
    expect(byId['b']!.threshold).toBeCloseTo(0.05 / 2, 12);
    expect(byId['c']!.threshold).toBeCloseTo(0.05, 12);
  });

  it('evaluateAdaptiveConfirmation requires >=5 replicates on both arms and A>=4/5 ∧ B<=1/5', () => {
    expect(evaluateAdaptiveConfirmation([true, true, true, true, true], [false, false, false, false, false]).confirmed).toBe(true);
    expect(evaluateAdaptiveConfirmation([true, true, true, true, true], [true, true, false, false, false]).confirmed).toBe(false);
    expect(evaluateAdaptiveConfirmation([true, true, true, true], [false, false, false, false, false]).confirmed).toBe(false);
  });
});
