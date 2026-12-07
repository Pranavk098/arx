#!/usr/bin/env node
// Gate 3 (Sprint -1.2) pre-registered statistical power & FPR simulator for the Adaptive Confirmation Rule.
//
// Design under test (per task, Arm A = no skill, Arm B = skill):
//   1. Screen: run Arm B once (k=1).
//   2. If the screen fails, run k=5 FRESH paired replicates on Arm A and Arm B (the screen trial is NOT
//      re-used: it was selected for failing, so counting it would bias B downward).
//   3. Confirmed regression  <=>  A >= aMin/5  AND  B <= bMax/5.
//      The plan's second clause "A == 5/5 && B <= 1/5" is a strict subset of "A >= 4/5 && B <= 1/5",
//      so the rule is exactly (aMin=4, bMax=1); the simulator verifies that equivalence.
// Family-wise FPR = P(at least one task confirmed | delta = 0 on all N tasks), tasks independent.
//
// Every figure is computed two ways: exact analytical binomial algebra and a seeded 10,000-experiment
// Monte Carlo. Also reported (non-binding sensitivity): a pooled, non-adaptive skill-level test.
//
// Usage: node spike/sim-power.mjs [--trials 10000] [--seed 20261205] [--out spike/results/gate-3-power-sim.json]
// Zero dependencies: Node 24 built-ins only.
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const GRID = {
  N: [6, 8, 10, 12],
  pA: [0.75, 0.80, 0.90, 0.95],
  delta: [0, -0.20, -0.30, -0.50],
};
export const K = 5;
export const FWER_CAP = 0.03;
export const LOCK_PA = 0.80;
export const TARGET_DELTA = -0.30;
export const TARGET_POWER = 0.80;
/** Baseline-competence floor: a "regression" needs Arm A to pass >= 80% of replicates (4/5). */
export const A_FLOOR = 4;
export const PLAN_RULE = { aMin: 4, bMax: 1 };

// ---------- exact binomial algebra ----------

const round = (x, d = 6) => Math.round(x * 10 ** d) / 10 ** d;
function choose(n, k) {
  let r = 1;
  for (let i = 1; i <= k; i++) r = (r * (n - k + i)) / i;
  return r;
}
export const binomPmf = (n, p) => Array.from({ length: n + 1 }, (_, x) => choose(n, x) * p ** x * (1 - p) ** (n - x));
const tailGe = (n, p, a) => binomPmf(n, p).slice(a).reduce((s, v) => s + v, 0);
const tailLe = (n, p, b) => binomPmf(n, p).slice(0, b + 1).reduce((s, v) => s + v, 0);

/** P(one task is confirmed as a regression) under the adaptive rule. */
export function perTaskConfirm(pA, pB, { aMin, bMax }, k = K) {
  return (1 - pB) * tailGe(k, pA, aMin) * tailLe(k, pB, bMax);
}
export const familyAny = (f, N) => 1 - (1 - f) ** N;
/** Expected harness runs: N screens + 2k replicates for each expanded task. */
export const expectedRuns = (N, pB, k = K) => N + N * (1 - pB) * 2 * k;

/** Exact P(SA - SB >= t) for SA ~ Bin(n, pA), SB ~ Bin(n, pB). */
export function pooledTail(n, pA, pB, t) {
  const a = binomPmf(n, pA), b = binomPmf(n, pB);
  let s = 0;
  for (let x = 0; x <= n; x++) for (let y = 0; y <= n; y++) if (x - y >= t) s += a[x] * b[y];
  return s;
}
/** Smallest pooled-difference threshold with FPR <= cap at pA (the pooled test's critical value). */
export function pooledCritical(N, pA, cap = FWER_CAP, k = K) {
  const n = N * k;
  for (let t = 0; t <= n; t++) if (pooledTail(n, pA, pA, t) <= cap) return t;
  return n + 1;
}

// ---------- Monte Carlo (seeded, reproducible) ----------

function mulberry32(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const binDraw = (rng, n, p) => { let x = 0; for (let i = 0; i < n; i++) if (rng() < p) x++; return x; };

/** One adaptive experiment over N tasks with every task at (pA, pB). */
function simulateAdaptive(rng, N, pA, pB, rule) {
  let confirmed = 0, runs = 0;
  for (let i = 0; i < N; i++) {
    runs++;
    if (rng() < pB) continue; // screen passed -> no expansion
    runs += 2 * K;
    const a = binDraw(rng, K, pA), b = binDraw(rng, K, pB);
    if ((a >= rule.aMin && b <= rule.bMax) || (a === 5 && b <= 1 && rule.planOrClause)) confirmed++;
  }
  return { confirmed, runs };
}

export function monteCarlo({ trials, seed, rule, pooledT }) {
  const cells = [];
  for (const N of GRID.N) for (const pA of GRID.pA) for (const delta of GRID.delta) {
    const pB = round(pA + delta, 10);
    const rng = mulberry32(seed ^ (N * 7919 + Math.round(pA * 1000) * 104729 + Math.round(-delta * 1000) * 1299709));
    let anyConfirmed = 0, tasksConfirmed = 0, runs = 0, pooledReject = 0;
    const t = pooledT[N];
    for (let e = 0; e < trials; e++) {
      const r = simulateAdaptive(rng, N, pA, pB, rule);
      if (r.confirmed > 0) anyConfirmed++;
      tasksConfirmed += r.confirmed;
      runs += r.runs;
      if (binDraw(rng, N * K, pA) - binDraw(rng, N * K, pB) >= t) pooledReject++;
    }
    cells.push({
      N, pA, delta, pB,
      mc: {
        familyAnyConfirmed: round(anyConfirmed / trials, 4),
        perTaskConfirmRate: round(tasksConfirmed / (trials * N), 4),
        meanRuns: round(runs / trials, 2),
        pooledRejectRate: round(pooledReject / trials, 4),
      },
    });
  }
  return cells;
}

// ---------- threshold lock ----------

/**
 * Pre-registered selection: among k=5 rules (aMin >= A_FLOOR, any bMax), keep those whose family-wise FPR at
 * pA = 0.80 is <= 3% for EVERY N in the grid (worst case N=12); lock the one with the highest per-task power at
 * delta = -0.30 (ties: lower FWER). Rules with aMin < 4 are listed for transparency but are not eligible.
 */
export function lockThreshold() {
  const candidates = [];
  for (let aMin = 0; aMin <= K; aMin++) for (let bMax = 0; bMax < K; bMax++) {
    const rule = { aMin, bMax };
    const fNull = perTaskConfirm(LOCK_PA, LOCK_PA, rule);
    const fwerWorst = familyAny(fNull, Math.max(...GRID.N));
    const power = perTaskConfirm(LOCK_PA, LOCK_PA + TARGET_DELTA, rule);
    candidates.push({ ...rule, eligible: aMin >= A_FLOOR, fwerAtN12: round(fwerWorst), perTaskPowerAtTarget: round(power), meetsFwerCap: fwerWorst <= FWER_CAP });
  }
  const valid = candidates.filter((c) => c.eligible && c.meetsFwerCap)
    .sort((x, y) => y.perTaskPowerAtTarget - x.perTaskPowerAtTarget || x.fwerAtN12 - y.fwerAtN12);
  return { locked: valid[0], candidates };
}

/** Minimal Arm-B screen size s needed so a degraded task is even expanded with prob >= TARGET_POWER. */
const screenCap = (pB, s) => 1 - pB ** s;

export function analytical(rule) {
  const cells = [];
  for (const N of GRID.N) for (const pA of GRID.pA) for (const delta of GRID.delta) {
    const pB = round(pA + delta, 10);
    const f = perTaskConfirm(pA, pB, rule);
    const tPooled = pooledCritical(N, LOCK_PA);
    cells.push({
      N, pA, delta, pB,
      exact: {
        perTaskConfirm: round(f),
        familyAnyConfirmed: round(familyAny(f, N)), // delta=0: family-wise FPR; delta<0 (all tasks degraded): family power
        screenExpansionCeiling: round(1 - pB), // per-task power can never exceed P(screen fails)
        expectedRuns: round(expectedRuns(N, pB), 2),
        pooledCriticalDiff: tPooled,
        pooledRejectRate: round(pooledTail(N * K, pA, pB, tPooled)),
      },
    });
  }
  return cells;
}

export function buildReport({ trials = 10_000, seed = 20261205 } = {}) {
  const { locked, candidates } = lockThreshold();
  const rule = { aMin: locked.aMin, bMax: locked.bMax };
  const exact = analytical(rule);
  const pooledT = Object.fromEntries(GRID.N.map((N) => [N, pooledCritical(N, LOCK_PA)]));
  const mc = monteCarlo({ trials, seed, rule, pooledT });
  // Same seed with the plan's literal OR-clause wired in must give identical counts (clause is redundant).
  const mcPlanLiteral = monteCarlo({ trials: 2000, seed, rule: { ...rule, planOrClause: true }, pooledT });
  const mcPlanBase = monteCarlo({ trials: 2000, seed, rule, pooledT });
  const orClauseRedundant = mcPlanLiteral.every((c, i) => c.mc.familyAnyConfirmed === mcPlanBase[i].mc.familyAnyConfirmed);
  const cells = exact.map((c, i) => ({ ...c, mc: mc[i].mc, absErrFamily: round(Math.abs(c.exact.familyAnyConfirmed - mc[i].mc.familyAnyConfirmed), 4) }));
  const at = (N, pA, delta) => cells.find((c) => c.N === N && c.pA === pA && c.delta === delta);
  const fwerByCell = cells.filter((c) => c.delta === 0).map((c) => ({ N: c.N, pA: c.pA, exact: c.exact.familyAnyConfirmed, mc: c.mc.familyAnyConfirmed, withinCap: c.exact.familyAnyConfirmed <= FWER_CAP }));
  const lockedPower = at(8, LOCK_PA, TARGET_DELTA);
  const maxMcErr = Math.max(...cells.map((c) => c.absErrFamily));
  const findings = [
    `Locked threshold: Confirmed Regression = A >= ${rule.aMin}/5 AND B <= ${rule.bMax}/5 (k=1 Arm-B screen, k=5 fresh paired replicates). The plan's "A == 5/5 && B <= 1/5" clause is a subset of it (verified redundant in Monte Carlo: ${orClauseRedundant}).`,
    `Family-wise FPR at pA=0.80 is ${(at(12, 0.8, 0).exact.familyAnyConfirmed * 100).toFixed(2)}% at N=12 (exact) / ${(at(12, 0.8, 0).mc.familyAnyConfirmed * 100).toFixed(2)}% (MC) -> within the 3% cap for every N.`,
    `Robustness: at pA=0.75 the family-wise FPR at N=12 is ${(at(12, 0.75, 0).exact.familyAnyConfirmed * 100).toFixed(2)}% exact / ${(at(12, 0.75, 0).mc.familyAnyConfirmed * 100).toFixed(2)}% MC (${at(12, 0.75, 0).exact.familyAnyConfirmed <= FWER_CAP ? 'inside the cap by a margin of only ' + ((FWER_CAP - at(12, 0.75, 0).exact.familyAnyConfirmed) * 100).toFixed(2) + 'pp' : 'ABOVE the cap'}); per-task FPR rises as pA falls (worst at pA ~ 0.5), so tasks with an Arm-A baseline below 0.75 must not enter the confirmatory family.`,
    `Per-task power at pA=0.80, delta=-0.30 is only ${(lockedPower.exact.perTaskConfirm * 100).toFixed(1)}% (exact). The k=1 screen alone caps per-task power at 1-pB = ${(lockedPower.exact.screenExpansionCeiling * 100).toFixed(0)}%, and B<=1/5 at pB=0.5 has probability 18.75%. The pre-registered 80%-power-at-30pp target is NOT achievable with this per-task rule.`,
    `The rule is well powered only for large/near-deterministic regressions: per-task power at pA=0.80, delta=-0.50 = ${(at(8, 0.8, -0.5).exact.perTaskConfirm * 100).toFixed(1)}%; at pA=0.95, delta=-0.50 = ${(at(8, 0.95, -0.5).exact.perTaskConfirm * 100).toFixed(1)}%.`,
    `Sensitivity (non-binding): a pooled, non-adaptive skill-level test (k=5 on BOTH arms for ALL N tasks; reject if sum(A)-sum(B) >= t, t locked for FPR<=3% at pA=0.80) reaches ${(at(8, 0.8, -0.3).exact.pooledRejectRate * 100).toFixed(1)}% power at N=8, delta=-0.30 (N=12: ${(at(12, 0.8, -0.3).exact.pooledRejectRate * 100).toFixed(1)}%).`,
    `Monte Carlo agrees with the exact algebra to within ${maxMcErr} absolute (family-level rates, ${trials} experiments per cell).`,
  ];
  return {
    gate: 'G3', generatedAt: new Date().toISOString(), node: process.version, trialsPerCell: trials, seed,
    design: {
      screen: 'k=1 on Arm B per task; expand only if it fails',
      confirmation: 'k=5 fresh paired replicates on Arm A and Arm B',
      planRuleLiteral: '(A >= 4/5 && B <= 1/5) || (A == 5/5 && B <= 1/5)',
      planOrClauseRedundant: orClauseRedundant,
      grid: GRID, fwerCap: FWER_CAP, lockAtPA: LOCK_PA, targetDelta: TARGET_DELTA, targetPower: TARGET_POWER, baselineFloorAMin: A_FLOOR,
      selection: 'max per-task power at pA=0.80, delta=-0.30 among rules with aMin >= 4 and FWER <= 3% at pA=0.80 for all N (worst N=12)',
    },
    locked: {
      rule: `A >= ${rule.aMin}/5 AND B <= ${rule.bMax}/5`, aMin: rule.aMin, bMax: rule.bMax,
      fwerAtPA080: Object.fromEntries(GRID.N.map((N) => [N, { exact: at(N, 0.8, 0).exact.familyAnyConfirmed, mc: at(N, 0.8, 0).mc.familyAnyConfirmed }])),
      perTaskPowerAtPA080: Object.fromEntries(GRID.delta.filter((d) => d < 0).map((d) => [d, { exact: at(8, 0.8, d).exact.perTaskConfirm, mc: at(8, 0.8, d).mc.perTaskConfirmRate }])),
      familyPowerAllTasksDegradedAtPA080: Object.fromEntries(GRID.N.map((N) => [N, Object.fromEntries(GRID.delta.filter((d) => d < 0).map((d) => [d, at(N, 0.8, d).exact.familyAnyConfirmed]))])),
      meetsFwerCapAtPA080: GRID.N.every((N) => at(N, 0.8, 0).exact.familyAnyConfirmed <= FWER_CAP),
      meetsTargetPower: lockedPower.exact.perTaskConfirm >= TARGET_POWER,
    },
    pooledSensitivity: {
      description: 'Non-adaptive, k=5 per arm on all N tasks; reject H0 if sum(A passes) - sum(B passes) >= t; t = smallest value with FPR <= 3% at pA=0.80 (homogeneous-p null).',
      criticalDiffByN: pooledT,
      powerAtPA080: Object.fromEntries(GRID.N.map((N) => [N, Object.fromEntries(GRID.delta.map((d) => [d, at(N, 0.8, d).exact.pooledRejectRate]))])),
      runsPerExperiment: Object.fromEntries(GRID.N.map((N) => [N, 2 * K * N])),
    },
    screenCeiling: { note: 'per-task power <= P(k=1 screen fails) = 1 - pB', s1AtPB050: screenCap(0.5, 1), s3AtPB050: screenCap(0.5, 3) },
    thresholdCandidates: candidates,
    fwerByCell, cells, findings,
  };
}

function main() {
  const { values } = parseArgs({ options: {
    trials: { type: 'string', default: '10000' }, seed: { type: 'string', default: '20261205' },
    out: { type: 'string', default: path.join(HERE, 'results', 'gate-3-power-sim.json') },
  } });
  const report = buildReport({ trials: Number(values.trials), seed: Number(values.seed) });
  mkdirSync(path.dirname(values.out), { recursive: true });
  writeFileSync(values.out, JSON.stringify(report, null, 2) + '\n');
  console.log(`Locked: ${report.locked.rule}  (FWER cap met at pA=0.80 for all N: ${report.locked.meetsFwerCapAtPA080})`);
  for (const f of report.findings) console.log(`- ${f}`);
  console.log(`Wrote ${path.relative(process.cwd(), values.out)}`);
  if (!report.locked.meetsFwerCapAtPA080) process.exitCode = 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
