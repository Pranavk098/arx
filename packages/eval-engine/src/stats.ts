/**
 * Exact statistical verification library — locked formulas ported from `spike/sim-power.mjs`.
 * No asymptotic approximations: Fisher's exact hypergeometric test, exact binomial McNemar,
 * the pooled k=5 discordant test, a seeded cluster bootstrap, Holm-Bonferroni, and the
 * locked Adaptive Confirmation rule (`A >= 4/5 AND B <= 1/5`).
 */

const EPS = 1e-15;

/** Binomial coefficient (multiplicative; exact for the small trial counts this engine handles). */
export function comb(n: number, k: number): number {
  if (k < 0 || k > n) return 0;
  k = Math.min(k, n - k);
  let r = 1;
  for (let i = 1; i <= k; i++) r = (r * (n - k + i)) / i;
  return r;
}

// ---------------------------------------------------------------------------
// 1. Fisher's exact two-sided test
// ---------------------------------------------------------------------------

/**
 * Exact hypergeometric two-sided p-value for a 2x2 table
 * `(aPass, aFail) / (bPass, bFail)`. Two-sided = sum of probabilities of every table
 * (fixed margins) at least as unlikely as the observed one.
 *
 * Locked values: `(10,0,4,6) ⇒ 0.0108`, `(4,1,0,5) ⇒ 0.0476`.
 */
export function exactFisherTwoSided(aPass: number, aFail: number, bPass: number, bFail: number): number {
  const n1 = aPass + aFail;
  const n2 = bPass + bFail;
  const c1 = aPass + bPass;
  const total = n1 + n2;
  // X = treatment passes ~ Hypergeometric(total, c1, n2).
  const lo = Math.max(0, n2 - (total - c1));
  const hi = Math.min(n2, c1);
  const prob = (x: number): number => (comb(c1, x) * comb(total - c1, n2 - x)) / comb(total, n2);
  const observed = prob(bPass);
  let p = 0;
  for (let x = lo; x <= hi; x++) {
    const px = prob(x);
    if (px <= observed + EPS) p += px;
  }
  return p;
}

// ---------------------------------------------------------------------------
// 2. McNemar's exact two-sided test
// ---------------------------------------------------------------------------

/**
 * Exact binomial two-sided p-value on discordant pairs: `b` = control-passed /
 * treatment-failed, `c` = control-failed / treatment-passed. Under H0 the discordant
 * pairs split evenly, so `X = b ~ Binomial(b + c, 0.5)`.
 */
export function exactMcNemarTwoSided(bOnlyControlPass: number, cOnlyTreatmentPass: number): number {
  const n = bOnlyControlPass + cOnlyTreatmentPass;
  const prob = (x: number): number => comb(n, x) * Math.pow(0.5, n);
  const observed = prob(bOnlyControlPass);
  let p = 0;
  for (let x = 0; x <= n; x++) {
    const px = prob(x);
    if (px <= observed + EPS) p += px;
  }
  return p;
}

// ---------------------------------------------------------------------------
// 3. Pooled discordant test (locked Outcome-B k=5)
// ---------------------------------------------------------------------------

/** Baseline competence floor at which the pooled critical values were locked (pA = 0.80). */
export const LOCK_PA = 0.8;
/** Family-wise error-rate cap used to select the pooled critical differences. */
export const FWER_CAP = 0.03;

export function binomPmf(n: number, p: number): number[] {
  return Array.from({ length: n + 1 }, (_, x) => comb(n, x) * Math.pow(p, x) * Math.pow(1 - p, n - x));
}

/** Exact P(S_A - S_B >= t) for S_A ~ Bin(n, pA), S_B ~ Bin(n, pB). */
export function pooledTail(n: number, pA: number, pB: number, t: number): number {
  const a = binomPmf(n, pA);
  const b = binomPmf(n, pB);
  let s = 0;
  for (let x = 0; x <= n; x++) for (let y = 0; y <= n; y++) if (x - y >= t) s += a[x]! * b[y]!;
  return s;
}

/** Smallest pooled-difference threshold with FPR <= cap under the homogeneous-p null (arbitrary N, k). */
export function pooledCritical(N: number, pA: number = LOCK_PA, cap: number = FWER_CAP, k: number = 5): number {
  const n = N * k;
  for (let t = 0; t <= n; t++) if (pooledTail(n, pA, pA, t) <= cap) return t;
  return n + 1;
}

/**
 * Locked Outcome-B pooled discordant test. Reject H0 when the summed control-vs-treatment
 * pass difference reaches the locked critical difference (`7/8/9/9` for `N=6/8/10/12` at k=5).
 */
export function pooledDiscordantTest(
  controlPasses: number,
  treatmentPasses: number,
  nTasks: number,
  kPerArm: number,
): { sumControl: number; sumTreatment: number; diff: number; criticalDiff: number; rejectH0: boolean } {
  const diff = controlPasses - treatmentPasses;
  const criticalDiff = pooledCritical(nTasks, LOCK_PA, FWER_CAP, kPerArm);
  return { sumControl: controlPasses, sumTreatment: treatmentPasses, diff, criticalDiff, rejectH0: diff >= criticalDiff };
}

// ---------------------------------------------------------------------------
// 4. Paired cluster bootstrap (seeded, deterministic)
// ---------------------------------------------------------------------------

/** Deterministic 32-bit PRNG (Mulberry32), identical to `spike/sim-power.mjs`. */
export function mulberry32(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export interface ClusterPair {
  control: number;
  treatment: number;
}

/**
 * Cluster bootstrap over task pairs: resamples whole tasks (clusters) with replacement and
 * builds the sampling distribution of the mean within-task delta (`control - treatment`).
 */
export function pairedClusterBootstrapCI(
  taskPairs: readonly ClusterPair[],
  opts: { resamples?: number; alpha?: number; seed?: number } = {},
): { meanDelta: number; ciLow: number; ciHigh: number } {
  const resamples = opts.resamples ?? 10_000;
  const alpha = opts.alpha ?? 0.05;
  const rng = mulberry32(opts.seed ?? 20261205);
  const n = taskPairs.length;
  if (n === 0) return { meanDelta: 0, ciLow: 0, ciHigh: 0 };
  const deltas = taskPairs.map((p) => p.control - p.treatment);
  const meanDelta = deltas.reduce((a, b) => a + b, 0) / n;
  const boot = new Array<number>(resamples);
  for (let r = 0; r < resamples; r++) {
    let s = 0;
    for (let i = 0; i < n; i++) s += deltas[Math.floor(rng() * n)]!;
    boot[r] = s / n;
  }
  boot.sort((a, b) => a - b);
  const lo = Math.max(0, Math.floor(resamples * (alpha / 2)));
  const hi = Math.min(resamples - 1, Math.ceil(resamples * (1 - alpha / 2)) - 1);
  return { meanDelta, ciLow: boot[lo]!, ciHigh: boot[hi]! };
}

// ---------------------------------------------------------------------------
// 5. Holm-Bonferroni multiplicity adjustment
// ---------------------------------------------------------------------------

export interface HolmEntry {
  id: string;
  p: number;
  /** `alpha / (m - rank + 1)` for the i-th smallest p-value. */
  threshold: number;
  /** Null hypothesis rejected (significant) after family-wise adjustment. */
  rejected: boolean;
}

export function holmBonferroni(pValues: readonly { id: string; p: number }[], alpha = 0.05): HolmEntry[] {
  const m = pValues.length;
  const sorted = pValues.map((v, i) => ({ ...v, i })).sort((a, b) => a.p - b.p);
  const out = new Array<HolmEntry>(m);
  let failed = false;
  for (let rank = 0; rank < m; rank++) {
    const v = sorted[rank]!;
    const threshold = alpha / (m - rank);
    const rejected = !failed && v.p <= threshold;
    if (!rejected) failed = true;
    out[v.i] = { id: v.id, p: v.p, threshold, rejected };
  }
  return out;
}

// ---------------------------------------------------------------------------
// 6. Adaptive Confirmation Rule
// ---------------------------------------------------------------------------

/**
 * Locked Adaptive Confirmation Rule: `Confirmed ⇔ A >= 4/5 AND B <= 1/5`, requiring
 * >= 5 valid replicates on BOTH arms. `confirmed` is false whenever either arm is short.
 */
export function evaluateAdaptiveConfirmation(
  controlTrials: readonly boolean[],
  treatmentTrials: readonly boolean[],
): { controlPasses: number; treatmentPasses: number; controlCount: number; treatmentCount: number; confirmed: boolean } {
  const controlPasses = controlTrials.filter((t) => t).length;
  const treatmentPasses = treatmentTrials.filter((t) => t).length;
  const controlCount = controlTrials.length;
  const treatmentCount = treatmentTrials.length;
  const confirmed = controlCount >= 5 && treatmentCount >= 5 && controlPasses >= 4 && treatmentPasses <= 1;
  return { controlPasses, treatmentPasses, controlCount, treatmentCount, confirmed };
}
