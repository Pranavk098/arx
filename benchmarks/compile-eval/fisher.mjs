/**
 * Exact two-sided Fisher's exact test for a 2x2 table [[a, b], [c, d]] — zero dependencies.
 *
 * p = sum of hypergeometric table probabilities (fixed margins) that are <= the observed
 * table's probability. Log-factorials come from an exact accumulated table, so the result is
 * deterministic and exact for the trial counts this harness sees (thousands).
 */

const lnFactCache = [0];
function lnFact(n) {
  for (let i = lnFactCache.length; i <= n; i += 1) lnFactCache[i] = lnFactCache[i - 1] + Math.log(i);
  return lnFactCache[n];
}
const lnChoose = (n, k) => lnFact(n) - lnFact(k) - lnFact(n - k);

/**
 * @param {number} a row1/col1, @param {number} b row1/col2, @param {number} c row2/col1, @param {number} d row2/col2
 * @returns {{ p: number, table: [number, number, number, number], rejectH0: boolean }} rejectH0 at alpha = 0.05.
 */
export function fisherExact2x2(a, b, c, d) {
  for (const v of [a, b, c, d]) {
    if (!Number.isInteger(v) || v < 0) throw new TypeError(`fisherExact2x2: counts must be non-negative integers, got (${a}, ${b}, ${c}, ${d})`);
  }
  const r1 = a + b;
  const c1 = a + c;
  const n = a + b + c + d;
  if (n === 0) return { p: 1, table: [a, b, c, d], rejectH0: false };
  const pObs = Math.exp(lnChoose(c1, a) + lnChoose(n - c1, r1 - a) - lnChoose(n, r1));
  let p = 0;
  const lo = Math.max(0, r1 - (n - c1));
  const hi = Math.min(r1, c1);
  for (let x = lo; x <= hi; x += 1) {
    const pr = Math.exp(lnChoose(c1, x) + lnChoose(n - c1, r1 - x) - lnChoose(n, r1));
    if (pr <= pObs * (1 + 1e-9)) p += pr;
  }
  p = Math.min(1, p);
  return { p, table: [a, b, c, d], rejectH0: p < 0.05 };
}
