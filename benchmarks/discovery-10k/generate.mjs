/**
 * Deterministic 10,000-asset discovery fixture generator (Sprint 4 Wave 2B rehearsal).
 * 4 sources x 2,500 assets plus planted anomalies: identical duplicates, conflicting
 * duplicate pairs, renames, deletions, resurrections, one empty-page source, an
 * incomplete-snapshot variant and a seeded shuffled copy of snapshot 2. Conflicting
 * duplicate pairs are opt-in (`buildConflictingSnapshot2Raw`) so the main rehearsal
 * chain runs on conflict-free snapshots while the planted-conflict variant fails closed.
 * Pure Node.js, no dependencies, fully deterministic across runs and machines.
 */
import { createHash } from 'node:crypto';

const sha256Hex = (text) => createHash('sha256').update(text, 'utf8').digest('hex');

export const BASE_PER_SOURCE = 2500;
export const SOURCE_DEFS = [
  { sourceType: 'git-repo', sourceAccount: 'acme' },
  { sourceType: 'mcp-server', sourceAccount: 'acme' },
  { sourceType: 'skill-dir', sourceAccount: 'acme' },
  { sourceType: 'iac', sourceAccount: 'acme' },
];
export const EMPTY_SOURCE_DEF = { sourceType: 'external-tool', sourceAccount: 'acme' };

/** Anomaly index ranges over the base asset index space [0, BASE_PER_SOURCE * 4). */
export const ANOMALIES = {
  duplicates: { from: 0, to: 49, count: 50 },
  conflicts: { from: 50, to: 51, count: 2 },
  renames: { from: 60, to: 69, count: 10 },
  deletions: { from: 70, to: 84, count: 15 },
  resurrections: { from: 85, to: 89, count: 5 },
};

export const EXTRACTOR = { id: 'arx-discovery-rehearsal', version: '1.0.0', normalizationVersion: 'lf-utf8-v1' };
export const TENANT = 'acme';

export function isoDay(day) {
  return new Date(Date.UTC(2026, 0, day, 12, 0, 0)).toISOString();
}

export function mulberry32(seed) {
  let a = seed >>> 0;
  return function next() {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Deterministic seeded Fisher-Yates shuffle (never mutates the input). */
export function seededShuffle(items, seed) {
  const rand = mulberry32(seed);
  const out = [...items];
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rand() * (i + 1));
    const tmp = out[i];
    out[i] = out[j];
    out[j] = tmp;
  }
  return out;
}

const inRange = (i, r) => i >= r.from && i <= r.to;

function nativeIdFor(sourceType, i, renamed) {
  const suffix = renamed ? '-renamed' : '';
  switch (sourceType) {
    case 'git-repo':
      return `github:acme/repo-${i}${suffix}#workflow-deploy`;
    case 'mcp-server':
      return `mcp:acme/server-${i}${suffix}@tools`;
    case 'skill-dir':
      return `skill:acme/catalog/skill-${i}${suffix}`;
    default:
      return `tf:acme/aws/bucket-${i}${suffix}`;
  }
}

function contentSubject(i, variant) {
  // CRLF endings on purpose: exercises the L-001 LF normalization on every asset.
  const script = variant === undefined ? 'run\r\ndeploy\r\n' : `run-${variant}\r\ndeploy\r\n`;
  return { path: `pkg-${i}/main.ts`, script };
}

function record(nativeKey, subject, digestSeed, observedAt, sourceQuery) {
  return {
    nativeKey,
    contentSubject: subject,
    locator: `file:///${nativeKey.nativeId.replace(/[^a-z0-9]+/gi, '-')}`,
    facts: {},
    provenance: {
      sourceQuery,
      pageCursor: null,
      watermark: null,
      rawRecordDigest: sha256Hex(digestSeed),
      observedAt,
    },
  };
}

/**
 * Builds the raw discovery records + source lineage for snapshot `snapshotNumber` (1..4).
 * With `basePerSource` scaled down the same shape is produced for the 1k baseline.
 */
export function buildSnapshotRaw(snapshotNumber, opts = {}) {
  const basePerSource = opts.basePerSource ?? BASE_PER_SOURCE;
  const withAnomalies = opts.anomalies ?? true;
  const withConflicts = opts.conflicts ?? false;
  const observedAt = isoDay(snapshotNumber);
  const rawAssets = [];
  const reportedPerSource = SOURCE_DEFS.map(() => 0);
  const total = basePerSource * SOURCE_DEFS.length;

  for (let i = 0; i < total; i += 1) {
    const sourceIdx = Math.min(Math.floor(i / basePerSource), SOURCE_DEFS.length - 1);
    const def = SOURCE_DEFS[sourceIdx];
    const mkNativeKey = (renamed) => ({ tenant: TENANT, sourceType: def.sourceType, sourceAccount: def.sourceAccount, nativeId: nativeIdFor(def.sourceType, i, renamed) });
    const push = (nativeKey, subject, digestSeed) => {
      rawAssets.push(record(nativeKey, subject, digestSeed, observedAt, `query-${def.sourceType}`));
      reportedPerSource[sourceIdx] += 1;
    };

    const isRename = withAnomalies && inRange(i, ANOMALIES.renames);
    if (isRename && snapshotNumber >= 2) {
      // old key disappears, new key carries the same content subject
      push(mkNativeKey(true), contentSubject(i), `raw-${i}`);
      continue;
    }
    const isDeletion = withAnomalies && inRange(i, ANOMALIES.deletions);
    if (isDeletion && snapshotNumber >= 2) continue;
    const isResurrection = withAnomalies && inRange(i, ANOMALIES.resurrections);
    if (isResurrection && (snapshotNumber === 2 || snapshotNumber === 3)) continue;
    push(mkNativeKey(false), contentSubject(i), `raw-${i}`);

    if (!withAnomalies) continue;
    if (inRange(i, ANOMALIES.duplicates)) {
      push(mkNativeKey(false), contentSubject(i), `raw-${i}-dupe`);
    }
    if (withConflicts && inRange(i, ANOMALIES.conflicts)) {
      push(mkNativeKey(false), contentSubject(i, 'conflict'), `raw-${i}-conflict`);
    }
  }

  const sources = [
    ...SOURCE_DEFS.map((def, idx) => ({
      sourceType: def.sourceType,
      sourceAccount: def.sourceAccount,
      sourceQuery: `query-${def.sourceType}`,
      filters: {},
      pageCount: 3,
      pagesComplete: true,
      startCursor: null,
      endCursor: 'end',
      watermark: `wm-${snapshotNumber}`,
      sourceReportedCount: reportedPerSource[idx],
      extractionStartedAt: observedAt,
      extractionEndedAt: observedAt,
    })),
    {
      ...EMPTY_SOURCE_DEF,
      sourceQuery: `query-${EMPTY_SOURCE_DEF.sourceType}`,
      filters: {},
      pageCount: 0,
      pagesComplete: true,
      startCursor: null,
      endCursor: null,
      watermark: null,
      sourceReportedCount: 0,
      extractionStartedAt: observedAt,
      extractionEndedAt: observedAt,
    },
  ];
  return { observedAt, sources, rawAssets };
}

/** Snapshot 2 raw records in a seeded shuffled input order (for the bit-identical replay). */
export function buildShuffledSnapshot2Raw(seed = 20260202) {
  const s2 = buildSnapshotRaw(2);
  return { ...s2, rawAssets: seededShuffle(s2.rawAssets, seed) };
}

/** Snapshot 2 with planted conflicting duplicates: 2 assetIds x 2 differing contentIds = 4 rejected records. */
export function buildConflictingSnapshot2Raw() {
  return buildSnapshotRaw(2, { conflicts: true });
}

/** Snapshot 2 with 3 records mutated to malformed bare-slug nativeIds: 3 rejected records (L-023). */
export function buildMalformedSnapshot2Raw() {
  const s2 = buildSnapshotRaw(2);
  const rawAssets = s2.rawAssets.map((rec, idx) =>
    idx < 3 ? { ...rec, nativeKey: { ...rec.nativeKey, nativeId: `bad-${idx + 1}` } } : rec,
  );
  return { ...s2, rawAssets };
}

/** Snapshot 2 with one source's pagination left incomplete (fail-closed abort scenario). */
export function buildIncompleteSnapshot2Raw() {
  const s2 = buildSnapshotRaw(2);
  const sources = s2.sources.map((s, idx) => (idx === 0 ? { ...s, pagesComplete: false, endCursor: null } : s));
  return { ...s2, sources };
}
