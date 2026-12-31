import { describe, expect, it } from 'vitest';
import { scopeDigest, sha256Hex, type AssetSnapshot, type SourceLineage } from '@arx-sec/ir';
import { computeNativeAssetId, type RawDiscoveredAsset } from '../src/snapshot/identity.js';
import { buildAssetSnapshot, InsufficientEvidenceError, reconcileSnapshots } from '../src/snapshot/reconcile.js';

const TENANT = 'acme';
const DAY = (n: number) => new Date(Date.UTC(2026, 0, 1 + n, 12, 0, 0)).toISOString();
const EXTRACTOR = { id: 'test-extractor', version: '1.0.0', normalizationVersion: 'n1' };

function source(count: number, overrides: Partial<SourceLineage> = {}): SourceLineage {
  return {
    sourceType: 'git-repo',
    sourceAccount: 'acme',
    sourceQuery: 'query-acme',
    filters: {},
    pageCount: 1,
    pagesComplete: true,
    startCursor: null,
    endCursor: null,
    watermark: null,
    sourceReportedCount: count,
    extractionStartedAt: DAY(0),
    extractionEndedAt: DAY(0),
    ...overrides,
  };
}

function raw(nativeId: string, content: unknown, digestSeed: string, overrides: Partial<RawDiscoveredAsset> = {}): RawDiscoveredAsset {
  return {
    nativeKey: { tenant: TENANT, sourceType: 'git-repo', sourceAccount: 'acme', nativeId },
    contentSubject: content,
    locator: `file:///${nativeId.replace(/[^a-z0-9]+/gi, '-')}`,
    facts: {},
    provenance: { sourceQuery: 'query-acme', pageCursor: null, watermark: null, rawRecordDigest: sha256Hex(digestSeed), observedAt: DAY(0) },
    ...overrides,
  };
}

function build(observedAt: string, raws: readonly RawDiscoveredAsset[], overrides: { sources?: SourceLineage[]; allowIncomplete?: boolean } = {}): AssetSnapshot {
  const sources = overrides.sources ?? [source(raws.length)];
  return buildAssetSnapshot({
    tenant: TENANT,
    observedAt,
    extractor: EXTRACTOR,
    sources,
    rawAssets: raws,
    allowIncompleteSnapshot: overrides.allowIncomplete,
  });
}

const aid = (nativeId: string) => computeNativeAssetId({ tenant: TENANT, sourceType: 'git-repo', sourceAccount: 'acme', nativeId });

function expectExit10(fn: () => unknown): void {
  let thrown: unknown;
  try {
    fn();
  } catch (err) {
    thrown = err;
  }
  expect(thrown).toBeInstanceOf(InsufficientEvidenceError);
  expect((thrown as InsufficientEvidenceError).exitCode).toBe(10);
}

describe('reconcileSnapshots tombstone lifecycle', () => {
  it('first miss creates a missing tombstone, second miss confirms deletion', () => {
    const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));
    const s1 = build(DAY(0), mk(['a1', 'a2', 'a3']));
    const s2 = reconcileSnapshots({ current: build(DAY(1), mk(['a1', 'a2'])), previous: s1 });
    expect(s2.previousSnapshotDigest).toBe(s1.snapshotDigest);
    expect(s2.tombstones).toHaveLength(1);
    const missing = s2.tombstones[0]!;
    expect(missing.assetId).toBe(aid('github:acme/a3#deploy'));
    expect(missing.status).toBe('missing');
    expect(missing.consecutiveAbsences).toBe(1);
    expect(missing.confirmedDeletedAt).toBeNull();
    expect(missing.lastSeenAt).toBe(s1.observedAt);
    expect(missing.lastSeenSnapshotDigest).toBe(s1.snapshotDigest);
    expect(missing.firstMissingAt).toBe(s2.observedAt);
    expect(s2.counts).toMatchObject({ active: 2, missing: 1, confirmedDeleted: 0 });

    const s3 = reconcileSnapshots({ current: build(DAY(2), mk(['a1', 'a2'])), previous: s2 });
    expect(s3.tombstones).toHaveLength(1);
    const confirmed = s3.tombstones[0]!;
    expect(confirmed.status).toBe('confirmed_deleted');
    expect(confirmed.consecutiveAbsences).toBe(2);
    expect(confirmed.confirmedDeletedAt).toBe(s3.observedAt);
    expect(confirmed.firstMissingAt).toBe(s2.observedAt);
    expect(s3.counts).toMatchObject({ active: 2, missing: 0, confirmedDeleted: 1 });
  });

  it('honors a custom confirmAfterFullSnapshots window', () => {
    const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));
    const s1 = build(DAY(0), mk(['a1', 'a2']));
    const s2 = reconcileSnapshots({ current: build(DAY(1), mk(['a1'])), previous: s1 });
    const s3 = reconcileSnapshots({ current: build(DAY(2), mk(['a1'])), previous: s2, confirmAfterFullSnapshots: 3 });
    expect(s3.tombstones[0]?.status).toBe('missing');
    expect(s3.tombstones[0]?.consecutiveAbsences).toBe(2);
    const s4 = reconcileSnapshots({ current: build(DAY(3), mk(['a1'])), previous: s3, confirmAfterFullSnapshots: 3 });
    expect(s4.tombstones[0]?.status).toBe('confirmed_deleted');
    expect(s4.tombstones[0]?.consecutiveAbsences).toBe(3);
  });

  it('rejects confirmation windows below 2', () => {
    const s1 = build(DAY(0), [raw('github:acme/a1#deploy', { id: 'a1' }, 'raw-a1')]);
    expect(() => reconcileSnapshots({ current: s1, previous: null, confirmAfterFullSnapshots: 1 })).toThrow(InsufficientEvidenceError);
    expect(() => reconcileSnapshots({ current: s1, previous: null, confirmAfterFullSnapshots: 0 })).toThrow(InsufficientEvidenceError);
  });

  it('treats the first snapshot as tombstone-free with a null previous digest', () => {
    const s1 = build(DAY(0), [raw('github:acme/a1#deploy', { id: 'a1' }, 'raw-a1')]);
    const first = reconcileSnapshots({ current: s1, previous: null });
    expect(first.tombstones).toHaveLength(0);
    expect(first.renameCandidates).toHaveLength(0);
    expect(first.previousSnapshotDigest).toBeNull();
  });
});

describe('fail-closed completeness gates', () => {
  it('buildAssetSnapshot throws InsufficientEvidenceError (exit 10) on incomplete evidence', () => {
    const raws = [raw('github:acme/a1#deploy', { id: 'a1' }, 'raw-a1')];
    const incompletePages = () =>
      buildAssetSnapshot({ tenant: TENANT, observedAt: DAY(0), extractor: EXTRACTOR, sources: [source(1, { pagesComplete: false })], rawAssets: raws });
    expect(() => incompletePages()).toThrow(InsufficientEvidenceError);
    const countMismatch = () =>
      buildAssetSnapshot({ tenant: TENANT, observedAt: DAY(0), extractor: EXTRACTOR, sources: [source(5)], rawAssets: raws });
    expect(() => countMismatch()).toThrow(InsufficientEvidenceError);
    try {
      countMismatch();
    } catch (err) {
      expect((err as InsufficientEvidenceError).exitCode).toBe(10);
      expect((err as InsufficientEvidenceError).reason).toContain('sourceReportedCount');
    }
  });

  it('allowIncompleteSnapshot yields an explicit incomplete snapshot with zero tombstones', () => {
    const raws = [raw('github:acme/a1#deploy', { id: 'a1' }, 'raw-a1')];
    const incomplete = buildAssetSnapshot({
      tenant: TENANT,
      observedAt: DAY(0),
      extractor: EXTRACTOR,
      sources: [source(1, { pagesComplete: false })],
      rawAssets: raws,
      allowIncompleteSnapshot: true,
    });
    expect(incomplete.complete).toBe(false);
    expect(incomplete.incompleteReason).toContain('pagesComplete');
    expect(incomplete.tombstones).toHaveLength(0);
    expect(incomplete.renameCandidates).toHaveLength(0);
  });

  it('conflicting duplicate records (same assetId, differing contentId) fail closed and are never tombstoned (L-021)', () => {
    const assetId = aid('github:acme/a1#deploy');
    const s1 = build(DAY(0), [raw('github:acme/a1#deploy', { id: 'a1' }, 'raw-a1')]);
    // A is active in S1; in S2 (and S3) it appears twice with conflicting contentIds.
    const conflicting = [raw('github:acme/a1#deploy', { id: 'a1' }, 'raw-a1'), raw('github:acme/a1#deploy', { id: 'a1-conflict' }, 'raw-a1-conflict')];
    // the default build itself fails closed on the conflict
    expectExit10(() => build(DAY(1), conflicting));
    const incompleteS2 = build(DAY(1), conflicting, { allowIncomplete: true });
    expect(incompleteS2.complete).toBe(false);
    expect(incompleteS2.incompleteReason).toContain(assetId);
    expect(incompleteS2.tombstones).toHaveLength(0);
    expectExit10(() => reconcileSnapshots({ current: incompleteS2, previous: s1 }));
    // S3 observes the same conflict: still refuses, A never becomes missing or confirmed_deleted
    const incompleteS3 = build(DAY(2), conflicting, { allowIncomplete: true });
    expect(incompleteS3.complete).toBe(false);
    expect(incompleteS3.incompleteReason).toContain(assetId);
    expectExit10(() => reconcileSnapshots({ current: incompleteS3, previous: s1 }));
    expect(incompleteS3.tombstones).toHaveLength(0);
  });

  it('refuses a hand-crafted complete:true snapshot that carries unresolved duplicates (exit 10)', () => {
    const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));
    const s1 = build(DAY(0), mk(['a1', 'a2']));
    const { snapshotDigest: _stale, ...withoutDigest } = s1;
    void _stale;
    const doctored = {
      ...withoutDigest,
      counts: { ...s1.counts, unresolvedDuplicates: 2, rejected: s1.counts.rejected + 2, raw: s1.counts.raw + 2 },
    };
    const doctoredSnapshot = { ...doctored, snapshotDigest: scopeDigest('snapshot', doctored) } as AssetSnapshot;
    let thrown: unknown;
    try {
      reconcileSnapshots({ current: doctoredSnapshot, previous: s1 });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(InsufficientEvidenceError);
    expect((thrown as InsufficientEvidenceError).exitCode).toBe(10);
    expect((thrown as InsufficientEvidenceError).reason).toContain('unresolved duplicate');
    expect(doctoredSnapshot.tombstones).toHaveLength(0);
  });

  it('malformed nativeId records in S2 fail closed and never tombstone live assets (L-023 B2 repro)', () => {
    const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));
    const s1 = build(DAY(0), mk(['a1', 'a2', 'a3']));
    expect(s1.counts.active).toBe(3);
    const malformed = [raw('bad', { id: 'a1' }, 'raw-a1'), raw('bad-two', { id: 'a2' }, 'raw-a2'), raw('bad-three', { id: 'a3' }, 'raw-a3')];
    // default build fails closed
    expectExit10(() => build(DAY(1), malformed));
    const s2Incomplete = build(DAY(1), malformed, { allowIncomplete: true });
    expect(s2Incomplete.complete).toBe(false);
    expect(s2Incomplete.counts).toMatchObject({ active: 0, rejected: 3, unresolvedDuplicates: 0 });
    expect(s2Incomplete.tombstones).toHaveLength(0);
    expect(s2Incomplete.incompleteReason).toContain('rejected 3');
    // reconciliation refuses outright, creating zero tombstones (assets are never silently deleted)
    expectExit10(() => reconcileSnapshots({ current: s2Incomplete, previous: s1 }));
    expect(s1.tombstones).toHaveLength(0);
    expect(s1.counts.active).toBe(3);
    const s3Incomplete = build(DAY(2), malformed, { allowIncomplete: true });
    expectExit10(() => reconcileSnapshots({ current: s3Incomplete, previous: s2Incomplete }));
  });

  it('cross-tenant rejected records fail closed with zero tombstones (L-023)', () => {
    const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));
    const s1 = build(DAY(0), mk(['a1', 'a2', 'a3']));
    const foreign = mk(['a1', 'a2', 'a3']).map((r) => ({ ...r, nativeKey: { ...r.nativeKey, tenant: 'globex' } }));
    expectExit10(() => build(DAY(1), foreign));
    const s2Incomplete = build(DAY(1), foreign, { allowIncomplete: true });
    expect(s2Incomplete.complete).toBe(false);
    expect(s2Incomplete.counts).toMatchObject({ active: 0, rejected: 3, unresolvedDuplicates: 0 });
    expect(s2Incomplete.incompleteReason).toContain('tenant_mismatch');
    expect(s2Incomplete.tombstones).toHaveLength(0);
    expectExit10(() => reconcileSnapshots({ current: s2Incomplete, previous: s1 }));
    expect(s1.tombstones).toHaveLength(0);
  });

  it('refuses a hand-crafted complete:true snapshot that carries rejected records (exit 10)', () => {
    const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));
    const s1 = build(DAY(0), mk(['a1', 'a2']));
    const base = build(DAY(1), mk(['a1', 'a2']));
    const { snapshotDigest: _stale, ...withoutDigest } = base;
    void _stale;
    const doctored = {
      ...withoutDigest,
      sources: [source(3)],
      counts: { ...base.counts, raw: base.counts.raw + 1, rejected: base.counts.rejected + 1, unresolvedDuplicates: 0 },
    };
    const doctoredSnapshot = { ...doctored, snapshotDigest: scopeDigest('snapshot', doctored) } as AssetSnapshot;
    let thrown: unknown;
    try {
      reconcileSnapshots({ current: doctoredSnapshot, previous: s1 });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(InsufficientEvidenceError);
    expect((thrown as InsufficientEvidenceError).exitCode).toBe(10);
    expect((thrown as InsufficientEvidenceError).reason).toContain('rejected discovery record');
    expect(doctoredSnapshot.tombstones).toHaveLength(0);
    // a rejected previous snapshot is refused too
    expectExit10(() => reconcileSnapshots({ current: build(DAY(2), mk(['a1', 'a2'])), previous: doctoredSnapshot }));
  });

  it('reconcileSnapshots refuses incomplete snapshots, creating zero tombstones', () => {    const raws = [raw('github:acme/a1#deploy', { id: 'a1' }, 'raw-a1')];
    const good = build(DAY(0), raws);
    const incomplete = build(DAY(1), raws, { allowIncomplete: true, sources: [source(1, { pagesComplete: false })] });
    expect(() => reconcileSnapshots({ current: incomplete, previous: good })).toThrow(InsufficientEvidenceError);
    expect(incomplete.tombstones).toHaveLength(0);
    // hand-crafted count mismatch (sum(sourceReportedCount) !== counts.raw) also refuses
    const countMismatch = { ...good, sources: [source(4)] };
    expect(() => reconcileSnapshots({ current: countMismatch, previous: good })).toThrow(InsufficientEvidenceError);
  });

  it('refuses reconciliation across tenants or against an incomplete previous snapshot', () => {
    const raws = [raw('github:acme/a1#deploy', { id: 'a1' }, 'raw-a1')];
    const s1 = build(DAY(0), raws);
    const otherTenant = buildAssetSnapshot({
      tenant: 'globex',
      observedAt: DAY(1),
      extractor: EXTRACTOR,
      sources: [source(1)],
      rawAssets: [{ ...raws[0]!, nativeKey: { ...raws[0]!.nativeKey, tenant: 'globex' } }],
    });
    expect(() => reconcileSnapshots({ current: otherTenant, previous: s1 })).toThrow(InsufficientEvidenceError);
    const incompletePrev = build(DAY(1), raws, { allowIncomplete: true, sources: [source(1, { pagesComplete: false })] });
    expect(() => reconcileSnapshots({ current: build(DAY(2), raws), previous: incompletePrev })).toThrow(InsufficientEvidenceError);
  });
});

describe('resurrection and rename detection', () => {
  it('resurrection restores the asset with previousConfirmedDeletion: true', () => {
    const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));
    const s1 = build(DAY(0), mk(['a1', 'a2', 'a3']));
    const s2 = reconcileSnapshots({ current: build(DAY(1), mk(['a1'])), previous: s1 });
    const s3 = reconcileSnapshots({ current: build(DAY(2), mk(['a1'])), previous: s2 });
    expect(s3.counts).toMatchObject({ confirmedDeleted: 2 });
    const s4 = reconcileSnapshots({ current: build(DAY(3), mk(['a1', 'a2', 'a3'])), previous: s3 });
    expect(s4.tombstones).toHaveLength(0);
    expect(s4.counts).toMatchObject({ active: 3, missing: 0, confirmedDeleted: 0 });
    for (const id of ['a2', 'a3']) {
      const asset = s4.assets.find((a) => a.assetId === aid(`github:acme/${id}#deploy`));
      expect(asset?.previousConfirmedDeletion).toBe(true);
    }
    const a1 = s4.assets.find((a) => a.assetId === aid('github:acme/a1#deploy'));
    expect(a1?.previousConfirmedDeletion).toBe(false);
  });

  it('surfaces rename candidates without auto-merging either assetId', () => {
    const content = { script: 'deploy\n' };
    const s1 = build(DAY(0), [raw('github:acme/old-name#deploy', content, 'raw-old')]);
    const s2 = reconcileSnapshots({ current: build(DAY(1), [raw('github:acme/new-name#deploy', content, 'raw-new')]), previous: s1 });
    expect(s2.assets).toHaveLength(1);
    expect(s2.assets[0]?.assetId).toBe(aid('github:acme/new-name#deploy'));
    expect(s2.tombstones).toHaveLength(1);
    expect(s2.tombstones[0]?.assetId).toBe(aid('github:acme/old-name#deploy'));
    expect(s2.tombstones[0]?.status).toBe('missing');
    expect(s2.renameCandidates).toEqual([
      { oldAssetId: aid('github:acme/old-name#deploy'), newAssetId: aid('github:acme/new-name#deploy'), contentId: s2.assets[0]?.contentId },
    ]);
    expect(s2.tombstones[0]?.reappearedAs).toBe(aid('github:acme/new-name#deploy'));
  });

  it('leaves reappearedAs null when a contentId matches multiple tombstones (ambiguous rename)', () => {
    const content = { script: 'deploy\n' };
    const s1 = build(DAY(0), [raw('github:acme/old-a#deploy', content, 'raw-a'), raw('github:acme/old-b#deploy', content, 'raw-b')]);
    const s2 = reconcileSnapshots({ current: build(DAY(1), [raw('github:acme/new#deploy', content, 'raw-new')]), previous: s1 });
    expect(s2.renameCandidates).toHaveLength(2);
    expect(s2.renameCandidates.map((c) => c.oldAssetId).sort()).toEqual([aid('github:acme/old-a#deploy'), aid('github:acme/old-b#deploy')].sort());
    expect(s2.tombstones.every((t) => t.reappearedAs === null)).toBe(true);
  });
});

describe('reconcileSnapshots validates both previous and current snapshots', () => {
  const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));
  const s1 = build(DAY(0), mk(['a1', 'a2']));
  const current = build(DAY(1), mk(['a1', 'a2']));

  it('rejects a previous snapshot with a forged snapshotDigest (exit 10)', () => {
    const forged = { ...s1, snapshotDigest: sha256Hex('forged-digest') };
    expectExit10(() => reconcileSnapshots({ current, previous: forged }));
  });

  it('rejects a tampered previous snapshot keeping a stale snapshotDigest (exit 10)', () => {
    const tampered = { ...s1, assets: s1.assets.slice(0, -1), counts: { ...s1.counts, active: s1.counts.active - 1 } };
    expectExit10(() => reconcileSnapshots({ current, previous: tampered }));
  });

  it('rejects a previous snapshot observed after the current one (exit 10)', () => {
    expectExit10(() => reconcileSnapshots({ current: build(DAY(0), mk(['a1', 'a2'])), previous: build(DAY(1), mk(['a1', 'a2'])) }));
  });

  it('rejects reconciling a snapshot against itself — equal observedAt (exit 10)', () => {
    expectExit10(() => reconcileSnapshots({ current: s1, previous: s1 }));
  });

  it('rejects a current snapshot whose previousSnapshotDigest does not match previous.snapshotDigest (exit 10)', () => {
    const chained = buildAssetSnapshot({
      tenant: TENANT,
      observedAt: DAY(1),
      extractor: EXTRACTOR,
      sources: [source(2)],
      rawAssets: mk(['a1', 'a2']),
      previousSnapshotDigest: sha256Hex('unrelated-chain'),
    });
    expectExit10(() => reconcileSnapshots({ current: chained, previous: s1 }));
  });
});

describe('snapshots returned by build/reconcile are immutable (in-place mutation hole closed)', () => {
  const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));

  it('removing an asset in place on a built snapshot is rejected and never silently succeeds', () => {
    const s1 = build(DAY(0), mk(['a1', 'a2']));
    expect(Object.isFrozen(s1)).toBe(true);
    expect(() => s1.assets.pop()).toThrow(TypeError);
    expect(s1.assets).toHaveLength(2);
    // the pristine (still fully validated) snapshot reconciles cleanly
    const s2 = reconcileSnapshots({ current: build(DAY(1), mk(['a1', 'a2'])), previous: s1 });
    expect(s2.tombstones).toHaveLength(0);
  });

  it('overwriting snapshotDigest in place on a built snapshot is rejected', () => {
    const s1 = build(DAY(0), mk(['a1']));
    const forged = sha256Hex('in-place-forgery');
    expect(() => { s1.snapshotDigest = forged; }).toThrow(TypeError);
    expect(s1.snapshotDigest).not.toBe(forged);
  });

  it('a reconcile output is equally frozen against in-place mutation', () => {
    const s1 = build(DAY(0), mk(['a1']));
    const s2 = reconcileSnapshots({ current: build(DAY(1), mk(['a1'])), previous: s1 });
    expect(Object.isFrozen(s2)).toBe(true);
    expect(() => s2.tombstones.pop()).toThrow(TypeError);
  });
});
