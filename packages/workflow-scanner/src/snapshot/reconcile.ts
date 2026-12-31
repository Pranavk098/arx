/**
 * Full-snapshot reconciliation (Sprint 4, ADR-0007): builds `AssetSnapshot`s from raw
 * discovery records and reconciles consecutive complete snapshots into tombstones,
 * resurrections and non-heuristic rename candidates.
 *
 * Fail-closed: incomplete snapshots (or short confirmation windows) throw
 * `InsufficientEvidenceError` (CLI exit code 10) and create ZERO tombstones.
 */
import {
  AssetSnapshotSchema,
  scopeDigest,
  type AssetRecord,
  type AssetSnapshot,
  type RenameCandidate,
  type SnapshotCounts,
  type SourceLineage,
  type Tombstone,
} from '@arx-sec/ir';
import { deduplicateRawAssets, type RawDiscoveredAsset } from './identity.js';

export class InsufficientEvidenceError extends Error {
  readonly exitCode = 10 as const;
  readonly reason: string;

  constructor(reason: string) {
    super(`insufficient evidence: ${reason}`);
    this.name = 'InsufficientEvidenceError';
    this.reason = reason;
  }
}

export interface ExtractorDescriptor {
  id: string;
  version: string;
  normalizationVersion: string;
}

export interface BuildAssetSnapshotInput {
  tenant: string;
  observedAt: string;
  extractor: ExtractorDescriptor;
  sources: readonly SourceLineage[];
  rawAssets: readonly RawDiscoveredAsset[];
  previousSnapshotDigest?: string | null;
  limitations?: readonly string[];
  /** Build a `complete: false` snapshot instead of throwing when evidence is incomplete. */
  allowIncompleteSnapshot?: boolean;
}

function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function completenessIssues(sources: readonly SourceLineage[], rawCount: number): string[] {
  const issues: string[] = [];
  for (const source of sources) {
    if (!source.pagesComplete) {
      issues.push(`source ${source.sourceType}/${source.sourceAccount} did not complete pagination (pagesComplete: false)`);
    }
  }
  const reported = sources.reduce((sum, s) => sum + s.sourceReportedCount, 0);
  if (reported !== rawCount) {
    issues.push(`sourceReportedCount sum (${reported}) does not match raw record count (${rawCount})`);
  }
  return issues;
}

function snapshotDigestOf(withoutDigest: Omit<AssetSnapshot, 'snapshotDigest'>): string {
  return scopeDigest('snapshot', withoutDigest);
}

/** A prior rename pointer survives only while the successor asset is still active. */
function preservedReappearedAs(prevTombstone: Tombstone, currentActiveMap: ReadonlyMap<string, AssetRecord>): string | null {
  if (prevTombstone.reappearedAs !== null && currentActiveMap.has(prevTombstone.reappearedAs)) {
    return prevTombstone.reappearedAs;
  }
  return null;
}

function countsFor(
  dedupCounts: SnapshotCounts | Pick<SnapshotCounts, 'raw' | 'normalized' | 'duplicates' | 'unresolvedDuplicates' | 'rejected'>,
  assets: readonly AssetRecord[],
  tombstones: readonly Tombstone[],
): SnapshotCounts {
  return {
    raw: dedupCounts.raw,
    normalized: dedupCounts.normalized,
    duplicates: dedupCounts.duplicates,
    unresolvedDuplicates: dedupCounts.unresolvedDuplicates,
    rejected: dedupCounts.rejected,
    active: assets.length,
    missing: tombstones.filter((t) => t.status === 'missing').length,
    confirmedDeleted: tombstones.filter((t) => t.status === 'confirmed_deleted').length,
  };
}

/**
 * Deduplicates raw discovery records and builds a validated, digest-stamped
 * `AssetSnapshot`. Completeness checks: every source must report `pagesComplete: true`
 * and `sum(sourceReportedCount) === rawAssets.length`; otherwise the build fails closed
 * with `InsufficientEvidenceError` unless `allowIncompleteSnapshot` yields an explicit
 * `complete: false` snapshot with zero tombstones.
 */
export function buildAssetSnapshot(input: BuildAssetSnapshotInput): AssetSnapshot {
  const dedup = deduplicateRawAssets(input.rawAssets, input.tenant);
  const issues = completenessIssues(input.sources, input.rawAssets.length);
  // Conflicting records (same assetId, differing contentId) are ambiguity in D (L-021):
  // the snapshot must be incomplete so reconciliation can never tombstone them away.
  if (dedup.conflicts.length > 0) {
    issues.push(`conflicting duplicate records (same assetId, differing contentId) for assetId(s): ${dedup.conflicts.map((c) => c.assetId).join(', ')}`);
  }
  // Malformed or cross-tenant records (L-023): a rejected record means assets that should be
  // in D may be missing, so the snapshot must be incomplete or reconciliation could tombstone live assets.
  if (dedup.rejections.length > 0) {
    issues.push(`rejected ${dedup.rejections.length} malformed or cross-tenant discovery record(s) (first: ${dedup.rejections[0]!.reason})`);
  } else if (dedup.counts.rejected > 0 && dedup.conflicts.length === 0) {
    issues.push(`rejected ${dedup.counts.rejected} discovery record(s)`);
  }
  const complete = issues.length === 0;
  if (!complete && !input.allowIncompleteSnapshot) {
    throw new InsufficientEvidenceError(issues.join('; '));
  }
  const tombstones: Tombstone[] = [];
  const renameCandidates: RenameCandidate[] = [];
  const withoutDigest: Omit<AssetSnapshot, 'snapshotDigest'> = {
    contractVersion: '0.1.0' as const,
    tenant: input.tenant,
    snapshotKind: 'full' as const,
    observedAt: input.observedAt,
    extractor: input.extractor,
    sources: [...input.sources],
    previousSnapshotDigest: input.previousSnapshotDigest ?? null,
    complete,
    incompleteReason: complete ? null : issues.join('; '),
    assets: dedup.assets,
    tombstones,
    renameCandidates,
    counts: countsFor(dedup.counts, dedup.assets, tombstones),
    limitations: [...(input.limitations ?? [])],
  };
  const snapshot: AssetSnapshot = { ...withoutDigest, snapshotDigest: snapshotDigestOf(withoutDigest) };
  return parseSnapshot(snapshot);
}

export interface ReconcileSnapshotsInput {
  current: AssetSnapshot;
  previous: AssetSnapshot | null;
  /** Tombstone confirmation window in consecutive complete misses (default 2, minimum 2). */
  confirmAfterFullSnapshots?: number;
}

/**
 * Snapshots this module already contract-validated (its own build/reconcile outputs).
 *
 * A blind skip would let a caller mutate a validated snapshot in place (e.g.
 * `snap.assets.pop()` or overwriting `snapshotDigest`) and reuse it unvalidated, so
 * every snapshot is deep-frozen before it is marked here and the skip additionally
 * requires `Object.isFrozen`: a frozen, already-validated object cannot change, while
 * any hand-crafted, forged or tampered snapshot is unfrozen and therefore always
 * fully re-validated.
 */
const validatedSnapshots = new WeakSet<object>();

/** Recursively freezes plain data so no in-place mutation can invalidate a cached validation. */
function deepFreeze(value: unknown): void {
  if (value === null || typeof value !== 'object' || Object.isFrozen(value)) return;
  for (const key of Object.keys(value as Record<string, unknown>)) {
    deepFreeze((value as Record<string, unknown>)[key]);
  }
  Object.freeze(value);
}

function parseSnapshot(snapshot: AssetSnapshot): AssetSnapshot {
  const parsed = AssetSnapshotSchema.parse(snapshot);
  deepFreeze(parsed);
  validatedSnapshots.add(parsed);
  return parsed;
}

function parseValidSnapshot(snapshot: AssetSnapshot, role: 'previous' | 'current'): void {
  if (validatedSnapshots.has(snapshot) && Object.isFrozen(snapshot)) return;
  try {
    parseSnapshot(snapshot);
  } catch (err) {
    const detail = err instanceof Error ? err.message.split('\n')[0] ?? err.message : String(err);
    throw new InsufficientEvidenceError(`${role} snapshot failed contract validation: ${detail}`);
  }
}

/**
 * Reconciles the current complete snapshot against the previous one:
 * - 1st complete miss → `Tombstone(status: 'missing', consecutiveAbsences: 1)`;
 * - `confirmAfterFullSnapshots` consecutive misses → `confirmed_deleted`;
 * - reappearance of a confirmed-deleted asset → active with `previousConfirmedDeletion: true`;
 * - brand-new asset sharing a tombstoned `contentId` → `renameCandidates[]` entry and an
 *   unambiguous `reappearedAs` pointer, never a heuristic auto-merge (both assetIds stay visible).
 * Refuses to reconcile anything incomplete, creating zero tombstones.
 */
export function reconcileSnapshots(input: ReconcileSnapshotsInput): AssetSnapshot {
  const { current, previous } = input;
  const confirmAfter = input.confirmAfterFullSnapshots ?? 2;
  if (!Number.isInteger(confirmAfter) || confirmAfter < 2) {
    throw new InsufficientEvidenceError(`confirmAfterFullSnapshots must be an integer >= 2 (received ${String(confirmAfter)})`);
  }
  parseValidSnapshot(current, 'current');
  if (previous !== null) parseValidSnapshot(previous, 'previous');
  if (!current.complete) {
    throw new InsufficientEvidenceError(`current snapshot is incomplete: ${current.incompleteReason ?? 'unknown reason'}`);
  }
  if (current.counts.unresolvedDuplicates > 0) {
    // Even a hand-crafted complete:true snapshot carrying unresolved duplicates is
    // ambiguity in D: refuse outright so no present-but-conflicting asset can ever be
    // tombstoned or silently dropped from the denominator.
    throw new InsufficientEvidenceError(`current snapshot carries ${current.counts.unresolvedDuplicates} unresolved duplicate records (same assetId with differing contentId); refusing to reconcile and creating zero tombstones`);
  }
  if (current.counts.rejected > 0) {
    throw new InsufficientEvidenceError(
      `current snapshot carries ${current.counts.rejected} rejected discovery record(s); refusing to reconcile and creating zero tombstones`,
    );
  }
  if (current.sources.some((s) => !s.pagesComplete)) {
    throw new InsufficientEvidenceError('current snapshot has a source with pagesComplete: false');
  }
  const currentReported = current.sources.reduce((sum, s) => sum + s.sourceReportedCount, 0);
  if (currentReported !== current.counts.raw) {
    throw new InsufficientEvidenceError(`current snapshot sourceReportedCount sum (${currentReported}) does not match counts.raw (${current.counts.raw})`);
  }
  if (previous !== null && !previous.complete) {
    throw new InsufficientEvidenceError(`previous snapshot is incomplete: ${previous.incompleteReason ?? 'unknown reason'}`);
  }
  if (previous !== null && (previous.counts.rejected > 0 || previous.counts.unresolvedDuplicates > 0)) {
    throw new InsufficientEvidenceError(
      `previous snapshot carries ${previous.counts.rejected} rejected and ${previous.counts.unresolvedDuplicates} unresolved duplicate discovery record(s); refusing to reconcile`,
    );
  }
  if (previous !== null && previous.tenant !== current.tenant) {
    throw new InsufficientEvidenceError(`previous snapshot tenant "${previous.tenant}" does not match current tenant "${current.tenant}"`);
  }
  if (previous !== null && current.snapshotDigest === previous.snapshotDigest) {
    throw new InsufficientEvidenceError(`current and previous snapshots share snapshotDigest ${current.snapshotDigest} — self-reconcile or replayed snapshot refused`);
  }
  if (previous !== null) {
    const prevMs = Date.parse(previous.observedAt);
    const curMs = Date.parse(current.observedAt);
    if (!Number.isFinite(prevMs) || !Number.isFinite(curMs) || prevMs >= curMs) {
      throw new InsufficientEvidenceError(`previous snapshot observedAt (${previous.observedAt}) must be strictly before current observedAt (${current.observedAt})`);
    }
    if (current.previousSnapshotDigest !== null && current.previousSnapshotDigest !== previous.snapshotDigest) {
      throw new InsufficientEvidenceError(`current snapshot previousSnapshotDigest (${current.previousSnapshotDigest}) does not match previous snapshotDigest (${previous.snapshotDigest})`);
    }
  }

  if (previous === null) {
    // A snapshot that is already in canonical first-snapshot shape is returned as-is:
    // it was contract-validated above, and re-digesting + re-parsing identical content
    // would double the O(N) validation cost on every initial build.
    const alreadyFirst =
      current.previousSnapshotDigest === null &&
      current.tombstones.length === 0 &&
      current.renameCandidates.length === 0 &&
      current.counts.missing === 0 &&
      current.counts.confirmedDeleted === 0;
    if (alreadyFirst) return current;
    const first = { ...current, previousSnapshotDigest: null, tombstones: [] as Tombstone[], renameCandidates: [] as RenameCandidate[] };
    first.counts = countsFor(current.counts, first.assets, first.tombstones);
    return parseSnapshot(reDigest(first));
  }
  const prevActiveMap = new Map(previous.assets.map((a) => [a.assetId, a]));
  const prevMissingMap = new Map(previous.tombstones.filter((t) => t.status === 'missing').map((t) => [t.assetId, t]));
  const prevConfirmedMap = new Map(previous.tombstones.filter((t) => t.status === 'confirmed_deleted').map((t) => [t.assetId, t]));
  const currentActiveMap = new Map(current.assets.map((a) => [a.assetId, a]));

  const assets: AssetRecord[] = current.assets.map((asset) => {
    if (prevConfirmedMap.has(asset.assetId)) return { ...asset, previousConfirmedDeletion: true };
    if (prevMissingMap.has(asset.assetId)) return { ...asset, previousConfirmedDeletion: false };
    return { ...asset };
  });

  const tombstones: Tombstone[] = [];
  for (const [assetId, prevAsset] of prevActiveMap) {
    if (currentActiveMap.has(assetId)) continue;
    tombstones.push({
      assetId,
      nativeKey: prevAsset.nativeKey,
      contentId: prevAsset.contentId,
      locator: prevAsset.locator,
      status: 'missing',
      firstMissingAt: current.observedAt,
      lastSeenAt: previous.observedAt,
      lastSeenSnapshotDigest: previous.snapshotDigest,
      consecutiveAbsences: 1,
      confirmedDeletedAt: null,
      reappearedAs: null,
    });
  }
  for (const [assetId, prevTombstone] of prevMissingMap) {
    if (currentActiveMap.has(assetId)) continue; // restored to active, tombstone drops
    const consecutiveAbsences = prevTombstone.consecutiveAbsences + 1;
    const confirmed = consecutiveAbsences >= confirmAfter;
    tombstones.push({
      ...prevTombstone,
      status: confirmed ? 'confirmed_deleted' : 'missing',
      consecutiveAbsences,
      confirmedDeletedAt: confirmed ? current.observedAt : null,
      reappearedAs: preservedReappearedAs(prevTombstone, currentActiveMap),
    });
  }
  for (const [assetId, confirmedTombstone] of prevConfirmedMap) {
    if (currentActiveMap.has(assetId)) continue; // resurrection: handled via previousConfirmedDeletion above
    tombstones.push({ ...confirmedTombstone }); // copy: previous tombstones are frozen, and rename detection may set reappearedAs below
  }

  // Rename detection: brand-new assets sharing a tombstoned contentId. Never auto-merges —
  // both the tombstoned old assetId and the active new assetId stay fully visible.
  const prevKnownIds = new Set([...prevActiveMap.keys(), ...prevMissingMap.keys(), ...prevConfirmedMap.keys()]);
  const tombstonesByContentId = new Map<string, Tombstone[]>();
  for (const tombstone of tombstones) {
    let bucket = tombstonesByContentId.get(tombstone.contentId);
    if (!bucket) {
      bucket = [];
      tombstonesByContentId.set(tombstone.contentId, bucket);
    }
    bucket.push(tombstone);
  }
  const renameCandidates: RenameCandidate[] = [];
  for (const asset of assets) {
    if (prevKnownIds.has(asset.assetId)) continue;
    const matches = tombstonesByContentId.get(asset.contentId) ?? [];
    for (const tombstone of matches) {
      renameCandidates.push({ oldAssetId: tombstone.assetId, newAssetId: asset.assetId, contentId: asset.contentId });
    }
    if (matches.length === 1) (matches[0] as Tombstone).reappearedAs = asset.assetId;
  }
  renameCandidates.sort((a, b) => cmpStr(a.oldAssetId, b.oldAssetId) || cmpStr(a.newAssetId, b.newAssetId));

  assets.sort((a, b) => cmpStr(a.assetId, b.assetId));
  tombstones.sort((a, b) => cmpStr(a.assetId, b.assetId));

  const next = { ...current, assets, tombstones, renameCandidates, previousSnapshotDigest: previous.snapshotDigest };
  next.counts = countsFor(current.counts, assets, tombstones);
  return parseSnapshot(reDigest(next));
}

function reDigest(snapshot: AssetSnapshot): AssetSnapshot {
  const { snapshotDigest: _stale, ...withoutDigest } = snapshot;
  void _stale;
  return { ...withoutDigest, snapshotDigest: snapshotDigestOf(withoutDigest) };
}
