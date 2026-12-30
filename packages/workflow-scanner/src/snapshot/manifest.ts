/**
 * Canonical `PopulationManifest` assembly (Sprint 4, ADR-0007): deterministic, digest-stamped
 * ledger where `D = active ∪ missing`, every requirement partitions `D = S_r ⊎ O_r ⊎ U_r`,
 * and unsigned exclusions are exactly zero (enforced again by `PopulationManifestSchema.parse`).
 * `confirmed_deleted` tombstones leave the denominator and live only in `tombstoneRegister`.
 */
import {
  EVIDENCE_DISCLAIMER,
  PopulationManifestSchema,
  scopeDigest,
  type AssetSnapshot,
  type ManifestAsset,
  type ManifestTombstoneEntry,
  type PopulationManifest,
  type ReconciliationSamples,
  type ScopeDecision,
  type SignedWaiver,
} from '@arx-sec/ir';
import { InsufficientEvidenceError } from './reconcile.js';

export interface AssemblePopulationManifestInput {
  manifestId: string;
  snapshot: AssetSnapshot;
  scopeDecisions: readonly ScopeDecision[];
  signedExclusions?: readonly SignedWaiver[];
  period: { start: string; end: string };
  generatedAt: string;
  extractorVersions?: Record<string, string>;
  limitations: readonly string[];
  reconciliationSamples?: ReconciliationSamples;
}

function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function assertComplete(snapshot: AssetSnapshot): void {
  if (!snapshot.complete) {
    throw new InsufficientEvidenceError(`snapshot ${snapshot.snapshotDigest} is incomplete: ${snapshot.incompleteReason ?? 'unknown reason'}`);
  }
  if (snapshot.sources.some((s) => !s.pagesComplete)) {
    throw new InsufficientEvidenceError('snapshot has a source with pagesComplete: false');
  }
  const reported = snapshot.sources.reduce((sum, s) => sum + s.sourceReportedCount, 0);
  if (reported !== snapshot.counts.raw) {
    throw new InsufficientEvidenceError(`snapshot sourceReportedCount sum (${reported}) does not match counts.raw (${snapshot.counts.raw})`);
  }
}

function defaultSamples(assets: readonly ManifestAsset[]): ReconciliationSamples {
  const sample = assets.slice(0, 10).map((a) => a.assetId);
  return { sourceToReport: sample, reportToSource: sample };
}

/**
 * Assembles and validates the canonical population manifest for a complete snapshot.
 * All counts are derived strictly from the embedded arrays and `snapshot.counts`; all
 * digests (including `manifestDigest`) are recomputed via `scopeDigest` and re-verified
 * by `PopulationManifestSchema.parse`.
 */
export function assemblePopulationManifest(input: AssemblePopulationManifestInput): PopulationManifest {
  const { snapshot } = input;
  assertComplete(snapshot);

  const assets: ManifestAsset[] = [
    ...snapshot.assets.map((a) => ({ assetId: a.assetId, nativeKey: a.nativeKey, contentId: a.contentId, locator: a.locator, status: 'active' as const })),
    ...snapshot.tombstones
      .filter((t) => t.status === 'missing')
      .map((t) => ({ assetId: t.assetId, nativeKey: t.nativeKey, contentId: t.contentId, locator: t.locator, status: 'missing' as const })),
  ];
  assets.sort((a, b) => cmpStr(a.assetId, b.assetId));

  const scopeDecisions = [...input.scopeDecisions].sort(
    (a, b) => cmpStr(`${a.assetId}\u0000${a.requirementId}`, `${b.assetId}\u0000${b.requirementId}`),
  );

  const tombstoneRegister: ManifestTombstoneEntry[] = snapshot.tombstones.map((t) => ({
    assetId: t.assetId,
    nativeKey: t.nativeKey,
    status: t.status,
    firstMissingAt: t.firstMissingAt,
    confirmedDeletedAt: t.confirmedDeletedAt,
  }));
  tombstoneRegister.sort((a, b) => cmpStr(a.assetId, b.assetId));

  const signedExclusions = [...(input.signedExclusions ?? [])].sort((a, b) => cmpStr(a.waiverId, b.waiverId));
  const reconciliationSamples = input.reconciliationSamples ?? defaultSamples(assets);

  const inScope = scopeDecisions.filter((d) => d.value === 'IN_SCOPE').length;
  const outOfScope = scopeDecisions.filter((d) => d.value === 'OUT_OF_SCOPE').length;
  const unknown = scopeDecisions.filter((d) => d.value === 'UNKNOWN').length;
  const active = assets.filter((a) => a.status === 'active').length;
  const missing = assets.filter((a) => a.status === 'missing').length;
  const confirmedDeleted = tombstoneRegister.filter((t) => t.status === 'confirmed_deleted').length;

  const counts = {
    raw: snapshot.counts.raw,
    normalized: snapshot.counts.normalized,
    duplicates: snapshot.counts.duplicates,
    unresolvedDuplicates: snapshot.counts.unresolvedDuplicates,
    rejected: snapshot.counts.rejected,
    active,
    missing,
    confirmedDeleted,
    denominatorAssets: assets.length,
    inScope,
    outOfScope,
    unknown,
    unsignedExclusions: 0 as const,
  };
  const scopeCompleteness = scopeDecisions.length === 0 ? 1 : (inScope + outOfScope) / scopeDecisions.length;

  const withoutDigest: Omit<PopulationManifest, 'manifestDigest'> = {
    contractVersion: '0.1.0',
    manifestId: input.manifestId,
    tenant: snapshot.tenant,
    snapshotDigest: snapshot.snapshotDigest,
    period: { start: input.period.start, end: input.period.end },
    generatedAt: input.generatedAt,
    sources: [...snapshot.sources],
    extractorVersions: input.extractorVersions ?? {},
    assets,
    scopeDecisions,
    tombstoneRegister,
    signedExclusions,
    reconciliationSamples,
    counts,
    scopeCompleteness,
    digests: {
      assets: scopeDigest('assets', assets),
      decisions: scopeDigest('decisions', scopeDecisions),
      tombstones: scopeDigest('tombstones', tombstoneRegister),
    },
    evidenceDisclaimer: EVIDENCE_DISCLAIMER,
    limitations: [...input.limitations],
  };
  const manifest: PopulationManifest = { ...withoutDigest, manifestDigest: scopeDigest('manifest', withoutDigest) };
  return PopulationManifestSchema.parse(manifest);
}
