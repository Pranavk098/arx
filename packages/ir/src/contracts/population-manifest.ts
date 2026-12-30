/**
 * Contract 9/10 — PopulationManifest v0.1 (ADR-0007, I-4).
 * Canonical full-snapshot population ledger. `D = active ∪ missing` (`denominatorAssets`);
 * for every distinct requirementId, `D = S_r ⊎ O_r ⊎ U_r` (pairwise disjoint, exact
 * cardinality), while `counts.inScope/outOfScope/unknown` roll up per-decision totals
 * across all requirements (`inScope + outOfScope + unknown === scopeDecisions.length ===
 * denominatorAssets × requirementCount`), with zero unsigned exclusions, recomputed
 * counts/digests, and the fixed empirical-evidence disclaimer.
 */
import { z } from 'zod';
import {
  CountSchema,
  IsoDateTimeSchema,
  ProbabilitySchema,
  Sha256HexSchema,
  SlugSchema,
} from './common.js';
import { EVIDENCE_DISCLAIMER } from './attestation-bundle.js';
import {
  AssetContentIdSchema,
  AssetNativeIdHashSchema,
  NativeAssetIdSchema,
  SourceLineageSchema,
} from './asset-snapshot.js';
import { ScopeDecisionSchema, SignedWaiverSchema } from './scope-decision.js';
import { scopeDigest } from '../scope-digest.js';

export const ManifestAssetSchema = z
  .object({
    assetId: AssetNativeIdHashSchema,
    nativeKey: NativeAssetIdSchema,
    contentId: AssetContentIdSchema,
    locator: z.string().min(1),
    status: z.enum(['active', 'missing']),
  })
  .strict();

export const ManifestTombstoneEntrySchema = z
  .object({
    assetId: AssetNativeIdHashSchema,
    nativeKey: NativeAssetIdSchema,
    status: z.enum(['missing', 'confirmed_deleted']),
    firstMissingAt: IsoDateTimeSchema,
    confirmedDeletedAt: IsoDateTimeSchema.nullable(),
  })
  .strict()
  .superRefine((t, ctx) => {
    if ((t.status === 'confirmed_deleted') !== (t.confirmedDeletedAt !== null)) {
      ctx.addIssue({
        code: 'custom',
        path: ['confirmedDeletedAt'],
        message: 'confirmedDeletedAt is set iff status is confirmed_deleted',
      });
    }
  });

export const ReconciliationSamplesSchema = z
  .object({
    sourceToReport: z.array(z.string()),
    reportToSource: z.array(z.string()),
  })
  .strict();

export const ManifestCountsSchema = z
  .object({
    raw: CountSchema,
    normalized: CountSchema,
    duplicates: CountSchema,
    unresolvedDuplicates: CountSchema,
    rejected: CountSchema,
    active: CountSchema,
    missing: CountSchema,
    confirmedDeleted: CountSchema,
    denominatorAssets: CountSchema,
    inScope: CountSchema,
    outOfScope: CountSchema,
    unknown: CountSchema,
    unsignedExclusions: z.literal(0),
  })
  .strict();

export const ManifestDigestsSchema = z
  .object({
    assets: Sha256HexSchema,
    decisions: Sha256HexSchema,
    tombstones: Sha256HexSchema,
  })
  .strict();

function strictlyAscendingBy<T>(items: readonly T[], key: (item: T) => string): boolean {
  for (let i = 1; i < items.length; i += 1) {
    if (!(key(items[i - 1] as T) < key(items[i] as T))) return false;
  }
  return true;
}

export const PopulationManifestSchema = z
  .object({
    contractVersion: z.literal('0.1.0'),
    manifestDigest: Sha256HexSchema,
    manifestId: SlugSchema,
    tenant: SlugSchema,
    snapshotDigest: Sha256HexSchema,
    period: z
      .object({
        start: IsoDateTimeSchema,
        end: IsoDateTimeSchema,
      })
      .strict(),
    generatedAt: IsoDateTimeSchema,
    sources: z.array(SourceLineageSchema).min(1),
    extractorVersions: z.record(z.string(), z.string()),
    assets: z.array(ManifestAssetSchema),
    scopeDecisions: z.array(ScopeDecisionSchema),
    tombstoneRegister: z.array(ManifestTombstoneEntrySchema),
    signedExclusions: z.array(SignedWaiverSchema),
    reconciliationSamples: ReconciliationSamplesSchema,
    counts: ManifestCountsSchema,
    scopeCompleteness: ProbabilitySchema,
    digests: ManifestDigestsSchema,
    evidenceDisclaimer: z.literal(EVIDENCE_DISCLAIMER),
    limitations: z.array(z.string().min(1)).min(1),
  })
  .strict()
  .superRefine((m, ctx) => {
    const issue = (path: (string | number)[], message: string) => ctx.addIssue({ code: 'custom', path, message });

    if (!strictlyAscendingBy(m.assets, (a) => a.assetId)) {
      issue(['assets'], 'assets must be strictly ascending and unique by assetId (UTF-16 code-unit order)');
    }
    if (!strictlyAscendingBy(m.scopeDecisions, (d) => `${d.assetId}\u0000${d.requirementId}`)) {
      issue(
        ['scopeDecisions'],
        'scopeDecisions must be strictly ascending and unique by (assetId, requirementId) in UTF-16 code-unit order',
      );
    }
    if (!strictlyAscendingBy(m.tombstoneRegister, (t) => t.assetId)) {
      issue(['tombstoneRegister'], 'tombstoneRegister must be strictly ascending and unique by assetId (UTF-16 code-unit order)');
    }

    for (let i = 0; i < m.assets.length; i += 1) {
      const asset = m.assets[i] as (typeof m.assets)[number];
      if (asset.assetId !== `aid1_${scopeDigest('nativeId', asset.nativeKey)}`) {
        issue(['assets', i, 'assetId'], 'assetId must equal aid1_<scopeDigest(nativeId, nativeKey)>');
      }
      if (asset.nativeKey.tenant !== m.tenant) {
        issue(['assets', i, 'nativeKey', 'tenant'], 'asset tenant must match manifest tenant');
      }
    }
    for (let i = 0; i < m.tombstoneRegister.length; i += 1) {
      const t = m.tombstoneRegister[i] as (typeof m.tombstoneRegister)[number];
      if (t.assetId !== `aid1_${scopeDigest('nativeId', t.nativeKey)}`) {
        issue(['tombstoneRegister', i, 'assetId'], 'tombstone assetId must equal aid1_<scopeDigest(nativeId, nativeKey)>');
      }
      if (t.nativeKey.tenant !== m.tenant) {
        issue(['tombstoneRegister', i, 'nativeKey', 'tenant'], 'tombstone tenant must match manifest tenant');
      }
    }

    const assetIds = new Set(m.assets.map((a) => a.assetId));
    const rawCounts = m.counts;

    if (rawCounts.raw !== rawCounts.normalized + rawCounts.duplicates + rawCounts.rejected) {
      issue(['counts'], 'raw must equal normalized + duplicates + rejected');
    }
    const activeCount = m.assets.filter((a) => a.status === 'active').length;
    const missingCount = m.assets.filter((a) => a.status === 'missing').length;
    if (rawCounts.active !== activeCount) issue(['counts', 'active'], 'active must match assets with status active');
    if (rawCounts.missing !== missingCount) issue(['counts', 'missing'], 'missing must match assets with status missing');
    if (rawCounts.denominatorAssets !== m.assets.length) {
      issue(['counts', 'denominatorAssets'], 'denominatorAssets must equal assets.length (D = active ∪ missing)');
    }
    if (rawCounts.denominatorAssets !== rawCounts.active + rawCounts.missing) {
      issue(['counts', 'denominatorAssets'], 'denominatorAssets must equal active + missing');
    }

    const confirmedDeleted = m.tombstoneRegister.filter((t) => t.status === 'confirmed_deleted');
    const missingTombstones = m.tombstoneRegister.filter((t) => t.status === 'missing');
    if (rawCounts.confirmedDeleted !== confirmedDeleted.length) {
      issue(['counts', 'confirmedDeleted'], 'confirmedDeleted must match confirmed_deleted tombstone entries');
    }
    const missingAssets = new Set(m.assets.filter((a) => a.status === 'missing').map((a) => a.assetId));
    const missingTombstoneIds = new Set(missingTombstones.map((t) => t.assetId));
    if (
      missingAssets.size !== missingTombstoneIds.size ||
      [...missingAssets].some((id) => !missingTombstoneIds.has(id))
    ) {
      issue(['tombstoneRegister'], 'missing assets and missing tombstone entries must match by assetId');
    }
    for (let i = 0; i < m.tombstoneRegister.length; i += 1) {
      const t = m.tombstoneRegister[i] as (typeof m.tombstoneRegister)[number];
      if (t.status === 'confirmed_deleted' && assetIds.has(t.assetId)) {
        issue(['tombstoneRegister', i], 'confirmed_deleted assets must leave D and not remain in assets');
      }
    }

    type RequirementPartition = {
      inScopeIds: Set<string>;
      outOfScopeIds: Set<string>;
      unknownIds: Set<string>;
      inScope: number;
      outOfScope: number;
      unknown: number;
      total: number;
    };
    const perRequirement = new Map<string, RequirementPartition>();
    let inScopeDecisions = 0;
    let outOfScopeDecisions = 0;
    let unknownDecisions = 0;

    for (let i = 0; i < m.scopeDecisions.length; i += 1) {
      const d = m.scopeDecisions[i] as (typeof m.scopeDecisions)[number];
      if (!assetIds.has(d.assetId)) {
        issue(['scopeDecisions', i, 'assetId'], 'scope decision asset must be a member of denominator D');
      }
      if (d.snapshotDigest !== m.snapshotDigest) {
        issue(['scopeDecisions', i, 'snapshotDigest'], 'scope decision snapshotDigest must match manifest snapshotDigest');
      }
      let group = perRequirement.get(d.requirementId);
      if (group === undefined) {
        group = {
          inScopeIds: new Set<string>(),
          outOfScopeIds: new Set<string>(),
          unknownIds: new Set<string>(),
          inScope: 0,
          outOfScope: 0,
          unknown: 0,
          total: 0,
        };
        perRequirement.set(d.requirementId, group);
      }
      group.total += 1;
      if (d.value === 'IN_SCOPE') {
        inScopeDecisions += 1;
        group.inScope += 1;
        if (group.inScopeIds.has(d.assetId)) {
          issue(
            ['scopeDecisions', i, 'assetId'],
            `asset appears in more than one IN_SCOPE partition entry for requirement "${d.requirementId}"`,
          );
        }
        group.inScopeIds.add(d.assetId);
      } else if (d.value === 'OUT_OF_SCOPE') {
        outOfScopeDecisions += 1;
        group.outOfScope += 1;
        if (group.outOfScopeIds.has(d.assetId)) {
          issue(
            ['scopeDecisions', i, 'assetId'],
            `asset appears in more than one OUT_OF_SCOPE partition entry for requirement "${d.requirementId}"`,
          );
        }
        group.outOfScopeIds.add(d.assetId);
      } else {
        unknownDecisions += 1;
        group.unknown += 1;
        if (group.unknownIds.has(d.assetId)) {
          issue(
            ['scopeDecisions', i, 'assetId'],
            `asset appears in more than one UNKNOWN partition entry for requirement "${d.requirementId}"`,
          );
        }
        group.unknownIds.add(d.assetId);
      }
    }

    if (assetIds.size > 0 && perRequirement.size === 0) {
      issue(['scopeDecisions'], 'assets in D require at least one requirement scope decision');
    }
    for (const [requirementId, group] of perRequirement) {
      if (
        group.total !== rawCounts.denominatorAssets ||
        group.inScope + group.outOfScope + group.unknown !== rawCounts.denominatorAssets
      ) {
        issue(
          ['scopeDecisions'],
          `requirement "${requirementId}" partitions must cover D exactly once (S ⊎ O ⊎ U = denominatorAssets)`,
        );
      }
      for (const id of assetIds) {
        const inPartition =
          Number(group.inScopeIds.has(id)) + Number(group.outOfScopeIds.has(id)) + Number(group.unknownIds.has(id));
        if (inPartition !== 1) {
          issue(
            ['scopeDecisions'],
            `asset ${id} must belong to exactly one of IN_SCOPE, OUT_OF_SCOPE, UNKNOWN for requirement "${requirementId}"`,
          );
        }
      }
      if (
        group.inScopeIds.size + group.outOfScopeIds.size + group.unknownIds.size !==
        new Set([...group.inScopeIds, ...group.outOfScopeIds, ...group.unknownIds]).size
      ) {
        issue(['scopeDecisions'], `S, O, U partitions must be pairwise disjoint for requirement "${requirementId}"`);
      }
    }

    if (rawCounts.inScope !== inScopeDecisions) issue(['counts', 'inScope'], 'inScope must match IN_SCOPE decisions');
    if (rawCounts.outOfScope !== outOfScopeDecisions) {
      issue(['counts', 'outOfScope'], 'outOfScope must match OUT_OF_SCOPE decisions');
    }
    if (rawCounts.unknown !== unknownDecisions) issue(['counts', 'unknown'], 'unknown must match UNKNOWN decisions');
    if (rawCounts.inScope + rawCounts.outOfScope + rawCounts.unknown !== m.scopeDecisions.length) {
      issue(['counts'], 'inScope + outOfScope + unknown must equal scopeDecisions.length');
    }
    if (m.scopeDecisions.length !== rawCounts.denominatorAssets * perRequirement.size) {
      issue(
        ['scopeDecisions'],
        'scopeDecisions.length must equal denominatorAssets × requirementCount (every asset decided once per requirement)',
      );
    }

    const unsigned = m.scopeDecisions.filter((d) => d.value === 'OUT_OF_SCOPE' && d.exclusionSignature === null).length;
    if (unsigned !== 0 || rawCounts.unsignedExclusions !== unsigned) {
      issue(['counts', 'unsignedExclusions'], 'unsigned exclusions must be exactly 0');
    }

    const expectedCompleteness =
      m.scopeDecisions.length === 0
        ? 1
        : (rawCounts.inScope + rawCounts.outOfScope) / m.scopeDecisions.length;
    if (m.scopeCompleteness !== expectedCompleteness) {
      issue(
        ['scopeCompleteness'],
        'scopeCompleteness must equal (inScope + outOfScope) / scopeDecisions.length (or 1 when there are no decisions)',
      );
    }

    if (m.digests.assets !== scopeDigest('assets', m.assets)) {
      issue(['digests', 'assets'], 'digests.assets does not match canonical assets');
    }
    if (m.digests.decisions !== scopeDigest('decisions', m.scopeDecisions)) {
      issue(['digests', 'decisions'], 'digests.decisions does not match canonical scopeDecisions');
    }
    if (m.digests.tombstones !== scopeDigest('tombstones', m.tombstoneRegister)) {
      issue(['digests', 'tombstones'], 'digests.tombstones does not match canonical tombstoneRegister');
    }
    const { manifestDigest: _manifestDigest, ...withoutDigest } = m;
    if (m.manifestDigest !== scopeDigest('manifest', withoutDigest)) {
      issue(['manifestDigest'], 'manifestDigest does not match canonical manifest content');
    }
  });

export type ManifestAsset = z.infer<typeof ManifestAssetSchema>;
export type ManifestTombstoneEntry = z.infer<typeof ManifestTombstoneEntrySchema>;
export type ReconciliationSamples = z.infer<typeof ReconciliationSamplesSchema>;
export type ManifestCounts = z.infer<typeof ManifestCountsSchema>;
export type ManifestDigests = z.infer<typeof ManifestDigestsSchema>;
export type PopulationManifest = z.infer<typeof PopulationManifestSchema>;
