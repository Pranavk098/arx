/**
 * Contract 7/10 — AssetSnapshot v0.1 (ADR-0007, I-4).
 * Full-snapshot asset discovery with dual native-key/content identity, 2-snapshot
 * tombstones, and a canonical domain-separated snapshot digest.
 */
import { z } from 'zod';
import {
  CountSchema,
  IsoDateTimeSchema,
  JsonValueSchema,
  Sha256HexSchema,
  SlugSchema,
} from './common.js';
import { scopeDigest } from '../scope-digest.js';

export const FactMapSchema = z.record(z.string(), JsonValueSchema);

export const SourceTypeSchema = z.enum([
  'git-repo',
  'skill-dir',
  'mcp-server',
  'external-tool',
  'database',
  'validator',
  'openapi',
  'iac',
]);

export const NativeAssetIdSchema = z
  .object({
    tenant: SlugSchema,
    sourceType: SourceTypeSchema,
    sourceAccount: SlugSchema,
    nativeId: z.string().min(1),
  })
  .strict();

export const AssetNativeIdHashSchema = z
  .string()
  .regex(/^aid1_[a-f0-9]{64}$/, 'expected aid1_<sha256> native asset id');

export const AssetContentIdSchema = z
  .string()
  .regex(/^cid1_[a-f0-9]{64}$/, 'expected cid1_<sha256> content id');

export const AssetProvenanceSchema = z
  .object({
    sourceQuery: z.string().min(1),
    pageCursor: z.string().nullable(),
    watermark: z.string().nullable(),
    rawRecordDigest: Sha256HexSchema,
    observedAt: IsoDateTimeSchema,
  })
  .strict();

export const AssetRecordSchema = z
  .object({
    assetId: AssetNativeIdHashSchema,
    nativeKey: NativeAssetIdSchema,
    contentId: AssetContentIdSchema,
    locator: z.string().min(1),
    facts: FactMapSchema,
    labels: z.record(z.string(), z.string()).optional(),
    provenance: AssetProvenanceSchema,
    occurrences: CountSchema,
    renamedFrom: AssetNativeIdHashSchema.nullable(),
    previousConfirmedDeletion: z.boolean(),
  })
  .strict();

export const TombstoneSchema = z
  .object({
    assetId: AssetNativeIdHashSchema,
    nativeKey: NativeAssetIdSchema,
    contentId: AssetContentIdSchema,
    locator: z.string().min(1),
    status: z.enum(['missing', 'confirmed_deleted']),
    firstMissingAt: IsoDateTimeSchema,
    lastSeenAt: IsoDateTimeSchema,
    lastSeenSnapshotDigest: Sha256HexSchema,
    consecutiveAbsences: CountSchema,
    confirmedDeletedAt: IsoDateTimeSchema.nullable(),
    reappearedAs: AssetNativeIdHashSchema.nullable(),
  })
  .strict()
  .superRefine((t, ctx) => {
    const issue = (path: (string | number)[], message: string) => ctx.addIssue({ code: 'custom', path, message });
    if ((t.status === 'confirmed_deleted') !== (t.confirmedDeletedAt !== null)) {
      issue(['confirmedDeletedAt'], 'confirmedDeletedAt is set iff status is confirmed_deleted');
    }
    if (t.status === 'confirmed_deleted' && t.consecutiveAbsences < 2) {
      issue(['consecutiveAbsences'], 'confirmed_deleted requires at least 2 consecutive complete misses');
    }
    if (t.status === 'missing' && t.consecutiveAbsences < 1) {
      issue(['consecutiveAbsences'], 'missing tombstone requires at least 1 consecutive complete miss');
    }
  });

export const SourceLineageSchema = z
  .object({
    sourceType: SourceTypeSchema,
    sourceAccount: SlugSchema,
    sourceQuery: z.string().min(1),
    filters: FactMapSchema,
    pageCount: CountSchema,
    pagesComplete: z.boolean(),
    startCursor: z.string().nullable(),
    endCursor: z.string().nullable(),
    watermark: z.string().nullable(),
    sourceReportedCount: CountSchema,
    extractionStartedAt: IsoDateTimeSchema,
    extractionEndedAt: IsoDateTimeSchema,
  })
  .strict();

export const RenameCandidateSchema = z
  .object({
    oldAssetId: AssetNativeIdHashSchema,
    newAssetId: AssetNativeIdHashSchema,
    contentId: AssetContentIdSchema,
  })
  .strict();

export const SnapshotCountsSchema = z
  .object({
    raw: CountSchema,
    normalized: CountSchema,
    duplicates: CountSchema,
    unresolvedDuplicates: CountSchema,
    rejected: CountSchema,
    active: CountSchema,
    missing: CountSchema,
    confirmedDeleted: CountSchema,
  })
  .strict();

function strictlyAscendingBy<T>(items: readonly T[], key: (item: T) => string): boolean {
  for (let i = 1; i < items.length; i += 1) {
    if (!(key(items[i - 1] as T) < key(items[i] as T))) return false;
  }
  return true;
}

export const AssetSnapshotSchema = z
  .object({
    contractVersion: z.literal('0.1.0'),
    snapshotDigest: Sha256HexSchema,
    tenant: SlugSchema,
    snapshotKind: z.literal('full'),
    observedAt: IsoDateTimeSchema,
    extractor: z
      .object({
        id: z.string().min(1),
        version: z.string().min(1),
        normalizationVersion: z.string().min(1),
      })
      .strict(),
    sources: z.array(SourceLineageSchema).min(1),
    previousSnapshotDigest: Sha256HexSchema.nullable(),
    complete: z.boolean(),
    incompleteReason: z.string().min(1).nullable(),
    assets: z.array(AssetRecordSchema),
    tombstones: z.array(TombstoneSchema),
    renameCandidates: z.array(RenameCandidateSchema),
    counts: SnapshotCountsSchema,
    limitations: z.array(z.string().min(1)),
  })
  .strict()
  .superRefine((s, ctx) => {
    const issue = (path: (string | number)[], message: string) => ctx.addIssue({ code: 'custom', path, message });

    if (s.complete !== (s.incompleteReason === null)) {
      issue(['incompleteReason'], 'incompleteReason is null iff complete is true');
    }
    if (!strictlyAscendingBy(s.assets, (a) => a.assetId)) {
      issue(['assets'], 'assets must be strictly ascending and unique by assetId (UTF-16 code-unit order)');
    }
    if (!strictlyAscendingBy(s.tombstones, (t) => t.assetId)) {
      issue(['tombstones'], 'tombstones must be strictly ascending and unique by assetId (UTF-16 code-unit order)');
    }
    for (let i = 0; i < s.assets.length; i += 1) {
      const asset = s.assets[i] as (typeof s.assets)[number];
      if (asset.assetId !== `aid1_${scopeDigest('nativeId', asset.nativeKey)}`) {
        issue(['assets', i, 'assetId'], 'assetId must equal aid1_<scopeDigest(nativeId, nativeKey)>');
      }
      if (asset.nativeKey.tenant !== s.tenant) {
        issue(['assets', i, 'nativeKey', 'tenant'], 'asset tenant must match snapshot tenant');
      }
    }
    for (let i = 0; i < s.tombstones.length; i += 1) {
      const tombstone = s.tombstones[i] as (typeof s.tombstones)[number];
      if (tombstone.assetId !== `aid1_${scopeDigest('nativeId', tombstone.nativeKey)}`) {
        issue(['tombstones', i, 'assetId'], 'tombstone assetId must equal aid1_<scopeDigest(nativeId, nativeKey)>');
      }
      if (tombstone.nativeKey.tenant !== s.tenant) {
        issue(['tombstones', i, 'nativeKey', 'tenant'], 'tombstone tenant must match snapshot tenant');
      }
    }

    const c = s.counts;
    if (c.raw !== c.normalized + c.duplicates + c.rejected) {
      issue(['counts'], 'raw must equal normalized + duplicates + rejected');
    }
    if (c.active !== s.assets.length) {
      issue(['counts', 'active'], 'active must equal assets.length');
    }
    if (c.missing !== s.tombstones.filter((t) => t.status === 'missing').length) {
      issue(['counts', 'missing'], 'missing must equal the count of missing tombstones');
    }
    if (c.confirmedDeleted !== s.tombstones.filter((t) => t.status === 'confirmed_deleted').length) {
      issue(['counts', 'confirmedDeleted'], 'confirmedDeleted must equal the count of confirmed_deleted tombstones');
    }

    const { snapshotDigest: _snapshotDigest, ...withoutDigest } = s;
    if (s.snapshotDigest !== scopeDigest('snapshot', withoutDigest)) {
      issue(['snapshotDigest'], 'snapshotDigest does not match canonical snapshot content');
    }
  });

export type FactMap = z.infer<typeof FactMapSchema>;
export type SourceType = z.infer<typeof SourceTypeSchema>;
export type NativeAssetId = z.infer<typeof NativeAssetIdSchema>;
export type AssetRecord = z.infer<typeof AssetRecordSchema>;
export type Tombstone = z.infer<typeof TombstoneSchema>;
export type SourceLineage = z.infer<typeof SourceLineageSchema>;
export type RenameCandidate = z.infer<typeof RenameCandidateSchema>;
export type SnapshotCounts = z.infer<typeof SnapshotCountsSchema>;
export type AssetSnapshot = z.infer<typeof AssetSnapshotSchema>;
