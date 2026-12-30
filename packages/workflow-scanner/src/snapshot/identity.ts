/**
 * Dual asset identity for full-snapshot discovery (Sprint 4, ADR-0007).
 *
 * Every discovered asset carries two independent identifiers:
 * - `assetId = aid1_<scopeDigest('nativeId', nativeKey)>` — a structured, location-based key.
 * - `contentId = cid1_<scopeDigest('contentId', normalizedSubject)>` — a line-ending-invariant
 *   content digest.
 * Identical asset identity + identical content merges deterministically; identical asset
 * identity with differing content is rejected fail-closed (never a silent one-wins merge).
 */
import {
  AssetRecordSchema,
  canonicalJson,
  NativeAssetIdSchema,
  scopeDigest,
  type AssetRecord,
  type FactMap,
  type NativeAssetId,
} from '@arx-sec/ir';

/** Provenance carried by every raw discovery record (structural match for `AssetProvenanceSchema`). */
export interface AssetProvenance {
  sourceQuery: string;
  pageCursor: string | null;
  watermark: string | null;
  rawRecordDigest: string;
  observedAt: string;
}

/** A single record straight from an extractor, before identity resolution. */
export interface RawDiscoveredAsset {
  nativeKey: NativeAssetId;
  /** Subject to hash into the content id (mutually exclusive with `contentId`). */
  contentSubject?: unknown;
  /** Precomputed `cid1_...` content id (mutually exclusive with `contentSubject`). */
  contentId?: string;
  locator: string;
  facts: FactMap;
  labels?: Record<string, string>;
  provenance: AssetProvenance;
}

export class InvalidNativeKeyError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'InvalidNativeKeyError';
    this.code = code;
  }
}

/** Recursively normalizes CRLF and bare CR line endings to LF (L-001). */
export function normalizeLfDeep(value: unknown): unknown {
  if (typeof value === 'string') return value.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (Array.isArray(value)) return value.map((v) => normalizeLfDeep(v));
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = normalizeLfDeep(v);
    return out;
  }
  return value;
}

const NATIVE_ID_SEPARATOR_RE = /[:/@#]/;

/**
 * Validates a native asset key through `NativeAssetIdSchema` and rejects weak or
 * ambiguous `nativeId` values: whitespace-only, untrimmed whitespace, and bare
 * single-token slugs without a structured separator (`:`, `/`, `@`, `#`) that has
 * non-empty segments on both sides of the structure (tool names and mutable display
 * names are not stable identity).
 */
export function validateNativeKey(nativeKey: NativeAssetId): NativeAssetId {
  let parsed: NativeAssetId;
  try {
    parsed = NativeAssetIdSchema.parse(nativeKey);
  } catch (err) {
    const detail = err instanceof Error ? err.message.split('\n')[0] ?? err.message : String(err);
    throw new InvalidNativeKeyError('schema_invalid', `nativeKey failed NativeAssetIdSchema validation: ${detail}`);
  }
  const nativeId = parsed.nativeId;
  const trimmed = nativeId.trim();
  if (trimmed.length === 0) {
    throw new InvalidNativeKeyError('whitespace_only', `nativeId "${nativeId}" is whitespace-only`);
  }
  if (trimmed !== nativeId) {
    throw new InvalidNativeKeyError('untrimmed_whitespace', `nativeId "${nativeId}" has leading or trailing whitespace`);
  }
  const segments = nativeId.split(NATIVE_ID_SEPARATOR_RE).filter((s) => s.length > 0);
  if (segments.length < 2) {
    throw new InvalidNativeKeyError(
      'bare_slug',
      `nativeId "${nativeId}" is a bare single-token slug: it must contain a structured separator (":", "/", "@", "#") with non-empty segments so the key stays stable when display names change`,
    );
  }
  return parsed;
}

/** `aid1_<scopeDigest('nativeId', validatedNativeKey)>` — the location-based asset identity. */
export function computeNativeAssetId(nativeKey: NativeAssetId): string {
  const validated = validateNativeKey(nativeKey);
  return `aid1_${scopeDigest('nativeId', validated)}`;
}

/** `cid1_<scopeDigest('contentId', lfNormalizedSubject)>` — line-ending-invariant content identity. */
export function computeContentId(subject: unknown): string {
  return `cid1_${scopeDigest('contentId', normalizeLfDeep(subject))}`;
}

export interface DeduplicationCounts {
  raw: number;
  normalized: number;
  duplicates: number;
  unresolvedDuplicates: number;
  rejected: number;
}

export interface DeduplicationConflict {
  assetId: string;
  nativeKey: NativeAssetId;
  /** All distinct contentIds observed for this assetId (size >= 2). */
  contentIds: string[];
  /** Number of records rejected with this assetId (the whole conflicting group). */
  rejected: number;
}

export interface DeduplicationRejection {
  reason: 'invalid_native_key' | 'tenant_mismatch';
  locator: string;
  detail: string;
}

export interface DeduplicationResult {
  assets: AssetRecord[];
  counts: DeduplicationCounts;
  conflicts: DeduplicationConflict[];
  rejections: DeduplicationRejection[];
}

function cmpStr(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Deterministic winner among identical-duplicate records: lowest UTF-16
 * `provenance.rawRecordDigest`, tie-broken by `locator`, then `canonicalJson(facts)`.
 * The result is invariant to the input record order.
 */
function deterministicWinner(records: readonly RawDiscoveredAsset[]): RawDiscoveredAsset {
  let winner = records[0] as RawDiscoveredAsset;
  for (const record of records) {
    const c =
      cmpStr(record.provenance.rawRecordDigest, winner.provenance.rawRecordDigest) ||
      cmpStr(record.locator, winner.locator) ||
      cmpStr(canonicalJson(record.facts), canonicalJson(winner.facts));
    if (c < 0) winner = record;
  }
  return winner;
}

/**
 * Strictly linear O(N) deduplication of raw discovery records grouped by dual identity:
 * - same `assetId` + same `contentId` → one canonical record (`occurrences` counted, deterministic winner);
 * - same `assetId` + differing `contentId` → the ENTIRE conflicting group is rejected
 *   (`unresolvedDuplicates`), never a silent one-wins merge;
 * - invalid `nativeKey` or foreign tenant → rejected with a recorded reason.
 * Guarantees `counts.raw === counts.normalized + counts.duplicates + counts.rejected`.
 */
export function deduplicateRawAssets(rawRecords: readonly RawDiscoveredAsset[], tenant: string): DeduplicationResult {
  const counts: DeduplicationCounts = { raw: rawRecords.length, normalized: 0, duplicates: 0, unresolvedDuplicates: 0, rejected: 0 };
  const rejections: DeduplicationRejection[] = [];
  const conflicts: DeduplicationConflict[] = [];
  // assetId -> contentId -> records (single linear pass, no quadratic scans).
  const groups = new Map<string, Map<string, RawDiscoveredAsset[]>>();
  const contentIdOf = new Map<RawDiscoveredAsset, string>();

  for (const record of rawRecords) {
    let validated: NativeAssetId;
    try {
      validated = validateNativeKey(record.nativeKey);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      counts.rejected += 1;
      rejections.push({ reason: 'invalid_native_key', locator: record.locator, detail });
      continue;
    }
    if (validated.tenant !== tenant) {
      counts.rejected += 1;
      rejections.push({ reason: 'tenant_mismatch', locator: record.locator, detail: `nativeKey tenant "${validated.tenant}" does not match snapshot tenant "${tenant}"` });
      continue;
    }
    const assetId = `aid1_${scopeDigest('nativeId', validated)}`;
    const contentId = record.contentId ?? computeContentId(record.contentSubject);
    contentIdOf.set(record, contentId);
    let byContent = groups.get(assetId);
    if (!byContent) {
      byContent = new Map<string, RawDiscoveredAsset[]>();
      groups.set(assetId, byContent);
    }
    let bucket = byContent.get(contentId);
    if (!bucket) {
      bucket = [];
      byContent.set(contentId, bucket);
    }
    bucket.push(record);
  }

  const assets: AssetRecord[] = [];
  for (const [assetId, byContent] of groups) {
    if (byContent.size > 1) {
      const contentIds = [...byContent.keys()].sort(cmpStr);
      const groupSize = [...byContent.values()].reduce((sum, bucket) => sum + bucket.length, 0);
      const anyRecord = byContent.get(contentIds[0] as string)?.[0];
      counts.rejected += groupSize;
      counts.unresolvedDuplicates += groupSize;
      conflicts.push({
        assetId,
        nativeKey: (anyRecord as RawDiscoveredAsset).nativeKey,
        contentIds,
        rejected: groupSize,
      });
      continue;
    }
    const bucket = [...byContent.values()][0] as RawDiscoveredAsset[];
    const winner = deterministicWinner(bucket);
    const merged: AssetRecord = {
      assetId,
      nativeKey: winner.nativeKey,
      contentId: contentIdOf.get(winner) as string,
      locator: winner.locator,
      facts: winner.facts,
      provenance: winner.provenance,
      occurrences: bucket.length,
      renamedFrom: null,
      previousConfirmedDeletion: false,
    };
    if (winner.labels !== undefined) merged.labels = winner.labels;
    assets.push(merged);
    counts.normalized += 1;
    counts.duplicates += bucket.length - 1;
  }

  assets.sort((a, b) => cmpStr(a.assetId, b.assetId));
  return { assets, counts, conflicts, rejections };
}
