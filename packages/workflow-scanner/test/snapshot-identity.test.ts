import { describe, expect, it } from 'vitest';
import { sha256Hex } from '@arx-sec/ir';
import {
  computeContentId,
  computeNativeAssetId,
  deduplicateRawAssets,
  InvalidNativeKeyError,
  normalizeLfDeep,
  validateNativeKey,
  type RawDiscoveredAsset,
} from '../src/snapshot/identity.js';

const TENANT = 'acme';

let seq = 0;
function rawAsset(overrides: Partial<RawDiscoveredAsset> & { nativeId?: string; content?: unknown; digest?: string } = {}): RawDiscoveredAsset {
  seq += 1;
  const i = seq;
  return {
    nativeKey: {
      tenant: TENANT,
      sourceType: 'git-repo',
      sourceAccount: 'acme',
      nativeId: overrides.nativeId ?? `github:acme/repo-${i}#workflow-deploy`,
    },
    contentSubject: overrides.content ?? { text: `content-${i}` },
    locator: overrides.locator ?? `file:///repo-${i}/.github/workflows/deploy.yml`,
    facts: overrides.facts ?? {},
    labels: overrides.labels,
    provenance:
      overrides.provenance ??
      {
        sourceQuery: 'query-acme',
        pageCursor: null,
        watermark: null,
        rawRecordDigest: overrides.digest ?? sha256Hex(`raw-${i}`),
        observedAt: '2026-01-01T12:00:00.000Z',
      },
  };
}

describe('dual identity', () => {
  it('computeNativeAssetId returns a stable aid1_ digest of the validated native key', () => {
    const key = { tenant: TENANT, sourceType: 'git-repo' as const, sourceAccount: 'acme', nativeId: 'github:acme/repo-1#deploy' };
    const id = computeNativeAssetId(key);
    expect(id).toMatch(/^aid1_[a-f0-9]{64}$/);
    expect(computeNativeAssetId(key)).toBe(id);
    expect(computeNativeAssetId({ ...key, nativeId: 'github:acme/repo-2#deploy' })).not.toBe(id);
  });

  it('validateNativeKey accepts structured native ids across separators', () => {
    for (const nativeId of ['github:acme/repo-1#deploy', 'npm:pkg@1.0.0', '@scope/tool/server', 'tf:aws/bucket-eu', 'skill:catalog/deploy-helper']) {
      expect(() => validateNativeKey({ tenant: TENANT, sourceType: 'git-repo', sourceAccount: 'acme', nativeId })).not.toThrow();
    }
  });

  it('validateNativeKey rejects weak or ambiguous native ids with InvalidNativeKeyError', () => {
    for (const [nativeId, code] of [
      ['   ', 'whitespace_only'],
      ['  github:acme/repo#x  ', 'untrimmed_whitespace'],
      ['my-tool', 'bare_slug'],
      ['Production DB', 'bare_slug'],
      ['deploy', 'bare_slug'],
    ] as const) {
      let err: InvalidNativeKeyError | undefined;
      try {
        validateNativeKey({ tenant: TENANT, sourceType: 'git-repo', sourceAccount: 'acme', nativeId });
      } catch (e) {
        err = e as InvalidNativeKeyError;
      }
      expect(err, nativeId).toBeInstanceOf(InvalidNativeKeyError);
      expect(err?.code, nativeId).toBe(code);
    }
  });

  it('normalizeLfDeep normalizes CRLF and CR to LF recursively (L-001)', () => {
    expect(normalizeLfDeep('a\r\nb\rc\n')).toBe('a\nb\nc\n');
    expect(normalizeLfDeep({ a: ['x\r\ny', { b: 'p\rq' }] })).toEqual({ a: ['x\ny', { b: 'p\nq' }] });
    expect(normalizeLfDeep(42)).toBe(42);
  });

  it('computeContentId is CRLF/CR invariant but content sensitive', () => {
    const lf = computeContentId({ script: 'step1\nstep2\n' });
    expect(computeContentId({ script: 'step1\r\nstep2\r\n' })).toBe(lf);
    expect(computeContentId({ script: 'step1\rstep2\r' })).toBe(lf);
    expect(computeContentId({ script: 'step1\nstep3\n' })).toMatch(/^cid1_[a-f0-9]{64}$/);
    expect(computeContentId({ script: 'step1\nstep3\n' })).not.toBe(lf);
  });
});

describe('deduplicateRawAssets', () => {
  it('merges identical duplicates into one canonical record with a deterministic winner', () => {
    const nativeId = 'github:acme/repo-dup#deploy';
    const content = { text: 'same' };
    const records = [
      rawAsset({ nativeId, content, digest: sha256Hex('seed-b'), locator: 'file:///b' }),
      rawAsset({ nativeId, content, digest: sha256Hex('seed-a'), locator: 'file:///a' }),
      rawAsset({ nativeId, content, digest: sha256Hex('seed-c'), locator: 'file:///c' }),
    ];
    const result = deduplicateRawAssets(records, TENANT);
    expect(result.assets).toHaveLength(1);
    expect(result.counts).toEqual({ raw: 3, normalized: 1, duplicates: 2, unresolvedDuplicates: 0, rejected: 0 });
    expect(result.assets[0]?.occurrences).toBe(3);
    // winner is the record with the lowest UTF-16 rawRecordDigest (not input order)
    const expectedWinner = [...records].sort((a, b) => (a.provenance.rawRecordDigest < b.provenance.rawRecordDigest ? -1 : 1))[0]!;
    expect(result.assets[0]?.locator).toBe(expectedWinner.locator);
    expect(result.assets[0]?.provenance.rawRecordDigest).toBe(expectedWinner.provenance.rawRecordDigest);
    // shuffle invariant: any input order produces the exact same output
    const shuffled = [...records].reverse();
    expect(deduplicateRawAssets(shuffled, TENANT)).toEqual(result);
  });

  it('rejects the whole conflicting group when one assetId carries differing contentIds', () => {
    const nativeId = 'github:acme/repo-conflict#deploy';
    const records = [rawAsset({ nativeId, content: { text: 'v1' } }), rawAsset({ nativeId, content: { text: 'v2' } })];
    const result = deduplicateRawAssets(records, TENANT);
    expect(result.assets).toHaveLength(0);
    expect(result.counts).toEqual({ raw: 2, normalized: 0, duplicates: 0, unresolvedDuplicates: 2, rejected: 2 });
    expect(result.conflicts).toHaveLength(1);
    expect(result.conflicts[0]?.contentIds).toHaveLength(2);
    expect(result.conflicts[0]?.rejected).toBe(2);
  });

  it('rejects invalid native keys and foreign tenants with recorded reasons', () => {
    const result = deduplicateRawAssets(
      [
        rawAsset({ nativeId: 'my-tool' }),
        { ...rawAsset(), nativeKey: { tenant: 'other', sourceType: 'git-repo' as const, sourceAccount: 'acme', nativeId: 'github:acme/repo-x#y' } },
      ],
      TENANT,
    );
    expect(result.counts.rejected).toBe(2);
    expect(result.rejections.map((r) => r.reason).sort()).toEqual(['invalid_native_key', 'tenant_mismatch']);
    expect(result.counts.raw).toBe(result.counts.normalized + result.counts.duplicates + result.counts.rejected);
  });

  it('deduplicates 10,000 records in linear time with exact count accounting', () => {
    const records: RawDiscoveredAsset[] = [];
    for (let i = 0; i < 10_000; i += 1) {
      records.push(rawAsset({ nativeId: `github:acme/repo-${i}#deploy`, content: { text: `content-${i}` }, digest: sha256Hex(`raw-${i}`) }));
    }
    const started = performance.now();
    const result = deduplicateRawAssets(records, TENANT);
    const elapsed = performance.now() - started;
    expect(result.counts).toEqual({ raw: 10_000, normalized: 10_000, duplicates: 0, unresolvedDuplicates: 0, rejected: 0 });
    expect(result.counts.raw).toBe(result.counts.normalized + result.counts.duplicates + result.counts.rejected);
    expect(elapsed).toBeLessThan(2000);
    // determinism: a second run in reverse order is byte-identical
    expect(deduplicateRawAssets([...records].reverse(), TENANT)).toEqual(result);
  });
});
