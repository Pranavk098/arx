import { describe, expect, it } from 'vitest';
import {
  EVIDENCE_DISCLAIMER,
  scopeDigest,
  sha256Hex,
  type AssetSnapshot,
  type ScopeDecision,
  type ScopeOutcome,
  type SourceLineage,
} from '@arx-sec/ir';
import { assemblePopulationManifest } from '../src/snapshot/manifest.js';
import { computeNativeAssetId, type RawDiscoveredAsset } from '../src/snapshot/identity.js';
import { buildAssetSnapshot, InsufficientEvidenceError, reconcileSnapshots } from '../src/snapshot/reconcile.js';
import { filterAssetsBySelectors, matchesAssetSelector, type AssetSelector } from '../src/snapshot/selectors.js';

const TENANT = 'acme';
const DAY = (n: number) => new Date(Date.UTC(2026, 0, 1 + n, 12, 0, 0)).toISOString();
const EXTRACTOR = { id: 'test-extractor', version: '1.0.0', normalizationVersion: 'n1' };
const RULE_TABLE_DIGEST = sha256Hex('rule-table');
const REQUIREMENTS = ['req.one', 'req.two'];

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

function raw(nativeId: string, content: unknown, digestSeed: string): RawDiscoveredAsset {
  return {
    nativeKey: { tenant: TENANT, sourceType: 'git-repo', sourceAccount: 'acme', nativeId },
    contentSubject: content,
    locator: `file:///${nativeId.replace(/[^a-z0-9]+/gi, '-')}`,
    facts: {},
    provenance: { sourceQuery: 'query-acme', pageCursor: null, watermark: null, rawRecordDigest: sha256Hex(digestSeed), observedAt: DAY(0) },
  };
}

const mk = (ids: string[]) => ids.map((id) => raw(`github:acme/${id}#deploy`, { id }, `raw-${id}`));

function build(observedAt: string, raws: readonly RawDiscoveredAsset[]): AssetSnapshot {
  return buildAssetSnapshot({
    tenant: TENANT,
    observedAt,
    extractor: EXTRACTOR,
    sources: [source(raws.length)],
    rawAssets: raws,
  });
}

function makeDecision(snapshot: AssetSnapshot, assetId: string, nativeId: string, requirementId: string, outcome: ScopeOutcome, reasonCode: ScopeDecision['reasonCode']): ScopeDecision {
  const withoutId = {
    contractVersion: '0.1.0' as const,
    assetId,
    nativeKey: { tenant: TENANT, sourceType: 'git-repo' as const, sourceAccount: 'acme', nativeId },
    framework: 'test-framework',
    requirementId,
    ruleTable: { tableId: 'table-1', version: '1.0.0', digest: RULE_TABLE_DIGEST },
    snapshotDigest: snapshot.snapshotDigest,
    value: outcome,
    reasonCode,
    explanation: {
      matchedRuleIds: outcome === 'IN_SCOPE' ? ['rule-1'] : [],
      missingFacts: outcome === 'UNKNOWN' ? ['deploy.state'] : [],
      evaluatedFacts: {},
      trace: [{ ruleId: 'rule-1', outcome: outcome === 'IN_SCOPE' ? ('TRUE' as const) : ('UNKNOWN' as const), detail: null }],
    },
    decidedAt: snapshot.observedAt,
    waiver: null,
    exclusionSignature: null,
    humanConfirmation: null,
  };
  return { ...withoutId, decisionId: scopeDigest('decision', withoutId) };
}

/** One decision per (denominator asset, requirement): active → IN_SCOPE, missing → UNKNOWN. */
function decisionsFor(snapshot: AssetSnapshot, requirements: readonly string[]): ScopeDecision[] {
  const nativeIdOf = new Map(snapshot.assets.map((a) => [a.assetId, a.nativeKey.nativeId]));
  for (const t of snapshot.tombstones) nativeIdOf.set(t.assetId, t.nativeKey.nativeId);
  const decisions: ScopeDecision[] = [];
  for (const requirementId of requirements) {
    for (const asset of snapshot.assets) decisions.push(makeDecision(snapshot, asset.assetId, nativeIdOf.get(asset.assetId)!, requirementId, 'IN_SCOPE', 'MATCHED_APPLICABLE'));
    for (const tombstone of snapshot.tombstones.filter((t) => t.status === 'missing')) {
      decisions.push(makeDecision(snapshot, tombstone.assetId, nativeIdOf.get(tombstone.assetId)!, requirementId, 'UNKNOWN', 'ASSET_MISSING'));
    }
  }
  return decisions;
}

function assemble(snapshot: AssetSnapshot, decisions: readonly ScopeDecision[]) {
  return assemblePopulationManifest({
    manifestId: 'manifest-1',
    snapshot,
    scopeDecisions: decisions,
    period: { start: DAY(0), end: DAY(2) },
    generatedAt: DAY(2),
    limitations: ['discovery covered only the four configured sources'],
  });
}

describe('assemblePopulationManifest', () => {
  it('keeps missing tombstones in D and moves confirmed_deleted out into tombstoneRegister', () => {
    const s1 = build(DAY(0), mk(['a1', 'a2', 'a3']));
    const s2 = reconcileSnapshots({ current: build(DAY(1), mk(['a1', 'a2'])), previous: s1 });
    const s3 = reconcileSnapshots({ current: build(DAY(2), mk(['a1', 'a2'])), previous: s2 });

    const withMissing = assemble(s2, decisionsFor(s2, REQUIREMENTS));
    expect(withMissing.assets.map((a) => a.status).sort()).toEqual(['active', 'active', 'missing']);
    expect(withMissing.counts).toMatchObject({ denominatorAssets: 3, active: 2, missing: 1, confirmedDeleted: 0 });
    expect(withMissing.tombstoneRegister).toHaveLength(1);
    expect(withMissing.counts.inScope + withMissing.counts.outOfScope + withMissing.counts.unknown).toBe(withMissing.scopeDecisions.length);

    const afterConfirmation = assemble(s3, decisionsFor(s3, REQUIREMENTS));
    expect(afterConfirmation.assets).toHaveLength(2);
    expect(afterConfirmation.assets.every((a) => a.status === 'active')).toBe(true);
    expect(afterConfirmation.counts).toMatchObject({ denominatorAssets: 2, active: 2, missing: 0, confirmedDeleted: 1 });
    expect(afterConfirmation.tombstoneRegister).toHaveLength(1);
    expect(afterConfirmation.tombstoneRegister[0]?.status).toBe('confirmed_deleted');
  });

  it('partitions D exactly once per requirement (S_r ⊎ O_r ⊎ U_r = D)', () => {
    const s1 = build(DAY(0), mk(['a1', 'a2', 'a3']));
    const s2 = reconcileSnapshots({ current: build(DAY(1), mk(['a1', 'a2'])), previous: s1 });
    const manifest = assemble(s2, decisionsFor(s2, REQUIREMENTS));
    expect(manifest.scopeDecisions).toHaveLength(manifest.counts.denominatorAssets * REQUIREMENTS.length);
    expect(manifest.counts).toMatchObject({ inScope: 4, outOfScope: 0, unknown: 2 });
    expect(manifest.scopeCompleteness).toBeCloseTo(4 / 6, 12);
    for (const requirementId of REQUIREMENTS) {
      const perReq = manifest.scopeDecisions.filter((d) => d.requirementId === requirementId);
      expect(perReq).toHaveLength(manifest.counts.denominatorAssets);
      expect(new Set(perReq.map((d) => d.assetId)).size).toBe(manifest.counts.denominatorAssets);
    }
  });

  it('sorts canonically and replays bit-identical under shuffled inputs', () => {
    const s1 = build(DAY(0), mk(['a1', 'a2', 'a3']));
    const s2 = reconcileSnapshots({ current: build(DAY(1), mk(['a1', 'a2'])), previous: s1 });
    const decisions = decisionsFor(s2, REQUIREMENTS);
    const manifest = assemble(s2, decisions);
    const shuffled = assemble(s2, [...decisions].reverse());
    expect(shuffled.manifestDigest).toBe(manifest.manifestDigest);
    expect(shuffled.digests).toEqual(manifest.digests);
    const sortedKeys = manifest.scopeDecisions.map((d) => `${d.assetId}\u0000${d.requirementId}`);
    expect([...sortedKeys].sort()).toEqual(sortedKeys);
    const sortedAssets = manifest.assets.map((a) => a.assetId);
    expect([...sortedAssets].sort()).toEqual(sortedAssets);
  });

  it('locks the evidence disclaimer and derives every count from embedded arrays', () => {
    const s1 = build(DAY(0), mk(['a1', 'a2']));
    const manifest = assemble(s1, decisionsFor(s1, REQUIREMENTS));
    expect(manifest.evidenceDisclaimer).toBe(EVIDENCE_DISCLAIMER);
    expect(manifest.counts.unsignedExclusions).toBe(0);
    expect(manifest.counts.raw).toBe(manifest.counts.normalized + manifest.counts.duplicates + manifest.counts.rejected);
    expect(manifest.counts.denominatorAssets).toBe(manifest.counts.active + manifest.counts.missing);
    expect(manifest.digests.assets).toBe(scopeDigest('assets', manifest.assets));
    expect(manifest.digests.decisions).toBe(scopeDigest('decisions', manifest.scopeDecisions));
    expect(manifest.digests.tombstones).toBe(scopeDigest('tombstones', manifest.tombstoneRegister));
  });

  it('fails closed on incomplete snapshots', () => {
    const raws = mk(['a1']);
    const incomplete = buildAssetSnapshot({
      tenant: TENANT,
      observedAt: DAY(0),
      extractor: EXTRACTOR,
      sources: [source(1, { pagesComplete: false })],
      rawAssets: raws,
      allowIncompleteSnapshot: true,
    });
    expect(() => assemble(incomplete, [])).toThrow(/insufficient evidence/i);
    expect(() =>
      buildAssetSnapshot({
        tenant: TENANT,
        observedAt: DAY(0),
        extractor: EXTRACTOR,
        sources: [source(9)],
        rawAssets: raws,
      }),
    ).toThrow(InsufficientEvidenceError);
  });

  it('scales to 2,000 assets with exact denominator reconciliation', () => {
    const ids = Array.from({ length: 2000 }, (_, i) => `a${i}`);
    const snapshot = build(DAY(0), mk(ids));
    expect(snapshot.counts).toMatchObject({ raw: 2000, normalized: 2000 });
    const manifest = assemble(snapshot, decisionsFor(snapshot, ['req.one']));
    expect(manifest.counts).toMatchObject({ denominatorAssets: 2000, active: 2000, missing: 0, inScope: 2000, unknown: 0 });
    expect(manifest.scopeDecisions).toHaveLength(2000);
    expect(manifest.scopeCompleteness).toBe(1);
  });
});

describe('include-only asset selectors', () => {
  const asset = (sourceType: 'git-repo' | 'mcp-server', nativeId: string, locator: string, labels?: Record<string, string>) => ({
    nativeKey: { tenant: TENANT, sourceType, sourceAccount: 'acme', nativeId },
    locator,
    labels,
  });
  const assets = [
    asset('git-repo', 'github:acme/repo-1#deploy', 'file:///repos/repo-1/deploy.yml', { tier: 'prod' }),
    asset('git-repo', 'github:acme/repo-2#build', 'file:///repos/repo-2/build.yml', { tier: 'dev' }),
    asset('mcp-server', 'mcp:acme/server-1@tools', 'file:///servers/server-1/tools.json'),
  ];

  it('matches by sourceType, sourceAccount, prefixes and exact labels (conjunction)', () => {
    const selector: AssetSelector = { sourceType: 'git-repo', sourceAccount: 'acme', includePrefixes: ['file:///repos/repo-1'], labels: { tier: 'prod' } };
    expect(matchesAssetSelector(assets[0]!, selector)).toBe(true);
    expect(matchesAssetSelector(assets[1]!, selector)).toBe(false);
    expect(matchesAssetSelector(assets[2]!, selector)).toBe(false);
  });

  it('matches prefixes against locator or nativeId, and unions across selectors', () => {
    expect(matchesAssetSelector(assets[2]!, { sourceType: 'git-repo', includePrefixes: ['mcp:'] })).toBe(false);
    const mcpOnly: AssetSelector = { sourceType: 'mcp-server', includePrefixes: ['mcp:'] };
    const prodOnly: AssetSelector = { sourceType: 'git-repo', labels: { tier: 'prod' } };
    expect(filterAssetsBySelectors(assets, [mcpOnly, prodOnly])).toHaveLength(2);
  });

  it('includes nothing without selectors and never excludes on its own', () => {
    expect(filterAssetsBySelectors(assets, [])).toEqual([]);
    const all: AssetSelector = { sourceType: 'git-repo' };
    expect(filterAssetsBySelectors(assets, [all])).toHaveLength(2);
    expect(assets.every((a) => matchesAssetSelector(a, { sourceType: a.nativeKey.sourceType }))).toBe(true);
  });

  it('selector-nativeId round trip: prefixes can match native keys directly', () => {
    const nativeId = 'github:acme/repo-1#deploy';
    const aid = computeNativeAssetId({ tenant: TENANT, sourceType: 'git-repo', sourceAccount: 'acme', nativeId });
    expect(aid).toMatch(/^aid1_[a-f0-9]{64}$/);
    expect(matchesAssetSelector(assets[0]!, { sourceType: 'git-repo', includePrefixes: ['github:acme/repo-1'] })).toBe(true);
  });
});
