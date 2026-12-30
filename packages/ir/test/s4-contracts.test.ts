import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  AssetSnapshotSchema,
  canonicalJson,
  CONTRACT_SCHEMAS,
  EVIDENCE_DISCLAIMER,
  ObservationRecordSchema,
  PopulationManifestSchema,
  SCOPE_DOMAINS,
  ScopeDecisionSchema,
  scopeDigest,
  SignedWaiverSchema,
  buildJsonSchemas,
} from '../src/index.js';
import { REPO_ROOT } from './helpers.js';

const NOW = '2026-12-29T00:00:00Z';
const EXPIRES = '2027-06-29T00:00:00Z';
const H = (c: string) => c.repeat(64);

const tenant = 'acme';
const keyA = { tenant, sourceType: 'git-repo' as const, sourceAccount: 'acme-github', nativeId: 'repo-a' };
const keyB = { tenant, sourceType: 'git-repo' as const, sourceAccount: 'acme-github', nativeId: 'repo-b' };
const keyC = { tenant, sourceType: 'git-repo' as const, sourceAccount: 'acme-github', nativeId: 'repo-c' };
const keyD = { tenant, sourceType: 'git-repo' as const, sourceAccount: 'acme-github', nativeId: 'repo-d' };
const aid = (k: typeof keyA) => `aid1_${scopeDigest('nativeId', k)}`;
const cid = (subject: string) => `cid1_${scopeDigest('contentId', subject)}`;

const issues = (r: { success: boolean; error?: { issues: { message: string; path: PropertyKey[] }[] } }) =>
  (r.error?.issues ?? []).map((i) => `${i.path.join('.')}: ${i.message}`).join(' | ');

function makeAsset(key: typeof keyA, locator: string, contentSubject: string) {
  return {
    assetId: aid(key),
    nativeKey: key,
    contentId: cid(contentSubject),
    locator,
    facts: { environment: 'prod' },
    provenance: {
      sourceQuery: 'repo.list',
      pageCursor: null,
      watermark: 'w1',
      rawRecordDigest: H('1'),
      observedAt: NOW,
    },
    occurrences: 1,
    renamedFrom: null,
    previousConfirmedDeletion: false,
  };
}

const sourceLineage = {
  sourceType: 'git-repo' as const,
  sourceAccount: 'acme-github',
  sourceQuery: 'repo.list',
  filters: { includeArchived: false },
  pageCount: 1,
  pagesComplete: true,
  startCursor: null,
  endCursor: null,
  watermark: 'w1',
  sourceReportedCount: 4,
  extractionStartedAt: NOW,
  extractionEndedAt: NOW,
};

const activeAssets = [
  makeAsset(keyA, 'git://acme/repo-a', 'a-content'),
  makeAsset(keyB, 'git://acme/repo-b', 'b-content'),
].sort((a, b) => (a.assetId < b.assetId ? -1 : a.assetId > b.assetId ? 1 : 0));

const missingTombstone = {
  assetId: aid(keyC),
  nativeKey: keyC,
  contentId: cid('c-content'),
  locator: 'git://acme/repo-c',
  status: 'missing' as const,
  firstMissingAt: NOW,
  lastSeenAt: NOW,
  lastSeenSnapshotDigest: H('2'),
  consecutiveAbsences: 1,
  confirmedDeletedAt: null,
  reappearedAs: null,
};

const deletedTombstone = {
  assetId: aid(keyD),
  nativeKey: keyD,
  contentId: cid('d-content'),
  locator: 'git://acme/repo-d',
  status: 'confirmed_deleted' as const,
  firstMissingAt: NOW,
  lastSeenAt: NOW,
  lastSeenSnapshotDigest: H('2'),
  consecutiveAbsences: 2,
  confirmedDeletedAt: NOW,
  reappearedAs: null,
};

const snapshotTombstones = [missingTombstone, deletedTombstone].sort((a, b) =>
  a.assetId < b.assetId ? -1 : a.assetId > b.assetId ? 1 : 0,
);

const snapshotBody = {
  contractVersion: '0.1.0' as const,
  tenant,
  snapshotKind: 'full' as const,
  observedAt: NOW,
  extractor: { id: 'arx-discovery', version: '0.1.0', normalizationVersion: '1' },
  sources: [sourceLineage],
  previousSnapshotDigest: null,
  complete: true,
  incompleteReason: null,
  assets: activeAssets,
  tombstones: snapshotTombstones,
  renameCandidates: [],
  counts: {
    raw: 4,
    normalized: 4,
    duplicates: 0,
    unresolvedDuplicates: 0,
    rejected: 0,
    active: 2,
    missing: 1,
    confirmedDeleted: 1,
  },
  limitations: ['Fixture snapshot for contract validation.'],
};

const snapshot = { snapshotDigest: scopeDigest('snapshot', snapshotBody), ...snapshotBody };

function resealSnapshot(s: Record<string, any>): Record<string, any> {
  const { snapshotDigest: _digest, ...rest } = s;
  return { ...rest, snapshotDigest: scopeDigest('snapshot', rest) };
}

const waiver = {
  schemaVersion: 'arx.scope.waiver/1' as const,
  waiverId: 'waiver-b',
  profileId: 'acme-prod',
  assetIds: [aid(keyB)],
  requirementIds: ['req-logging'],
  ruleTableDigest: H('3'),
  owner: 'security-team',
  justification: 'Approved temporary exclusion pending migration.',
  issuedAt: NOW,
  expiresAt: EXPIRES,
  signature: {
    algorithm: 'ed25519' as const,
    keyId: H('4'),
    signatureBase64: 'c2lnbmF0dXJl',
    signedAt: NOW,
    action: 'arx.scope.waiver.v1' as const,
  },
};

const exclusionSignature = {
  algorithm: 'ed25519' as const,
  keyId: H('4'),
  signatureBase64: 'ZXhjbHVzaW9u',
  signedAt: NOW,
  action: 'arx.scope.exclusion.v1' as const,
};

const humanConfirmation = {
  confirmedBy: 'founder',
  confirmedAt: NOW,
  signature: {
    algorithm: 'ed25519' as const,
    keyId: H('4'),
    signatureBase64: 'aHVtYW4=',
    signedAt: NOW,
    action: 'arx.scope.human-confirmation.v1' as const,
  },
};

function makeDecision(
  nativeKey: typeof keyA,
  value: 'IN_SCOPE' | 'OUT_OF_SCOPE' | 'UNKNOWN',
  reasonCode: string,
  opts: {
    requirementId?: string;
    waiver?: unknown;
    exclusionSignature?: unknown;
    humanConfirmation?: unknown;
  } = {},
) {
  const body = {
    contractVersion: '0.1.0' as const,
    assetId: aid(nativeKey),
    nativeKey,
    framework: 'soc2',
    requirementId: opts.requirementId ?? 'req-logging',
    ruleTable: { tableId: 'baseline', version: '1.0.0', digest: H('3') },
    snapshotDigest: snapshot.snapshotDigest,
    value,
    reasonCode,
    explanation: {
      matchedRuleIds: ['r1'],
      missingFacts: [],
      evaluatedFacts: { environment: 'prod' },
      trace: [{ ruleId: 'r1', outcome: 'TRUE' as const, detail: null }],
    },
    decidedAt: NOW,
    waiver: opts.waiver ?? null,
    exclusionSignature: opts.exclusionSignature ?? null,
    humanConfirmation: opts.humanConfirmation ?? null,
  };
  return { decisionId: scopeDigest('decision', body), ...body };
}

function resealDecision(d: Record<string, any>): Record<string, any> {
  const { decisionId: _id, ...rest } = d;
  return { ...rest, decisionId: scopeDigest('decision', rest) };
}

const decisionA = makeDecision(keyA, 'IN_SCOPE', 'MATCHED_APPLICABLE');
const decisionB = makeDecision(keyB, 'OUT_OF_SCOPE', 'APPROVED_EXCLUSION_WAIVER', {
  waiver: { waiverId: 'waiver-b', status: 'valid', record: waiver },
  exclusionSignature,
});
const decisionC = makeDecision(keyC, 'UNKNOWN', 'ASSET_MISSING');
const scopeDecisions = [decisionA, decisionB, decisionC].sort((a, b) => {
  const ka = `${a.assetId}\u0000${a.requirementId}`;
  const kb = `${b.assetId}\u0000${b.requirementId}`;
  return ka < kb ? -1 : ka > kb ? 1 : 0;
});

const manifestAssets = [
  ...activeAssets.map((a) => ({
    assetId: a.assetId,
    nativeKey: a.nativeKey,
    contentId: a.contentId,
    locator: a.locator,
    status: 'active' as const,
  })),
  {
    assetId: missingTombstone.assetId,
    nativeKey: keyC,
    contentId: missingTombstone.contentId,
    locator: missingTombstone.locator,
    status: 'missing' as const,
  },
].sort((a, b) => (a.assetId < b.assetId ? -1 : a.assetId > b.assetId ? 1 : 0));

const tombstoneRegister = [
  {
    assetId: missingTombstone.assetId,
    nativeKey: keyC,
    status: 'missing' as const,
    firstMissingAt: NOW,
    confirmedDeletedAt: null,
  },
  {
    assetId: deletedTombstone.assetId,
    nativeKey: keyD,
    status: 'confirmed_deleted' as const,
    firstMissingAt: NOW,
    confirmedDeletedAt: NOW,
  },
].sort((a, b) => (a.assetId < b.assetId ? -1 : a.assetId > b.assetId ? 1 : 0));

const manifestBody = {
  contractVersion: '0.1.0' as const,
  manifestId: 'manifest-2026-12-29',
  tenant,
  snapshotDigest: snapshot.snapshotDigest,
  period: { start: NOW, end: NOW },
  generatedAt: NOW,
  sources: [sourceLineage],
  extractorVersions: { 'arx-discovery': '0.1.0' },
  assets: manifestAssets,
  scopeDecisions,
  tombstoneRegister,
  signedExclusions: [waiver],
  reconciliationSamples: { sourceToReport: ['4'], reportToSource: ['4'] },
  counts: {
    raw: 4,
    normalized: 4,
    duplicates: 0,
    unresolvedDuplicates: 0,
    rejected: 0,
    active: 2,
    missing: 1,
    confirmedDeleted: 1,
    denominatorAssets: 3,
    inScope: 1,
    outOfScope: 1,
    unknown: 1,
    unsignedExclusions: 0 as const,
  },
  scopeCompleteness: (1 + 1) / 3,
  digests: {
    assets: scopeDigest('assets', manifestAssets),
    decisions: scopeDigest('decisions', scopeDecisions),
    tombstones: scopeDigest('tombstones', tombstoneRegister),
  },
  evidenceDisclaimer: EVIDENCE_DISCLAIMER,
  limitations: ['Fixture manifest for contract validation.'],
};

const manifest = { manifestDigest: scopeDigest('manifest', manifestBody), ...manifestBody };

const decisionA2 = makeDecision(keyA, 'IN_SCOPE', 'MATCHED_APPLICABLE', { requirementId: 'req-access' });
const decisionB2 = makeDecision(keyB, 'IN_SCOPE', 'MATCHED_APPLICABLE', { requirementId: 'req-access' });
const decisionC2 = makeDecision(keyC, 'UNKNOWN', 'ASSET_MISSING', { requirementId: 'req-access' });
const multiRequirementDecisions = [
  decisionA,
  decisionB,
  decisionC,
  decisionA2,
  decisionB2,
  decisionC2,
].sort((a, b) => {
  const ka = `${a.assetId}\u0000${a.requirementId}`;
  const kb = `${b.assetId}\u0000${b.requirementId}`;
  return ka < kb ? -1 : ka > kb ? 1 : 0;
});

function resealManifest(m: Record<string, any>): Record<string, any> {
  const digests = {
    assets: scopeDigest('assets', m.assets),
    decisions: scopeDigest('decisions', m.scopeDecisions),
    tombstones: scopeDigest('tombstones', m.tombstoneRegister),
  };
  const combined: Record<string, any> = { ...m, digests };
  const { manifestDigest: _digest, ...rest } = combined;
  return { ...rest, manifestDigest: scopeDigest('manifest', rest) };
}

const observationBody = {
  contractVersion: '0.1.0' as const,
  assetId: aid(keyA),
  nativeKey: keyA,
  contentId: cid('a-content'),
  requirementId: 'req-logging',
  checkId: 'static-grep',
  checkVersion: '1.0.0',
  applicability: 'APPLICABLE' as const,
  value: 'PASS' as const,
  observedAt: NOW,
  validFrom: NOW,
  validUntil: EXPIRES,
  scopeDecisionId: decisionA.decisionId,
  evidenceRefs: [{ kind: 'log', digest: H('5'), uri: 'file:///tmp/scan.log' }],
  provenance: {
    kind: 'arx-static' as const,
    tool: 'arx-scan',
    version: '2.2.0',
    snapshotDigest: snapshot.snapshotDigest,
    manifestDigest: manifest.manifestDigest,
    claim: 'arx-observation' as const,
    coverageUnknown: false,
  },
  exception: null,
  supersedesObservationId: null,
  invalidatedByDigest: null,
  limitations: ['Fixture observation for contract validation.'],
};

const observation = { observationId: scopeDigest('observation', observationBody), ...observationBody };

function resealObservation(o: Record<string, any>): Record<string, any> {
  const { observationId: _id, ...rest } = o;
  return { ...rest, observationId: scopeDigest('observation', rest) };
}

describe('scopeDigest', () => {
  it('is deterministic, canonical and domain separated', () => {
    expect(scopeDigest('nativeId', { b: 1, a: 2 })).toBe(scopeDigest('nativeId', { a: 2, b: 1 }));
    expect(scopeDigest('nativeId', keyA)).not.toBe(scopeDigest('contentId', keyA));
    expect(scopeDigest('waiver', waiver)).not.toBe(scopeDigest('exclusion', waiver));
    expect(new Set(Object.values(SCOPE_DOMAINS)).size).toBe(Object.keys(SCOPE_DOMAINS).length);
    expect(Object.keys(SCOPE_DOMAINS)).toEqual(
      expect.arrayContaining([
        'nativeId',
        'contentId',
        'snapshot',
        'decision',
        'manifest',
        'observation',
        'waiver',
        'exclusion',
        'humanConfirmation',
        'ruleTable',
      ]),
    );
    expect(() => scopeDigest('unknown' as never, {})).toThrow(TypeError);
  });

  it('hashes the exact domain prefix, newline and canonical JSON', () => {
    const expected = createHash('sha256')
      .update(`${SCOPE_DOMAINS.waiver}\n${canonicalJson({ b: 1, a: 2 })}`)
      .digest('hex');
    expect(scopeDigest('waiver', { a: 2, b: 1 })).toBe(expected);
    expect(scopeDigest('waiver', { a: 2, b: 1 })).toMatch(/^[a-f0-9]{64}$/);
  });
});

describe('AssetSnapshot', () => {
  it('accepts a valid sealed snapshot', () => {
    expect(issues(AssetSnapshotSchema.safeParse(snapshot))).toBe('');
  });

  it('rejects a tampered snapshotDigest', () => {
    const r = AssetSnapshotSchema.safeParse({ ...snapshot, snapshotDigest: H('f') });
    expect(r.success).toBe(false);
    expect(issues(r)).toMatch(/snapshotDigest/);
  });

  it('rejects unsorted or duplicate assets', () => {
    const reversed = [...activeAssets].reverse();
    const unsorted = resealSnapshot({ ...snapshot, assets: reversed });
    expect(issues(AssetSnapshotSchema.safeParse(unsorted))).toMatch(/strictly ascending/);

    const duplicated = resealSnapshot({ ...snapshot, assets: [activeAssets[0], activeAssets[0]] });
    expect(AssetSnapshotSchema.safeParse(duplicated).success).toBe(false);
  });

  it('rejects tampered counts and complete/incompleteReason mismatches', () => {
    const badCounts = resealSnapshot({ ...snapshot, counts: { ...snapshot.counts, raw: 99 } });
    expect(issues(AssetSnapshotSchema.safeParse(badCounts))).toMatch(/raw must equal/);

    const badComplete = resealSnapshot({ ...snapshot, incompleteReason: 'partial page' });
    expect(issues(AssetSnapshotSchema.safeParse(badComplete))).toMatch(/incompleteReason is null iff complete is true/);
  });

  it('rejects deleted tombstones with one absence and mismatched assetIds', () => {
    const early = snapshotTombstones.map((t) =>
      t.status === 'confirmed_deleted' ? { ...t, consecutiveAbsences: 1 } : t,
    );
    const r = AssetSnapshotSchema.safeParse(resealSnapshot({ ...snapshot, tombstones: early }));
    expect(issues(r)).toMatch(/at least 2 consecutive/);

    const wrongId = shortAssetId(activeAssets[0] as (typeof activeAssets)[number], {
      ...keyA,
      nativeId: 'repo-z',
    });
    const r2 = AssetSnapshotSchema.safeParse(resealSnapshot({ ...snapshot, assets: [wrongId, activeAssets[1]] }));
    expect(issues(r2)).toMatch(/assetId must equal aid1_/);
  });
});

function shortAssetId(asset: (typeof activeAssets)[number], otherKey: typeof keyA) {
  return { ...asset, assetId: aid(otherKey) };
}

describe('ScopeDecision & SignedWaiver', () => {
  it('accepts valid IN_SCOPE and OUT_OF_SCOPE decisions', () => {
    expect(issues(ScopeDecisionSchema.safeParse(decisionA))).toBe('');
    expect(issues(ScopeDecisionSchema.safeParse(decisionB))).toBe('');
    expect(issues(SignedWaiverSchema.safeParse(waiver))).toBe('');
  });

  it('rejects a tampered decisionId', () => {
    const r = ScopeDecisionSchema.safeParse({ ...decisionA, decisionId: H('e') });
    expect(r.success).toBe(false);
    expect(issues(r)).toMatch(/decisionId/);
  });

  it('rejects unsigned OUT_OF_SCOPE decisions', () => {
    const noSignature = resealDecision({ ...decisionB, exclusionSignature: null });
    const r = ScopeDecisionSchema.safeParse(noSignature);
    expect(r.success).toBe(false);
    expect(issues(r)).toMatch(/zero unsigned exclusions/);

    const noBasis = resealDecision({ ...decisionB, waiver: null, humanConfirmation: null });
    const r2 = ScopeDecisionSchema.safeParse(noBasis);
    expect(r2.success).toBe(false);
    expect(issues(r2)).toMatch(/valid signed waiver or human confirmation/);
  });

  it('allows human confirmation as the basis for a signed OUT_OF_SCOPE decision', () => {
    const humanOnly = resealDecision({
      ...decisionB,
      waiver: null,
      humanConfirmation,
    });
    expect(issues(ScopeDecisionSchema.safeParse(humanOnly))).toBe('');
  });

  it('rejects exclusion signatures on non-OUT_OF_SCOPE decisions', () => {
    const r = ScopeDecisionSchema.safeParse(resealDecision({ ...decisionA, exclusionSignature }));
    expect(r.success).toBe(false);
    expect(issues(r)).toMatch(/permitted only for OUT_OF_SCOPE/);
  });

  it('rejects invalid waiver TTLs and reversed validity windows', () => {
    expect(SignedWaiverSchema.safeParse({ ...waiver, expiresAt: NOW }).success).toBe(false);
    const tooLong = SignedWaiverSchema.safeParse({ ...waiver, expiresAt: '2028-01-05T00:00:00Z' });
    expect(tooLong.success).toBe(false);
    expect(issues(tooLong)).toMatch(/366 days/);
  });

  it('requires a SignedWaiver record and ruleTableDigest binding for a valid waiver', () => {
    const noRecord = resealDecision({
      ...decisionB,
      waiver: { waiverId: 'waiver-b', status: 'valid' },
    });
    expect(issues(ScopeDecisionSchema.safeParse(noRecord))).toMatch(/SignedWaiver record/);

    const wrongDigest = resealDecision({
      ...decisionB,
      waiver: {
        waiverId: 'waiver-b',
        status: 'valid',
        record: { ...waiver, ruleTableDigest: H('9') },
      },
    });
    expect(issues(ScopeDecisionSchema.safeParse(wrongDigest))).toMatch(/ruleTableDigest must match/);
  });

  it('N1: rejects a valid waiver record that is expired or contradictory relative to decidedAt/evaluatedAt', () => {
    const expired = resealDecision({
      ...decisionB,
      waiver: {
        waiverId: 'waiver-b',
        status: 'valid',
        record: { ...waiver, issuedAt: '2026-01-01T00:00:00Z', expiresAt: '2026-02-01T00:00:00Z' },
      },
    });
    expect(issues(ScopeDecisionSchema.safeParse(expired))).toMatch(/must not expire at or before decidedAt/);

    const expiredAtEvaluation = resealDecision({ ...decisionB, evaluatedAt: '2027-07-01T00:00:00Z' });
    expect(issues(ScopeDecisionSchema.safeParse(expiredAtEvaluation))).toMatch(/must not expire at or before evaluatedAt/);

    const issuedAfterDecision = resealDecision({
      ...decisionB,
      waiver: {
        waiverId: 'waiver-b',
        status: 'valid',
        record: { ...waiver, issuedAt: '2026-12-30T00:00:00Z', expiresAt: '2027-01-30T00:00:00Z' },
      },
    });
    expect(issues(ScopeDecisionSchema.safeParse(issuedAfterDecision))).toMatch(/must not be issued after decidedAt/);

    const validEvaluation = resealDecision({ ...decisionB, evaluatedAt: '2027-01-01T00:00:00Z' });
    expect(issues(ScopeDecisionSchema.safeParse(validEvaluation))).toBe('');
  });

  it('N2: rejects non-canonical base64 signature strings', () => {
    for (const bad of ['!!!not base64!!!', 'abc', 'ab=c', 'a b c d', 'YWJj=']) {
      const r = ScopeDecisionSchema.safeParse(
        resealDecision({ ...decisionB, exclusionSignature: { ...exclusionSignature, signatureBase64: bad } }),
      );
      expect(r.success).toBe(false);
    }
    const badWaiverSig = SignedWaiverSchema.safeParse({
      ...waiver,
      signature: { ...waiver.signature, signatureBase64: '!!!not base64!!!' },
    });
    expect(badWaiverSig.success).toBe(false);
  });
});

describe('PopulationManifest', () => {
  it('accepts a valid manifest with D = S ⊎ O ⊎ U and zero unsigned exclusions', () => {
    expect(issues(PopulationManifestSchema.safeParse(manifest))).toBe('');
  });

  it('accepts a multi-requirement manifest (3 assets × 2 requirements) with per-requirement S_r ⊎ O_r ⊎ U_r = D', () => {
    const multi = resealManifest({
      ...manifest,
      scopeDecisions: multiRequirementDecisions,
      counts: {
        ...manifest.counts,
        denominatorAssets: 3,
        inScope: 3,
        outOfScope: 1,
        unknown: 2,
      },
      scopeCompleteness: (3 + 1) / 6,
    });
    expect(issues(PopulationManifestSchema.safeParse(multi))).toBe('');
  });

  it('rejects a multi-requirement manifest where requirement 2 omits one asset from D', () => {
    const missingAccessC = multiRequirementDecisions.filter(
      (d) => !(d.assetId === aid(keyC) && d.requirementId === 'req-access'),
    );
    const broken = resealManifest({
      ...manifest,
      scopeDecisions: missingAccessC,
      counts: {
        ...manifest.counts,
        denominatorAssets: 3,
        inScope: 3,
        outOfScope: 1,
        unknown: 1,
      },
      scopeCompleteness: (3 + 1) / 5,
    });
    const r = PopulationManifestSchema.safeParse(broken);
    expect(r.success).toBe(false);
    expect(issues(r)).toMatch(/requirement "req-access" partitions must cover D exactly once|must belong to exactly one/);
  });

  it('rejects duplicate (assetId, requirementId) scope decisions', () => {
    const duplicate = resealDecision({ ...decisionA });
    const decisions = [...multiRequirementDecisions, duplicate].sort((a, b) => {
      const ka = `${a.assetId}\u0000${a.requirementId}`;
      const kb = `${b.assetId}\u0000${b.requirementId}`;
      return ka < kb ? -1 : ka > kb ? 1 : 0;
    });
    const r = PopulationManifestSchema.safeParse(
      resealManifest({
        ...manifest,
        scopeDecisions: decisions,
        counts: {
          ...manifest.counts,
          denominatorAssets: 3,
          inScope: 4,
          outOfScope: 1,
          unknown: 2,
        },
        scopeCompleteness: (4 + 1) / 7,
      }),
    );
    expect(r.success).toBe(false);
    expect(issues(r)).toMatch(/strictly ascending and unique by \(assetId, requirementId\)|more than one IN_SCOPE partition entry/);
  });

  it('rejects tampered counts, scopeCompleteness, digests and manifestDigest', () => {
    const badInScope = resealManifest({ ...manifest, counts: { ...manifest.counts, inScope: 2 } });
    expect(issues(PopulationManifestSchema.safeParse(badInScope))).toMatch(/inScope must match|D = S/);

    const badCompleteness = resealManifest({ ...manifest, scopeCompleteness: 1 });
    expect(issues(PopulationManifestSchema.safeParse(badCompleteness))).toMatch(/scopeCompleteness/);

    const badDigest = resealManifest(manifest);
    badDigest.digests = { ...badDigest.digests, assets: H('7') };
    expect(issues(PopulationManifestSchema.safeParse(badDigest))).toMatch(/digests\.assets/);

    const badManifestDigest = { ...manifest, manifestDigest: H('8') };
    expect(issues(PopulationManifestSchema.safeParse(badManifestDigest))).toMatch(/manifestDigest/);
  });

  it('rejects unsigned exclusions and wrong evidence disclaimer', () => {
    const unsigned = resealManifest({ ...manifest, counts: { ...manifest.counts, unsignedExclusions: 1 } });
    expect(PopulationManifestSchema.safeParse(unsigned).success).toBe(false);

    const badDisclaimer = resealManifest({ ...manifest, evidenceDisclaimer: 'Approved evidence bundle.' });
    expect(issues(PopulationManifestSchema.safeParse(badDisclaimer))).toMatch(/evidenceDisclaimer/);

    const emptyLimitations = resealManifest({ ...manifest, limitations: [] });
    expect(PopulationManifestSchema.safeParse(emptyLimitations).success).toBe(false);
  });

  it('rejects an asset duplicated across partitions and a confirmed_deleted asset left in D', () => {
    const duplicateOut = resealDecision({ ...decisionA, requirementId: 'req-other', value: 'OUT_OF_SCOPE', reasonCode: 'APPROVED_EXCLUSION_WAIVER', waiver: { waiverId: 'waiver-a', status: 'valid', record: { ...waiver, waiverId: 'waiver-a', assetIds: [aid(keyA)] } }, exclusionSignature });
    const decisions = [...scopeDecisions, duplicateOut].sort((a, b) => {
      const ka = `${a.assetId}\u0000${a.requirementId}`;
      const kb = `${b.assetId}\u0000${b.requirementId}`;
      return ka < kb ? -1 : ka > kb ? 1 : 0;
    });
    const r = PopulationManifestSchema.safeParse(resealManifest({ ...manifest, scopeDecisions: decisions }));
    expect(r.success).toBe(false);
    expect(issues(r)).toMatch(/exactly one of IN_SCOPE|pairwise disjoint/);

    const deletedInD = [
      ...manifestAssets,
      {
        assetId: aid(keyD),
        nativeKey: keyD,
        contentId: cid('d-content'),
        locator: 'git://acme/repo-d',
        status: 'active' as const,
      },
    ].sort((a, b) => (a.assetId < b.assetId ? -1 : a.assetId > b.assetId ? 1 : 0));
    const r2 = PopulationManifestSchema.safeParse(resealManifest({ ...manifest, assets: deletedInD }));
    expect(r2.success).toBe(false);
    expect(issues(r2)).toMatch(/confirmed_deleted assets must leave D/);
  });

  it('rejects unsorted assets/decisions/tombstones', () => {
    const r = PopulationManifestSchema.safeParse(
      resealManifest({ ...manifest, assets: [...manifestAssets].reverse() }),
    );
    expect(issues(r)).toMatch(/strictly ascending/);
  });
});

describe('ObservationRecord', () => {
  it('accepts a valid observation and third-party external provenance', () => {
    expect(issues(ObservationRecordSchema.safeParse(observation))).toBe('');
    const external = resealObservation({
      ...observationBody,
      provenance: {
        ...observationBody.provenance,
        kind: 'external-validator',
        claim: 'third-party-observation',
      },
    });
    expect(issues(ObservationRecordSchema.safeParse(external))).toBe('');
  });

  it('rejects tampered observationId and external provenance without third-party claim', () => {
    const tampered = { ...observation, observationId: H('d') };
    expect(issues(ObservationRecordSchema.safeParse(tampered))).toMatch(/observationId/);

    const external = resealObservation({
      ...observationBody,
      provenance: { ...observationBody.provenance, kind: 'external-validator' },
    });
    expect(issues(ObservationRecordSchema.safeParse(external))).toMatch(/third-party-observation/);
  });

  it('N3: rejects arx-generated provenance kinds claiming third-party provenance', () => {
    for (const kind of ['arx-static', 'arx-behavioral', 'arx-runtime'] as const) {
      const r = ObservationRecordSchema.safeParse(
        resealObservation({
          ...observationBody,
          provenance: { ...observationBody.provenance, kind, claim: 'third-party-observation' },
        }),
      );
      expect(r.success).toBe(false);
      expect(issues(r)).toMatch(/cannot claim third-party-observation/);
    }
  });

  it('never allows UNKNOWN applicability to collapse to PASS', () => {
    const collapsed = resealObservation({ ...observationBody, applicability: 'UNKNOWN', value: 'PASS' });
    const r = ObservationRecordSchema.safeParse(collapsed);
    expect(r.success).toBe(false);
    expect(issues(r)).toMatch(/UNKNOWN applicability can never collapse to PASS/);
  });

  it('requires immutable exceptions to supersede a prior observation', () => {
    const withoutEvidence = resealObservation({ ...observationBody, value: 'EXCEPTION' });
    expect(issues(ObservationRecordSchema.safeParse(withoutEvidence))).toMatch(/EXCEPTION observations require/);

    const exception = {
      exceptionId: 'exc-1',
      owner: 'security-team',
      rationale: 'Temporary compensating control approved for the migration window.',
      compensatingEvidenceDigest: H('6'),
      issuedAt: NOW,
      expiresAt: EXPIRES,
      signature: {
        algorithm: 'ed25519' as const,
        keyId: H('4'),
        signatureBase64: 'ZXhjZXB0aW9u',
        signedAt: NOW,
        action: 'arx.scope.waiver.v1' as const,
      },
    };
    const validException = resealObservation({
      ...observationBody,
      value: 'EXCEPTION',
      exception,
      supersedesObservationId: H('7'),
    });
    expect(issues(ObservationRecordSchema.safeParse(validException))).toBe('');

    const wrongAction = resealObservation({
      ...observationBody,
      value: 'EXCEPTION',
      exception: {
        ...exception,
        signature: { ...exception.signature, action: 'arx.scope.exclusion.v1' },
      },
      supersedesObservationId: H('7'),
    });
    expect(ObservationRecordSchema.safeParse(wrongAction).success).toBe(false);
  });
});

describe('JSON Schema export & legacy contract freeze', () => {
  const legacy = [
    ['capability-ir', 'fbf7ac82059061809560905d2423ecb9fa20b8cf8a3488a5387452cafd04fcbc'],
    ['policy-pack', '2bd18afcef87d8f80f654e8824e74271f0205c9c1aceb8447da92cc7bf2fcf06'],
    ['eval-task', '3f7e5bfaee7c9bfa71c598c1f29e0024a50a031d852ae67d8fe728a777f426fc'],
    ['delta-scorecard', 'aecef8dbc19cf0210fbe53b7b88ed3d770311603f79ba9be1bdaeff5e6defe92'],
    ['hardening-patch', '40d45a385d0ab57d891759388b4883326c83088e7ae03a39efe5355bea920b23'],
    ['attestation-bundle', '11a735d230df573b2564ebe92d78974e96bea03290f90fafe3ac64f11b6a31cd'],
  ] as const;

  it('appends four contracts while keeping the legacy six names in order', () => {
    const keys = Object.keys(CONTRACT_SCHEMAS);
    expect(keys).toEqual([
      ...legacy.map(([name]) => name),
      'asset-snapshot',
      'scope-decision',
      'population-manifest',
      'observation-record',
    ]);
  });

  it('keeps all six legacy schema files byte-identical', () => {
    for (const [name, sha] of legacy) {
      // L-001: normalize CRLF -> LF before hashing so Windows core.autocrlf checkouts match LF golden hashes.
      const text = readFileSync(path.join(REPO_ROOT, 'packages', 'ir', 'schemas', `${name}.schema.json`), 'utf8').replace(/\r\n/g, '\n');
      expect(createHash('sha256').update(text, 'utf8').digest('hex')).toBe(sha);
    }
  });

  it('exports all ten draft 2020-12 schemas deterministically and committed schemas are current', () => {
    const a = buildJsonSchemas();
    expect(buildJsonSchemas()).toEqual(a);
    expect(Object.keys(a).sort()).toEqual(Object.keys(CONTRACT_SCHEMAS).map((n) => `${n}.schema.json`).sort());
    for (const [file, content] of Object.entries(a)) {
      const json = JSON.parse(content) as Record<string, unknown>;
      expect(json['$schema']).toBe('https://json-schema.org/draft/2020-12/schema');
      expect(json['type']).toBe('object');
      const committed = readFileSync(path.join(REPO_ROOT, 'packages', 'ir', 'schemas', file), 'utf8');
      expect(committed.replace(/\r\n/g, '\n')).toBe(content);
    }
  });
});
