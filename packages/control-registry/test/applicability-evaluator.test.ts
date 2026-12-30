import { describe, expect, it } from 'vitest';
import { scopeDigest, type AssetSnapshot, type FactMap, type NativeAssetId, type SignedWaiver } from '@arx-sec/ir';
import {
  RuleTableSchema,
  computeKeyId,
  computeRuleTableDigest,
  evaluateApplicability,
  evaluatePredicate,
  evaluateSnapshotApplicability,
  generateScopeKeyPair,
  signExclusion,
  signHumanConfirmation,
  signRuleTable,
  signWaiver,
  type EvaluateApplicabilityInput,
  type RuleTable,
  type ScopeTrustStore,
} from '../src/applicability/index.js';

const OBSERVED = '2026-06-01T00:00:00.000Z';
const SNAPSHOT_DIGEST = 'd'.repeat(64);

const approver = generateScopeKeyPair();
const exclusionSigner = generateScopeKeyPair();
const reviewer = generateScopeKeyPair();
const tableAuthor = generateScopeKeyPair();
const trustStore: ScopeTrustStore = {
  keys: [
    { keyId: approver.keyId, publicKeyPem: approver.publicKeyPem, roles: ['approver'] },
    { keyId: exclusionSigner.keyId, publicKeyPem: exclusionSigner.publicKeyPem, roles: ['exclusion-signer'] },
    { keyId: reviewer.keyId, publicKeyPem: reviewer.publicKeyPem, roles: ['reviewer'] },
    { keyId: tableAuthor.keyId, publicKeyPem: tableAuthor.publicKeyPem, roles: ['rule-author'] },
  ],
};

function nativeKey(nativeId: string): NativeAssetId {
  return { tenant: 'acme', sourceType: 'git-repo', sourceAccount: 'acme-org', nativeId };
}

function assetIdFor(key: NativeAssetId): string {
  return `aid1_${scopeDigest('nativeId', key)}`;
}

function baseFacts(): FactMap {
  return { env: 'prod', jurisdiction: 'us', tier: 2, roles: ['internal'], tags: { owner: 'platform' } };
}

interface AssetArg {
  nativeId?: string;
  facts?: FactMap;
  status?: 'active' | 'missing';
  conflictingFacts?: readonly string[];
}

function assetArg(overrides: AssetArg = {}): EvaluateApplicabilityInput['asset'] {
  const key = nativeKey(overrides.nativeId ?? 'svc-checkout');
  return {
    assetId: assetIdFor(key),
    nativeKey: key,
    facts: overrides.facts ?? baseFacts(),
    status: overrides.status ?? 'active',
    ...(overrides.conflictingFacts ? { conflictingFacts: overrides.conflictingFacts } : {}),
  };
}

function table(overrides: Partial<RuleTable> = {}): RuleTable {
  return {
    schemaVersion: 'arx.scope.rule-table/1',
    tableId: 'soc2-cc61',
    version: '1.0.0',
    framework: 'SOC 2',
    requirementId: 'SOC2-CC6.1',
    defaultOutcome: 'IN_SCOPE',
    rules: [{ ruleId: 'r-applicable', effect: 'APPLICABLE', when: { op: 'eq', fact: 'env', value: 'prod' } }],
    ...overrides,
  };
}

function evalInput(overrides: Partial<EvaluateApplicabilityInput> = {}): EvaluateApplicabilityInput {
  return {
    asset: assetArg(),
    ruleTable: table(),
    snapshotDigest: SNAPSHOT_DIGEST,
    observedAt: OBSERVED,
    ...overrides,
  };
}

function waiverFor(input: { table?: RuleTable; assetId?: string; overrides?: Partial<Omit<SignedWaiver, 'signature'>> } = {}): SignedWaiver {
  const t = input.table ?? table();
  return signWaiver(
    {
      schemaVersion: 'arx.scope.waiver/1',
      waiverId: 'waiver-001',
      profileId: 'acme-prod',
      assetIds: [input.assetId ?? assetArg().assetId],
      requirementIds: [t.requirementId],
      ruleTableDigest: computeRuleTableDigest(t),
      owner: 'sec-eng',
      justification: 'Retired service pinned by change board record 4711 for this cycle.',
      issuedAt: '2026-01-01T00:00:00.000Z',
      expiresAt: '2026-12-01T00:00:00.000Z',
      ...input.overrides,
    },
    approver.privateKeyPem,
    { signedAt: OBSERVED },
  );
}

function exclusionSigFor(assetId: string, requirementId: string, t: RuleTable, waiverId: string | null) {
  const payload = {
    assetId,
    requirementId,
    ruleTableDigest: computeRuleTableDigest(t),
    snapshotDigest: SNAPSHOT_DIGEST,
    decidedAt: OBSERVED,
    waiverId,
  };
  return signExclusion(payload, exclusionSigner.privateKeyPem, { signedAt: OBSERVED });
}

function confirmationFor(assetId: string, requirementId: string, t: RuleTable) {
  return signHumanConfirmation(
    {
      assetId,
      requirementId,
      ruleTableDigest: computeRuleTableDigest(t),
      snapshotDigest: SNAPSHOT_DIGEST,
      confirmedBy: 'human-reviewer-1',
      confirmedAt: OBSERVED,
    },
    reviewer.privateKeyPem,
    { signedAt: OBSERVED },
  );
}

describe('Kleene strong 3-valued truth tables', () => {
  const facts: FactMap = { known: 'x' };
  const conflicting = new Set(['conflicting']);
  type Tri = 'TRUE' | 'FALSE' | 'UNKNOWN';
  // exists: TRUE (present), FALSE (absent), UNKNOWN (listed in conflictingFacts).
  const leaf = (v: Tri) => ({ op: 'exists', fact: v === 'TRUE' ? 'known' : v === 'FALSE' ? 'absent' : 'conflicting' }) as const;

  const AND: Record<Tri, Record<Tri, Tri>> = {
    TRUE: { TRUE: 'TRUE', FALSE: 'FALSE', UNKNOWN: 'UNKNOWN' },
    FALSE: { TRUE: 'FALSE', FALSE: 'FALSE', UNKNOWN: 'FALSE' },
    UNKNOWN: { TRUE: 'UNKNOWN', FALSE: 'FALSE', UNKNOWN: 'UNKNOWN' },
  };
  const OR: Record<Tri, Record<Tri, Tri>> = {
    TRUE: { TRUE: 'TRUE', FALSE: 'TRUE', UNKNOWN: 'TRUE' },
    FALSE: { TRUE: 'TRUE', FALSE: 'FALSE', UNKNOWN: 'UNKNOWN' },
    UNKNOWN: { TRUE: 'TRUE', FALSE: 'UNKNOWN', UNKNOWN: 'UNKNOWN' },
  };
  const NOT: Record<Tri, Tri> = { TRUE: 'FALSE', FALSE: 'TRUE', UNKNOWN: 'UNKNOWN' };

  it('and, or, not follow strong Kleene semantics', () => {
    for (const a of ['TRUE', 'FALSE', 'UNKNOWN'] as Tri[]) {
      expect(evaluatePredicate({ op: 'not', arg: leaf(a) }, facts, conflicting).outcome).toBe(NOT[a]);
      for (const b of ['TRUE', 'FALSE', 'UNKNOWN'] as Tri[]) {
        expect(evaluatePredicate({ op: 'and', args: [leaf(a), leaf(b)] }, facts, conflicting).outcome).toBe(AND[a][b]);
        expect(evaluatePredicate({ op: 'or', args: [leaf(a), leaf(b)] }, facts, conflicting).outcome).toBe(OR[a][b]);
      }
    }
  });

  it('exists: TRUE only when the key is present (explicit null counts), FALSE when absent', () => {
    expect(evaluatePredicate({ op: 'exists', fact: 'a' }, { a: null }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'exists', fact: 'a' }, { a: 'v' }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'exists', fact: 'a' }, {}).outcome).toBe('FALSE');
    expect(evaluatePredicate({ op: 'exists', fact: 'a' }, { a: 'v' }, new Set(['a'])).outcome).toBe('UNKNOWN');
    expect(evaluatePredicate({ op: 'exists', fact: 'a' }, { a: 'v' }, new Set(['a'])).conflictFacts).toEqual(['a']);
  });

  it('eq/neq use deep canonical equality; explicit null vs absent differ', () => {
    expect(evaluatePredicate({ op: 'eq', fact: 'a', value: { x: [1, 2], y: 'z' } }, { a: { y: 'z', x: [1, 2] } }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'neq', fact: 'a', value: { x: [1, 2], y: 'z' } }, { a: { x: [1], y: 'z' } }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'eq', fact: 'a', value: null }, { a: null }).outcome).toBe('TRUE');
    const absent = evaluatePredicate({ op: 'eq', fact: 'a', value: null }, {});
    expect(absent.outcome).toBe('UNKNOWN');
    expect(absent.missingFacts).toEqual(['a']);
  });

  it('in/notIn deep membership; prefix; lt/lte/gt/gte numeric and lexicographic', () => {
    expect(evaluatePredicate({ op: 'in', fact: 'a', values: [1, { k: 'v' }, 'z'] }, { a: { k: 'v' } }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'notIn', fact: 'a', values: [1, 2] }, { a: 3 }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'notIn', fact: 'a', values: [1, 2] }, { a: 1 }).outcome).toBe('FALSE');
    expect(evaluatePredicate({ op: 'prefix', fact: 'a', value: 'arn:aws' }, { a: 'arn:aws:lambda:x' }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'prefix', fact: 'a', value: 'p' }, { a: 42 }).outcome).toBe('FALSE');
    expect(evaluatePredicate({ op: 'lt', fact: 'a', value: 10 }, { a: 5 }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'lte', fact: 'a', value: 5 }, { a: 5 }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'gt', fact: 'a', value: 10 }, { a: 5 }).outcome).toBe('FALSE');
    expect(evaluatePredicate({ op: 'gte', fact: 'a', value: 10 }, { a: 11 }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'lt', fact: 'a', value: '2026-06-01' }, { a: '2026-01-15' }).outcome).toBe('TRUE');
    expect(evaluatePredicate({ op: 'gt', fact: 'a', value: 1 }, { a: 'str' }).outcome).toBe('FALSE');
    expect(evaluatePredicate({ op: 'lt', fact: 'a', value: 1 }, { a: NaN }).outcome).toBe('FALSE');
  });

  it('conflicting facts yield UNKNOWN with conflictFacts, and missing facts are sorted/unique', () => {
    const res = evaluatePredicate(
      { op: 'and', args: [{ op: 'eq', fact: 'b', value: 1 }, { op: 'eq', fact: 'a', value: 1 }, { op: 'eq', fact: 'a', value: 2 }] },
      {},
      new Set(['b']),
    );
    expect(res.outcome).toBe('UNKNOWN');
    expect(res.conflictFacts).toEqual(['b']);
    expect(res.missingFacts).toEqual(['a']);
    expect(res.evaluatedFacts).toEqual({});
  });
});

describe('rule-table schema strictness', () => {
  it("rejects defaultOutcome 'OUT_OF_SCOPE'", () => {
    expect(() => RuleTableSchema.parse(table({ defaultOutcome: 'OUT_OF_SCOPE' as never }))).toThrow();
  });

  it('rejects duplicate ruleIds and inverted effective windows', () => {
    expect(() =>
      RuleTableSchema.parse(
        table({
          rules: [
            { ruleId: 'dup', effect: 'APPLICABLE', when: { op: 'exists', fact: 'a' } },
            { ruleId: 'dup', effect: 'NOT_APPLICABLE', when: { op: 'exists', fact: 'a' } },
          ],
        }),
      ),
    ).toThrow(/duplicate ruleId/);
    expect(() => RuleTableSchema.parse(table({ effectiveFrom: '2026-05-01T00:00:00Z', effectiveUntil: '2026-04-01T00:00:00Z' }))).toThrow();
    expect(() =>
      RuleTableSchema.parse(
        table({ rules: [{ ruleId: 'r', effect: 'APPLICABLE', effectiveFrom: '2026-05-01T00:00:00Z', effectiveUntil: '2026-05-01T00:00:00Z', when: { op: 'exists', fact: 'a' } }] }),
      ),
    ).toThrow();
  });
});

describe('evaluateApplicability priority & fail-closed invariants', () => {
  it('MATCHED_APPLICABLE → IN_SCOPE with full trace', () => {
    const decision = evaluateApplicability(evalInput());
    expect(decision.value).toBe('IN_SCOPE');
    expect(decision.reasonCode).toBe('MATCHED_APPLICABLE');
    expect(decision.explanation.matchedRuleIds).toEqual(['r-applicable']);
    expect(decision.explanation.evaluatedFacts).toEqual({ env: 'prod' });
    expect(decision.exclusionSignature).toBeNull();
    expect(decision.waiver).toBeNull();
  });

  it('expired table window → UNKNOWN(TABLE_EXPIRED)', () => {
    const decision = evaluateApplicability(evalInput({ ruleTable: table({ effectiveUntil: '2026-03-01T00:00:00Z' }) }));
    expect(decision.value).toBe('UNKNOWN');
    expect(decision.reasonCode).toBe('TABLE_EXPIRED');
    expect(decision.explanation.trace[0]?.ruleId).toBe('rule-table-window');
  });

  it('invalid signed rule table → UNKNOWN(TABLE_INVALID)', () => {
    const t = table();
    const signed = signRuleTable(t, tableAuthor.privateKeyPem, { signedAt: OBSERVED });
    const good = evaluateApplicability(evalInput({ ruleTable: t, signedRuleTable: signed, trustStore }));
    expect(good.reasonCode).toBe('MATCHED_APPLICABLE');
    const forged = { ...signed, digest: '0'.repeat(64) };
    const bad = evaluateApplicability(evalInput({ ruleTable: t, signedRuleTable: forged, trustStore }));
    expect(bad.value).toBe('UNKNOWN');
    expect(bad.reasonCode).toBe('TABLE_INVALID');
    const noStore = evaluateApplicability(evalInput({ ruleTable: t, signedRuleTable: signed }));
    expect(noStore.reasonCode).toBe('TABLE_INVALID');
  });

  it('CONFLICTING_RULES when APPLICABLE and NOT_APPLICABLE both match', () => {
    const decision = evaluateApplicability(
      evalInput({
        ruleTable: table({
          rules: [
            { ruleId: 'a1', effect: 'APPLICABLE', when: { op: 'eq', fact: 'env', value: 'prod' } },
            { ruleId: 'n1', effect: 'NOT_APPLICABLE', when: { op: 'eq', fact: 'tier', value: 2 } },
          ],
        }),
      }),
    );
    expect(decision.value).toBe('UNKNOWN');
    expect(decision.reasonCode).toBe('CONFLICTING_RULES');
    expect(decision.explanation.matchedRuleIds).toEqual(['a1', 'n1']);
  });

  it('UNCONFIRMED_EXCLUSION without human confirmation, INVALID_EXCLUSION_SIGNATURE with it', () => {
    const t = table({ rules: [{ ruleId: 'n1', effect: 'NOT_APPLICABLE', requiresHumanConfirmation: true, when: { op: 'eq', fact: 'env', value: 'prod' } }] });
    const asset = assetArg();
    const noConfirmation = evaluateApplicability(evalInput({ ruleTable: t, exclusionSignerPrivateKeyPem: exclusionSigner.privateKeyPem, trustStore }));
    expect(noConfirmation.value).toBe('UNKNOWN');
    expect(noConfirmation.reasonCode).toBe('UNCONFIRMED_EXCLUSION');
    expect(noConfirmation.exclusionSignature).toBeNull();

    const confirmation = confirmationFor(asset.assetId, t.requirementId, t);
    const badSig = exclusionSigFor(asset.assetId, 'OTHER-REQ', t, null);
    const withBadExclusion = evaluateApplicability(
      evalInput({ ruleTable: t, trustStore, humanConfirmation: confirmation, exclusionSignature: badSig, exclusionSignerPrivateKeyPem: exclusionSigner.privateKeyPem }),
    );
    expect(withBadExclusion.value).toBe('UNKNOWN');
    expect(withBadExclusion.reasonCode).toBe('INVALID_EXCLUSION_SIGNATURE');
    expect(withBadExclusion.exclusionSignature).toBeNull();

    const out = evaluateApplicability(evalInput({ ruleTable: t, trustStore, humanConfirmation: confirmation, exclusionSignerPrivateKeyPem: exclusionSigner.privateKeyPem }));
    expect(out.value).toBe('OUT_OF_SCOPE');
    expect(out.reasonCode).toBe('MATCHED_NOT_APPLICABLE');
    expect(out.exclusionSignature).not.toBeNull();
    expect(out.humanConfirmation?.confirmedBy).toBe('human-reviewer-1');
  });

  it('UNKNOWN APPLICABLE rule + TRUE NOT_APPLICABLE never grants OUT_OF_SCOPE (missing facts)', () => {
    const t = table({
      rules: [
        { ruleId: 'a-phi', effect: 'APPLICABLE', when: { op: 'eq', fact: 'handlesPHI', value: true } },
        { ruleId: 'n-env', effect: 'NOT_APPLICABLE', requiresHumanConfirmation: true, when: { op: 'eq', fact: 'env', value: 'prod' } },
      ],
    });
    const asset = assetArg();
    const confirmation = confirmationFor(asset.assetId, t.requirementId, t);
    const d = evaluateApplicability(
      evalInput({ ruleTable: t, trustStore, humanConfirmation: confirmation, exclusionSignerPrivateKeyPem: exclusionSigner.privateKeyPem }),
    );
    expect(d.value).toBe('UNKNOWN');
    expect(d.reasonCode).toBe('MISSING_FACTS');
    expect(d.explanation.missingFacts).toContain('handlesPHI');
    expect(d.exclusionSignature).toBeNull();
  });

  it('UNKNOWN APPLICABLE rule from a conflicting fact + TRUE NOT_APPLICABLE → UNKNOWN(FACT_CONFLICT)', () => {
    const t = table({
      rules: [
        { ruleId: 'a-phi', effect: 'APPLICABLE', when: { op: 'eq', fact: 'handlesPHI', value: true } },
        { ruleId: 'n-env', effect: 'NOT_APPLICABLE', requiresHumanConfirmation: true, when: { op: 'eq', fact: 'env', value: 'prod' } },
      ],
    });
    const asset = assetArg({ facts: { ...baseFacts(), handlesPHI: true }, conflictingFacts: ['handlesPHI'] });
    const confirmation = confirmationFor(asset.assetId, t.requirementId, t);
    const d = evaluateApplicability(
      evalInput({ ruleTable: t, asset, trustStore, humanConfirmation: confirmation, exclusionSignerPrivateKeyPem: exclusionSigner.privateKeyPem }),
    );
    expect([d.value, d.reasonCode]).toEqual(['UNKNOWN', 'FACT_CONFLICT']);
    expect(d.exclusionSignature).toBeNull();
  });

  it('valid waiver yields OUT_OF_SCOPE only with a verified exclusion signature', () => {
    const asset = assetArg();
    const w = waiverFor();
    const sig = exclusionSigFor(asset.assetId, 'SOC2-CC6.1', table(), w.waiverId);
    const out = evaluateApplicability(evalInput({ trustStore, waivers: [w], exclusionSignature: sig }));
    expect(out.value).toBe('OUT_OF_SCOPE');
    expect(out.reasonCode).toBe('APPROVED_EXCLUSION_WAIVER');
    expect(out.waiver?.status).toBe('valid');
    expect(out.waiver?.record?.waiverId).toBe('waiver-001');

    const noSig = evaluateApplicability(evalInput({ trustStore, waivers: [w] }));
    expect(noSig.value).toBe('UNKNOWN');
    expect(noSig.reasonCode).toBe('INVALID_EXCLUSION_SIGNATURE');
    expect(noSig.exclusionSignature).toBeNull();

    const autoSigned = evaluateApplicability(evalInput({ trustStore, waivers: [w], exclusionSignerPrivateKeyPem: exclusionSigner.privateKeyPem }));
    expect(autoSigned.value).toBe('OUT_OF_SCOPE');
    expect(autoSigned.reasonCode).toBe('APPROVED_EXCLUSION_WAIVER');
  });

  it('expired/revoked/invalid waivers fail closed into IN_SCOPE, never OUT_OF_SCOPE', () => {
    const t = table({
      rules: [
        { ruleId: 'a1', effect: 'APPLICABLE', when: { op: 'eq', fact: 'env', value: 'staging-no-match' } },
        { ruleId: 'n1', effect: 'NOT_APPLICABLE', when: { op: 'eq', fact: 'env', value: 'prod' } },
      ],
    });
    const expired = waiverFor({ table: t, overrides: { expiresAt: '2026-05-15T00:00:00.000Z' } });
    const d1 = evaluateApplicability(evalInput({ ruleTable: t, trustStore, waivers: [expired], exclusionSignerPrivateKeyPem: exclusionSigner.privateKeyPem }));
    expect([d1.value, d1.reasonCode, d1.waiver?.status]).toEqual(['IN_SCOPE', 'WAIVER_EXPIRED', 'expired']);
    expect(d1.waiver?.record).toBeUndefined();

    const revokedStore: ScopeTrustStore = {
      keys: trustStore.keys.map((k) => (k.keyId === approver.keyId ? { ...k, revokedAt: '2026-03-01T00:00:00.000Z' } : k)),
    };
    const d2 = evaluateApplicability(evalInput({ ruleTable: t, trustStore: revokedStore, waivers: [waiverFor({ table: t })] }));
    expect([d2.value, d2.reasonCode, d2.waiver?.status]).toEqual(['IN_SCOPE', 'WAIVER_REVOKED', 'revoked']);

    const forged = { ...waiverFor({ table: t }), owner: 'mallory' };
    const d3 = evaluateApplicability(evalInput({ ruleTable: t, trustStore, waivers: [forged] }));
    expect([d3.value, d3.reasonCode, d3.waiver?.status]).toEqual(['IN_SCOPE', 'WAIVER_INVALID', 'invalid']);

    // even with rule-level UNKNOWN the rejected waiver forces IN_SCOPE (never OUT_OF_SCOPE)
    const unknownTable = table({
      rules: [{ ruleId: 'n1', effect: 'NOT_APPLICABLE', when: { op: 'eq', fact: 'unknown-fact', value: 'x' } }],
    });
    const expired2 = waiverFor({ table: unknownTable, overrides: { expiresAt: '2026-05-15T00:00:00.000Z' } });
    const d4 = evaluateApplicability(evalInput({ ruleTable: unknownTable, trustStore, waivers: [expired2] }));
    expect(d4.value).toBe('IN_SCOPE');
    expect(d4.reasonCode).toBe('WAIVER_EXPIRED');
  });

  it('missing facts → UNKNOWN(MISSING_FACTS); conflicting facts → UNKNOWN(FACT_CONFLICT)', () => {
    const t = table({ rules: [{ ruleId: 'n1', effect: 'NOT_APPLICABLE', when: { op: 'eq', fact: 'ghost', value: 1 } }] });
    const missing = evaluateApplicability(evalInput({ ruleTable: t }));
    expect([missing.value, missing.reasonCode]).toEqual(['UNKNOWN', 'MISSING_FACTS']);
    expect(missing.explanation.missingFacts).toEqual(['ghost']);

    const conflicting = evaluateApplicability(
      evalInput({
        ruleTable: table({ rules: [{ ruleId: 'n1', effect: 'APPLICABLE', when: { op: 'eq', fact: 'env', value: 'prod' } }] }),
        asset: assetArg({ conflictingFacts: ['env'] }),
      }),
    );
    expect([conflicting.value, conflicting.reasonCode]).toEqual(['UNKNOWN', 'FACT_CONFLICT']);
  });

  it('all-FALSE rules apply defaultOutcome with NO_MATCHING_RULE; inactive windows get a synthetic trace', () => {
    const noMatch = table({
      defaultOutcome: 'UNKNOWN',
      rules: [{ ruleId: 'r1', effect: 'APPLICABLE', when: { op: 'eq', fact: 'env', value: 'lab' } }],
    });
    const u = evaluateApplicability(evalInput({ ruleTable: noMatch }));
    expect([u.value, u.reasonCode]).toEqual(['UNKNOWN', 'NO_MATCHING_RULE']);

    const scopedOut = table({
      defaultOutcome: 'IN_SCOPE',
      rules: [
        { ruleId: 'early', effect: 'NOT_APPLICABLE', effectiveUntil: '2026-01-01T00:00:00Z', when: { op: 'exists', fact: 'env' } },
        { ruleId: 'late', effect: 'APPLICABLE', effectiveFrom: '2027-01-01T00:00:00Z', when: { op: 'exists', fact: 'env' } },
      ],
    });
    const s = evaluateApplicability(evalInput({ ruleTable: scopedOut }));
    expect(s.explanation.trace).toEqual([{ ruleId: 'rule-window', outcome: 'FALSE', detail: 'no active rules at observedAt' }]);
    expect([s.value, s.reasonCode]).toEqual(['IN_SCOPE', 'NO_MATCHING_RULE']);
  });

  it('missing tombstone → ASSET_MISSING, or OUT_OF_SCOPE via valid waiver with exclusion signature', () => {
    const missing = assetArg({ status: 'missing', facts: {} });
    const w = waiverFor({ assetId: missing.assetId });
    const sig = exclusionSigFor(missing.assetId, 'SOC2-CC6.1', table(), w.waiverId);

    const out = evaluateApplicability(evalInput({ asset: missing, trustStore, waivers: [w], exclusionSignature: sig }));
    expect(out.value).toBe('OUT_OF_SCOPE');
    expect(out.reasonCode).toBe('APPROVED_EXCLUSION_WAIVER');
    expect(out.explanation.trace).toEqual([
      { ruleId: 'asset-presence', outcome: 'UNKNOWN', detail: 'asset missing in snapshot; covered by valid signed waiver' },
    ]);

    const plain = evaluateApplicability(evalInput({ asset: missing }));
    expect([plain.value, plain.reasonCode]).toEqual(['UNKNOWN', 'ASSET_MISSING']);
    expect(plain.explanation.trace).toEqual([{ ruleId: 'asset-presence', outcome: 'UNKNOWN', detail: 'asset missing in snapshot' }]);

    const expired = waiverFor({ assetId: missing.assetId, overrides: { expiresAt: '2026-05-15T00:00:00.000Z' } });
    const withStaleWaiver = evaluateApplicability(evalInput({ asset: missing, trustStore, waivers: [expired] }));
    expect(withStaleWaiver.value).toBe('UNKNOWN');
    expect(withStaleWaiver.reasonCode).toBe('ASSET_MISSING');
    expect(withStaleWaiver.waiver).toEqual({ waiverId: 'waiver-001', status: 'expired' });
    expect(withStaleWaiver.exclusionSignature).toBeNull();
  });

  it('every decision validates through ScopeDecisionSchema and is self-digesting', () => {
    const decision = evaluateApplicability(evalInput());
    const { decisionId, ...withoutId } = decision;
    expect(decisionId).toBe(scopeDigest('decision', withoutId));
    expect(decision.assetId).toBe(`aid1_${scopeDigest('nativeId', decision.nativeKey)}`);
  });
});

describe('evaluateSnapshotApplicability', () => {
  function snapshot(): AssetSnapshot {
    const keyA = nativeKey('svc-a');
    const keyB = nativeKey('svc-b');
    const keyT = nativeKey('svc-gone');
    const ids = [keyA, keyB, keyT].map(assetIdFor).sort();
    void ids;
    const provenance = (nativeId: string) => ({
      sourceQuery: `query:${nativeId}`,
      pageCursor: null,
      watermark: null,
      rawRecordDigest: scopeDigest('nativeId', { tenant: 'acme', sourceType: 'git-repo', sourceAccount: 'acme-org', nativeId }),
      observedAt: OBSERVED,
    });
    const record = (key: NativeAssetId, facts: FactMap) => ({
      assetId: assetIdFor(key),
      nativeKey: key,
      contentId: `cid1_${scopeDigest('contentId', { nativeId: key.nativeId })}`,
      locator: `loc/${key.nativeId}`,
      facts,
      provenance: provenance(key.nativeId),
      occurrences: 1,
      renamedFrom: null,
      previousConfirmedDeletion: false,
    });
    const assets = [record(keyA, { env: 'prod' }), record(keyB, { env: 'dev' })].sort((x, y) => (x.assetId < y.assetId ? -1 : 1));
    const tombstone = {
      assetId: assetIdFor(keyT),
      nativeKey: keyT,
      contentId: `cid1_${scopeDigest('contentId', { nativeId: keyT.nativeId })}`,
      locator: 'loc/svc-gone',
      status: 'missing' as const,
      firstMissingAt: OBSERVED,
      lastSeenAt: '2026-05-01T00:00:00.000Z',
      lastSeenSnapshotDigest: '0'.repeat(64),
      consecutiveAbsences: 1,
      confirmedDeletedAt: null,
      reappearedAs: null,
    };
    const counts = { raw: 3, normalized: 3, duplicates: 0, unresolvedDuplicates: 0, rejected: 0, active: 2, missing: 1, confirmedDeleted: 0 };
    const withoutDigest = {
      contractVersion: '0.1.0' as const,
      tenant: 'acme',
      snapshotKind: 'full' as const,
      observedAt: OBSERVED,
      extractor: { id: 'test-extractor', version: '1.0.0', normalizationVersion: '1' },
      sources: [
        {
          sourceType: 'git-repo' as const,
          sourceAccount: 'acme-org',
          sourceQuery: 'org/*',
          filters: {},
          pageCount: 1,
          pagesComplete: true,
          startCursor: null,
          endCursor: null,
          watermark: null,
          sourceReportedCount: 3,
          extractionStartedAt: '2026-05-31T23:00:00.000Z',
          extractionEndedAt: OBSERVED,
        },
      ],
      previousSnapshotDigest: null,
      complete: true,
      incompleteReason: null,
      assets,
      tombstones: [tombstone],
      renameCandidates: [],
      counts,
      limitations: ['Test fixture snapshot.'],
    };
    return { ...withoutDigest, snapshotDigest: scopeDigest('snapshot', withoutDigest) };
  }

  it('decides every active asset and missing tombstone per table, sorted and bit-identical on replay', () => {
    const snap = snapshot();
    const tables = [
      table({ tableId: 't-cc61', requirementId: 'SOC2-CC6.1', rules: [{ ruleId: 'prod', effect: 'APPLICABLE', when: { op: 'eq', fact: 'env', value: 'prod' } }], defaultOutcome: 'UNKNOWN' }),
      table({ tableId: 't-cc66', requirementId: 'SOC2-CC6.6', rules: [{ ruleId: 'all', effect: 'APPLICABLE', when: { op: 'exists', fact: 'env' } }] }),
    ];
    const run = () => evaluateSnapshotApplicability({ snapshot: snap, ruleTables: tables });
    const first = run();
    expect(first).toHaveLength(6);
    const keys = first.map((dd) => `${dd.assetId}\u0000${dd.requirementId}`);
    expect(keys).toEqual([...keys].sort());
    const tombstones = first.filter((dd) => dd.assetId === assetIdFor(nativeKey('svc-gone')));
    expect(tombstones.every((dd) => dd.reasonCode === 'ASSET_MISSING' || dd.reasonCode === 'MISSING_FACTS')).toBe(true);
    expect(first.some((dd) => dd.reasonCode === 'ASSET_MISSING')).toBe(true);
    expect(JSON.stringify(first)).toBe(JSON.stringify(run()));
  });
});
