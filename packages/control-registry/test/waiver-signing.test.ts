import { describe, expect, it } from 'vitest';
import { scopeDigest, type SignedWaiver } from '@arx-sec/ir';
import {
  MAX_FUTURE_SKEW_MS,
  computeKeyId,
  generateScopeKeyPair,
  signExclusion,
  signHumanConfirmation,
  signRuleTable,
  signWaiver,
  verifyExclusionSignature,
  verifyHumanConfirmation,
  verifyRuleTable,
  verifyWaiver,
  type HumanConfirmationPayload,
  type ExclusionPayload,
  type RuleTable,
  type ScopeTrustStore,
} from '../src/applicability/index.js';

const NOW = '2026-06-01T00:00:00.000Z';
const ASSET_ID = `aid1_${'a'.repeat(64)}`;
const REQUIREMENT = 'SOC2-CC6.1';
const TABLE_DIGEST = 'b'.repeat(64);

function entryFor(pem: string, keyId: string, roles: ScopeTrustStore['keys'][number]['roles'], revokedAt?: string | null) {
  return { keyId, publicKeyPem: pem, roles, ...(revokedAt !== undefined ? { revokedAt } : {}) };
}

function storeWith(...entries: ScopeTrustStore['keys']): ScopeTrustStore {
  return { keys: entries };
}

function unsignedWaiver(overrides: Partial<Omit<SignedWaiver, 'signature'>> = {}) {
  return {
    schemaVersion: 'arx.scope.waiver/1' as const,
    waiverId: 'waiver-001',
    profileId: 'acme-prod',
    assetIds: [ASSET_ID],
    requirementIds: [REQUIREMENT],
    ruleTableDigest: TABLE_DIGEST,
    owner: 'sec-eng',
    justification: 'Asset retired under change 4711; scoping team approved the exclusion.',
    issuedAt: '2026-05-01T00:00:00.000Z',
    expiresAt: '2026-12-01T00:00:00.000Z',
    ...overrides,
  };
}

function exclusionPayload(): ExclusionPayload {
  return {
    assetId: ASSET_ID,
    requirementId: REQUIREMENT,
    ruleTableDigest: TABLE_DIGEST,
    snapshotDigest: 'c'.repeat(64),
    decidedAt: NOW,
    waiverId: 'waiver-001',
  };
}

function confirmationPayload(): HumanConfirmationPayload {
  return {
    assetId: ASSET_ID,
    requirementId: REQUIREMENT,
    ruleTableDigest: TABLE_DIGEST,
    snapshotDigest: 'c'.repeat(64),
    confirmedBy: 'human-reviewer-1',
    confirmedAt: NOW,
  };
}

function ruleTable(): RuleTable {
  return {
    schemaVersion: 'arx.scope.rule-table/1',
    tableId: 'soc2-cc61-table',
    version: '1.0.0',
    framework: 'SOC 2',
    requirementId: REQUIREMENT,
    defaultOutcome: 'IN_SCOPE',
    rules: [
      { ruleId: 'prod-apply', effect: 'APPLICABLE', when: { op: 'eq', fact: 'env', value: 'prod' } },
    ],
  };
}

describe('scope key generation', () => {
  it('derives keyId as sha256 of SPKI DER and generates distinct pairs', () => {
    const k1 = generateScopeKeyPair();
    const k2 = generateScopeKeyPair();
    expect(k1.publicKeyPem).toContain('BEGIN PUBLIC KEY');
    expect(k1.privateKeyPem).toContain('BEGIN PRIVATE KEY');
    expect(k1.keyId).toBe(computeKeyId(k1.publicKeyPem));
    expect(k2.keyId).toBe(computeKeyId(k2.publicKeyPem));
    expect(k1.keyId).not.toBe(k2.keyId);
  });
});

describe('waiver signing', () => {
  const keys = generateScopeKeyPair();

  it('signs and verifies a valid waiver', () => {
    const store = storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver']));
    const signed = signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: NOW });
    expect(signed.signature.algorithm).toBe('ed25519');
    expect(signed.signature.action).toBe('arx.scope.waiver.v1');
    expect(signed.signature.keyId).toBe(keys.keyId);
    expect(verifyWaiver(signed, store, { now: NOW, expectedRuleTableDigest: TABLE_DIGEST, expectedAssetId: ASSET_ID, expectedRequirementId: REQUIREMENT }).status).toBe('valid');
  });

  it('reports unsigned for a missing waiver', () => {
    const store = storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver']));
    expect(verifyWaiver(null, store, { now: NOW }).status).toBe('unsigned');
  });

  it('detects tampered payloads', () => {
    const store = storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver']));
    const signed = signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: NOW });
    const tampered = { ...signed, owner: 'mallory' };
    expect(verifyWaiver(tampered, store, { now: NOW }).status).toBe('invalid');
    expect(verifyWaiver({ ...signed, assetIds: [`aid1_${'f'.repeat(64)}`] }, store, { now: NOW }).status).toBe('invalid');
  });

  it('rejects expired, revoked, and not-yet-issued waivers distinctly', () => {
    const store = storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver']));
    const expired = signWaiver(unsignedWaiver({ expiresAt: '2026-06-01T00:00:00.000Z' }), keys.privateKeyPem, { signedAt: '2026-01-01T00:00:00.000Z' });
    expect(verifyWaiver(expired, store, { now: NOW }).status).toBe('expired');
    expect(verifyWaiver(expired, store, { now: '2026-05-01T00:00:00.000Z' }).status).toBe('valid');

    const revokedStore = storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver'], '2026-05-15T00:00:00.000Z'));
    const fresh = signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: NOW });
    expect(verifyWaiver(fresh, revokedStore, { now: NOW }).status).toBe('revoked');

    const future = signWaiver(unsignedWaiver({ issuedAt: '2026-07-01T00:00:00.000Z' }), keys.privateKeyPem, { signedAt: '2026-07-01T00:00:00.000Z' });
    expect(verifyWaiver(future, store, { now: NOW }).status).toBe('invalid');
  });

  it('rejects future-skewed signatures beyond the 5 minute window', () => {
    const store = storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver']));
    const skewed = new Date(Date.parse(NOW) + MAX_FUTURE_SKEW_MS + 1000).toISOString();
    const waiver = signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: skewed });
    expect(verifyWaiver(waiver, store, { now: NOW }).status).toBe('invalid');
    const withinSkew = new Date(Date.parse(NOW) + MAX_FUTURE_SKEW_MS - 1000).toISOString();
    expect(verifyWaiver(signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: withinSkew }), store, { now: NOW }).status).toBe('valid');
  });

  it('rejects TTL > 366 days and expiresAt <= issuedAt at sign time', () => {
    expect(() => signWaiver(unsignedWaiver({ expiresAt: '2027-06-02T00:00:00.000Z' }), keys.privateKeyPem, { signedAt: NOW })).toThrow();
    expect(() => signWaiver(unsignedWaiver({ expiresAt: '2026-05-01T00:00:00.000Z' }), keys.privateKeyPem, { signedAt: NOW })).toThrow();
  });

  it('flags ruleTableDigest and expectation mismatches as invalid', () => {
    const store = storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver']));
    const signed = signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: NOW });
    expect(verifyWaiver(signed, store, { now: NOW, expectedRuleTableDigest: 'd'.repeat(64) }).status).toBe('invalid');
    expect(verifyWaiver(signed, store, { now: NOW, expectedAssetId: `aid1_${'e'.repeat(64)}` }).status).toBe('invalid');
    expect(verifyWaiver(signed, store, { now: NOW, expectedRequirementId: 'OTHER-1' }).status).toBe('invalid');
  });

  it('rejects unknown keyIds, missing roles, and bad signature encodings', () => {
    const other = generateScopeKeyPair();
    expect(verifyWaiver(signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: NOW }), storeWith(entryFor(other.publicKeyPem, other.keyId, ['approver'])), { now: NOW }).status).toBe('invalid');
    const noRole = storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['reviewer']));
    expect(verifyWaiver(signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: NOW }), noRole, { now: NOW }).status).toBe('invalid');

    const signed = signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: NOW });
    const shortSig = Buffer.alloc(32, 7).toString('base64');
    expect(verifyWaiver({ ...signed, signature: { ...signed.signature, signatureBase64: shortSig } }, storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver'])), { now: NOW }).status).toBe('invalid');
    expect(verifyWaiver({ ...signed, signature: { ...signed.signature, signatureBase64: 'not base64!' } }, storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver'])), { now: NOW }).status).toBe('invalid');
  });
});

describe('exclusion and human-confirmation signing', () => {
  const exclusionKeys = generateScopeKeyPair();
  const reviewerKeys = generateScopeKeyPair();

  it('signs and verifies exclusions against the trust store', () => {
    const store = storeWith(entryFor(exclusionKeys.publicKeyPem, exclusionKeys.keyId, ['exclusion-signer']));
    const payload = exclusionPayload();
    const sig = signExclusion(payload, exclusionKeys.privateKeyPem, { signedAt: NOW });
    expect(sig.action).toBe('arx.scope.exclusion.v1');
    expect(verifyExclusionSignature(payload, sig, store, { now: NOW })).toBe(true);
    expect(verifyExclusionSignature({ ...payload, waiverId: null }, sig, store, { now: NOW })).toBe(false);
    expect(verifyExclusionSignature(payload, sig, storeWith(), { now: NOW })).toBe(false);
    const revoked = storeWith(entryFor(exclusionKeys.publicKeyPem, exclusionKeys.keyId, ['exclusion-signer'], '2026-05-20T00:00:00.000Z'));
    expect(verifyExclusionSignature(payload, sig, revoked, { now: NOW })).toBe(false);
  });

  it('signs and verifies human confirmations with the reviewer role', () => {
    const store = storeWith(entryFor(reviewerKeys.publicKeyPem, reviewerKeys.keyId, ['reviewer']));
    const payload = confirmationPayload();
    const confirmation = signHumanConfirmation(payload, reviewerKeys.privateKeyPem, { signedAt: NOW });
    expect(confirmation.signature.action).toBe('arx.scope.human-confirmation.v1');
    expect(verifyHumanConfirmation(payload, confirmation, store, { now: NOW })).toBe(true);
    expect(verifyHumanConfirmation({ ...payload, confirmedBy: 'someone-else' }, confirmation, store, { now: NOW })).toBe(false);
    const noRole = storeWith(entryFor(reviewerKeys.publicKeyPem, reviewerKeys.keyId, ['approver']));
    expect(verifyHumanConfirmation(payload, confirmation, noRole, { now: NOW })).toBe(false);
  });

  it('rejects a future-dated confirmedAt beyond the skew window even when signedAt is in bounds', () => {
    const store = storeWith(entryFor(reviewerKeys.publicKeyPem, reviewerKeys.keyId, ['reviewer']));
    const oneYear = new Date(Date.parse(NOW) + 365 * 24 * 60 * 60 * 1000).toISOString();
    const farPayload = { ...confirmationPayload(), confirmedAt: oneYear };
    const farConfirmation = signHumanConfirmation(farPayload, reviewerKeys.privateKeyPem, { signedAt: NOW });
    expect(verifyHumanConfirmation(farPayload, farConfirmation, store, { now: NOW })).toBe(false);
    // within skew on both timestamps still verifies
    const within = new Date(Date.parse(NOW) + MAX_FUTURE_SKEW_MS - 1000).toISOString();
    const okPayload = { ...confirmationPayload(), confirmedAt: within };
    const ok = signHumanConfirmation(okPayload, reviewerKeys.privateKeyPem, { signedAt: within });
    expect(verifyHumanConfirmation(okPayload, ok, store, { now: NOW })).toBe(true);
  });
});

describe('rule table signing', () => {
  const author = generateScopeKeyPair();

  it('signs and verifies rule tables with digest binding', () => {
    const store = storeWith(entryFor(author.publicKeyPem, author.keyId, ['rule-author']));
    const table = ruleTable();
    const signed = signRuleTable(table, author.privateKeyPem, { signedAt: NOW });
    expect(signed.digest).toBe(scopeDigest('ruleTable', table));
    expect(signed.signature.action).toBe('arx.scope.rule-table.v1');
    expect(verifyRuleTable(signed, store, { now: NOW })).toBe(true);
    expect(verifyRuleTable({ ...signed, digest: '0'.repeat(64) }, store, { now: NOW })).toBe(false);
    expect(verifyRuleTable({ ...signed, table: { ...signed.table, version: '2.0.0' } }, store, { now: NOW })).toBe(false);
    expect(verifyRuleTable(signed, storeWith(), { now: NOW })).toBe(false);
  });
});

describe('cross-domain replay rejection', () => {
  const keys = generateScopeKeyPair();
  const store = storeWith(entryFor(keys.publicKeyPem, keys.keyId, ['approver', 'reviewer', 'exclusion-signer', 'rule-author']));

  it('a waiver signature cannot be replayed as an exclusion or confirmation', () => {
    const waiver = signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: NOW });
    const base = { algorithm: 'ed25519' as const, keyId: keys.keyId, signedAt: NOW };
    const asExclusion = { ...base, action: 'arx.scope.exclusion.v1' as const, signatureBase64: waiver.signature.signatureBase64 };
    expect(verifyExclusionSignature(exclusionPayload(), asExclusion, store, { now: NOW })).toBe(false);
    const confirmation = signHumanConfirmation(confirmationPayload(), keys.privateKeyPem, { signedAt: NOW });
    const replayed = { ...confirmation, signature: { ...confirmation.signature, signatureBase64: waiver.signature.signatureBase64 } };
    expect(verifyHumanConfirmation(confirmationPayload(), replayed, store, { now: NOW })).toBe(false);
    const signedTable = signRuleTable(ruleTable(), keys.privateKeyPem, { signedAt: NOW });
    const tableReplay = { ...signedTable, signature: { ...signedTable.signature, signatureBase64: waiver.signature.signatureBase64 } };
    expect(verifyRuleTable(tableReplay, store, { now: NOW })).toBe(false);
  });

  it('a waiver signed record cannot masquerade with another action literal', () => {
    const waiver = signWaiver(unsignedWaiver(), keys.privateKeyPem, { signedAt: NOW });
    expect(verifyWaiver({ ...waiver, signature: { ...waiver.signature, action: 'arx.scope.exclusion.v1' } }, store, { now: NOW }).status).toBe('invalid');
  });
});
