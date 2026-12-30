#!/usr/bin/env node
/**
 * Deterministic generator for the Sprint 4 applicability corpus (2,000 cases).
 *
 * Every fixture is derived from fixed inputs, deterministic Ed25519 PKCS#8 seeds, and a
 * fixed observedAt clock. No wall-clock time, randomness, or environment state is read, so
 * re-running this script produces byte-identical manifest.json and cases/corpus-2000.json.
 *
 * Usage: node benchmarks/applicability-corpus/generate-corpus.mjs [--out-dir <dir>]
 */
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  SCOPE_DOMAINS,
  SignedWaiverSchema,
  canonicalJson,
  scopeDigest,
  sha256Hex,
} from '../../packages/ir/dist/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SEED = 'arx-s4-corpus-v1';
const OBSERVED_AT = '2026-06-15T12:00:00.000Z';
const TABLE_FROM = '2026-01-01T00:00:00.000Z';
const TABLE_UNTIL = '2027-01-01T00:00:00.000Z';
const SYNTHETIC_KEY_OWNER = 'benchmark-synthetic-key-do-not-use-in-prod';
const KEY_ROLES = ['reviewer', 'approver', 'rule-author', 'exclusion-signer'];
const VALID_WAIVER_ISSUED = '2026-05-01T00:00:00.000Z';
const VALID_WAIVER_EXPIRES = '2026-12-01T00:00:00.000Z';
const DAY_MS = 24 * 60 * 60 * 1000;
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const MAX_WAIVER_TTL_MS = 366 * DAY_MS;

const EXPECTED_CATEGORIES = {
  'in-scope-direct': 200,
  'default-fallback': 200,
  'missing-facts': 250,
  'fact-conflict': 150,
  'rule-conflict': 200,
  'effective-dates': 200,
  'missing-assets': 150,
  'signed-exclusions': 250,
  'unconfirmed-and-unsigned-exclusions': 200,
  'adversarial-waivers': 200,
};

const FRAMEWORKS = [
  { framework: 'SOC2', requirements: ['CC6.1', 'CC6.2', 'CC7.2', 'CC8.1', 'A1.2'] },
  { framework: 'ISO27001', requirements: ['A.5.1', 'A.8.1', 'A.8.2', 'A.12.4'] },
  { framework: 'HIPAA', requirements: ['164.312(a)(1)', '164.312(b)', '164.308(a)(1)'] },
  { framework: 'PCI-DSS', requirements: ['Req-1.2.1', 'Req-3.4.1', 'Req-6.3.1'] },
  { framework: 'NIST-800-53', requirements: ['AC-2', 'AU-2', 'SC-7', 'CM-6'] },
  { framework: 'EU-AI-ACT', requirements: ['Art-9', 'Art-10', 'Art-14'] },
];

function addMs(iso, ms) {
  return new Date(Date.parse(iso) + ms).toISOString();
}

function deriveKey(label) {
  const seed32 = createHash('sha256').update(`arx-corpus-key-seed:${label}`, 'utf8').digest();
  const privateKey = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed32]),
    format: 'der',
    type: 'pkcs8',
  });
  const publicKey = createPublicKey(privateKey);
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  return {
    label,
    privateKey,
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    keyId: sha256Hex(spkiDer),
  };
}

const KEY_SPECS = [
  { label: 'approver-a', revokedAt: null },
  { label: 'approver-b', revokedAt: null },
  { label: 'exclusion-signer-a', revokedAt: null },
  { label: 'revoked-2026-03', revokedAt: '2026-03-01T00:00:00.000Z' },
  { label: 'revoked-at-observed', revokedAt: OBSERVED_AT },
];

const TRUST_KEYS = KEY_SPECS.map((spec) => {
  const key = deriveKey(spec.label);
  return { ...key, revokedAt: spec.revokedAt };
});
const KEY_BY_LABEL = Object.fromEntries(TRUST_KEYS.map((key) => [key.label, key]));
const ACTIVE_KEYS = TRUST_KEYS.filter((key) => key.revokedAt === null);
const UNTRUSTED_KEY = deriveKey('untrusted-outside-trust-store');

const TRUST_STORE = {
  keys: TRUST_KEYS.map((key) => ({
    keyId: key.keyId,
    publicKeyPem: key.publicKeyPem,
    roles: [...KEY_ROLES],
    revokedAt: key.revokedAt,
    owner: SYNTHETIC_KEY_OWNER,
  })),
};

function signDomain(domain, payload, signer, signedAt) {
  const bytes = Buffer.from(`${SCOPE_DOMAINS[domain]}\n${canonicalJson(payload)}`, 'utf8');
  return {
    algorithm: 'ed25519',
    keyId: signer.keyId,
    signatureBase64: cryptoSign(null, bytes, signer.privateKey).toString('base64'),
    signedAt,
    action: SCOPE_DOMAINS[domain],
  };
}

function signWaiver(unsigned, signer, signedAt) {
  return {
    ...unsigned,
    signature: signDomain('waiver', unsigned, signer, signedAt),
  };
}

function makeValidWaiver(ctx, signer, waiverId, options = {}) {
  const issuedAt = options.issuedAt ?? VALID_WAIVER_ISSUED;
  const expiresAt = options.expiresAt ?? VALID_WAIVER_EXPIRES;
  const unsigned = {
    schemaVersion: 'arx.scope.waiver/1',
    waiverId,
    profileId: 'corpus-profile',
    assetIds: [ctx.assetId],
    requirementIds: [ctx.ruleTable.requirementId],
    ruleTableDigest: options.ruleTableDigest ?? ctx.ruleTableDigest,
    owner: 'benchmark-compliance-owner',
    justification: 'Synthetic benchmark fixture exclusion waiver approved for corpus coverage.',
    issuedAt,
    expiresAt,
  };
  return signWaiver(unsigned, signer, options.signedAt ?? issuedAt);
}

function makeExclusionSignature(ctx, { signerKey: signer, waiverId, decidedAt = ctx.observedAt, signedAt = ctx.observedAt, payloadOverride = null }) {
  const payload = payloadOverride ?? {
    assetId: ctx.assetId,
    requirementId: ctx.ruleTable.requirementId,
    ruleTableDigest: ctx.ruleTableDigest,
    snapshotDigest: ctx.snapshotDigest,
    decidedAt,
    waiverId,
  };
  return signDomain('exclusion', payload, signer, signedAt);
}

function makeHumanConfirmation(ctx, signer, variant) {
  const confirmedBy = `corpus-reviewer-${variant % 7}`;
  const confirmedAt = addMs(ctx.observedAt, -3600000 - (variant % 5) * 60000);
  const payload = {
    assetId: ctx.assetId,
    requirementId: ctx.ruleTable.requirementId,
    ruleTableDigest: ctx.ruleTableDigest,
    snapshotDigest: ctx.snapshotDigest,
    confirmedBy,
    confirmedAt,
  };
  return {
    payload,
    signature: signDomain(
      'humanConfirmation',
      payload,
      signer,
      addMs(confirmedAt, 60000),
    ),
  };
}

function tamperBase64(value) {
  return (value[0] === 'A' ? 'B' : 'A') + value.slice(1);
}

function factsFor(i) {
  return {
    environment: ['production', 'staging', 'dr'][i % 3],
    jurisdiction: ['US', 'EU', 'UK', 'APAC'][i % 4],
    dataClass: ['pii', 'phi', 'pci', 'confidential', 'public'][i % 5],
    assetRole: ['api-gateway', 'db-primary', 'mcp-server', 'agent-runner'][i % 4],
    dataVolume: 100 + ((i * 37) % 900),
    retentionDays: 7 + ((i * 13) % 90),
    riskScore: 1 + ((i * 7) % 100),
    hasEncryption: i % 2 === 0,
    ownerTeam: `team-${i % 12}`,
    waiverScope: null,
  };
}

function omitKey(facts, key) {
  const copy = { ...facts };
  delete copy[key];
  return copy;
}

let assetSeq = 0;
function newAsset({ facts, status = 'active', conflictingFacts = [] }) {
  assetSeq += 1;
  const sourceTypes = ['git-repo', 'mcp-server', 'database', 'iac', 'external-tool', 'skill-dir', 'validator', 'openapi'];
  const sourceType = sourceTypes[(assetSeq - 1) % sourceTypes.length];
  const nativeKey = {
    tenant: 'acme',
    sourceType,
    sourceAccount: assetSeq % 2 === 0 ? 'gh-acme' : 'aws-acme',
    nativeId: `org/${sourceType}-${String(assetSeq).padStart(4, '0')}`,
  };
  return {
    assetId: `aid1_${scopeDigest('nativeId', nativeKey)}`,
    nativeKey,
    facts,
    status,
    conflictingFacts,
  };
}

let tableSeq = 0;
function makeTable({ defaultOutcome = 'IN_SCOPE', effectiveFrom = TABLE_FROM, effectiveUntil = TABLE_UNTIL, rules }) {
  const index = tableSeq;
  tableSeq += 1;
  const fw = FRAMEWORKS[index % FRAMEWORKS.length];
  const requirementId = fw.requirements[index % fw.requirements.length];
  return {
    schemaVersion: 'arx.scope.rule-table/1',
    tableId: `corpus-tbl-${String(index).padStart(4, '0')}`,
    version: '1.0.0',
    framework: fw.framework,
    requirementId,
    defaultOutcome,
    effectiveFrom,
    effectiveUntil,
    rules,
  };
}

function rule(ruleId, effect, when, { requiresHumanConfirmation = false, effectiveFrom, effectiveUntil } = {}) {
  const out = { ruleId, effect, requiresHumanConfirmation, when };
  if (effectiveFrom !== undefined) out.effectiveFrom = effectiveFrom;
  if (effectiveUntil !== undefined) out.effectiveUntil = effectiveUntil;
  return out;
}

const ALLOWED_PREDICATE_OPS = new Set([
  'and', 'or', 'not', 'exists', 'eq', 'neq', 'in', 'notIn', 'prefix', 'lt', 'lte', 'gt', 'gte',
]);

function assertPredicate(expr, at) {
  if (!expr || typeof expr !== 'object' || Array.isArray(expr)) throw new Error(`${at}: predicate must be an object`);
  if (!ALLOWED_PREDICATE_OPS.has(expr.op)) throw new Error(`${at}: unsupported predicate op "${String(expr.op)}"`);
  switch (expr.op) {
    case 'and':
    case 'or':
      if (!Array.isArray(expr.args) || expr.args.length === 0) throw new Error(`${at}: ${expr.op} requires non-empty args`);
      expr.args.forEach((arg, i) => assertPredicate(arg, `${at}.args[${i}]`));
      break;
    case 'not':
      assertPredicate(expr.arg, `${at}.arg`);
      break;
    case 'exists':
      if (typeof expr.fact !== 'string' || expr.fact.length === 0) throw new Error(`${at}: exists requires fact`);
      break;
    case 'eq':
    case 'neq':
    case 'prefix':
    case 'lt':
    case 'lte':
    case 'gt':
    case 'gte':
      if (typeof expr.fact !== 'string' || expr.fact.length === 0) throw new Error(`${at}: ${expr.op} requires fact`);
      if (!('value' in expr)) throw new Error(`${at}: ${expr.op} requires value`);
      break;
    case 'in':
    case 'notIn':
      if (typeof expr.fact !== 'string' || expr.fact.length === 0) throw new Error(`${at}: ${expr.op} requires fact`);
      if (!Array.isArray(expr.values)) throw new Error(`${at}: ${expr.op} requires values array`);
      break;
  }
}

function inScopePredicateFor(variant, facts) {
  switch (variant % 16) {
    case 0:
      return { op: 'eq', fact: 'environment', value: facts.environment };
    case 1:
      return { op: 'in', fact: 'jurisdiction', values: ['US', 'EU', 'UK', 'APAC'] };
    case 2:
      return {
        op: 'and',
        args: [
          { op: 'eq', fact: 'environment', value: facts.environment },
          { op: 'in', fact: 'dataClass', values: [facts.dataClass, 'pii', 'phi', 'pci', 'confidential', 'public'] },
        ],
      };
    case 3:
      return {
        op: 'or',
        args: [
          { op: 'eq', fact: 'environment', value: 'nonprod-never' },
          { op: 'eq', fact: 'jurisdiction', value: facts.jurisdiction },
        ],
      };
    case 4:
      return { op: 'not', arg: { op: 'eq', fact: 'environment', value: 'never-env' } };
    case 5:
      return { op: 'exists', fact: 'dataClass' };
    case 6:
      return { op: 'neq', fact: 'dataClass', value: 'never-class' };
    case 7:
      return { op: 'notIn', fact: 'assetRole', values: ['retired-role', 'unknown-role'] };
    case 8:
      return { op: 'prefix', fact: 'ownerTeam', value: 'team-' };
    case 9:
      return { op: 'lt', fact: 'dataVolume', value: facts.dataVolume + 100 };
    case 10:
      return { op: 'lte', fact: 'dataVolume', value: facts.dataVolume };
    case 11:
      return { op: 'gt', fact: 'retentionDays', value: 0 };
    case 12:
      return { op: 'gte', fact: 'riskScore', value: facts.riskScore };
    case 13:
      return { op: 'neq', fact: 'waiverScope', value: 'external' };
    case 14:
      return { op: 'eq', fact: 'waiverScope', value: null };
    default:
      return {
        op: 'and',
        args: [
          {
            op: 'or',
            args: [
              { op: 'eq', fact: 'environment', value: facts.environment },
              { op: 'exists', fact: 'dataClass' },
            ],
          },
          { op: 'not', arg: { op: 'eq', fact: 'jurisdiction', value: 'never-jur' } },
        ],
      };
  }
}

const cases = [];
let caseSeq = 0;

function addCase({ category, asset, ruleTable, underdetermined, expected, observedAt = OBSERVED_AT, extras }) {
  caseSeq += 1;
  const caseId = `case-${String(caseSeq).padStart(4, '0')}`;
  const derivedAssetId = `aid1_${scopeDigest('nativeId', asset.nativeKey)}`;
  if (asset.assetId !== derivedAssetId) {
    throw new Error(`${caseId}: assetId does not match aid1_<scopeDigest(nativeId, nativeKey)>`);
  }
  if (!['IN_SCOPE', 'UNKNOWN'].includes(ruleTable.defaultOutcome)) {
    throw new Error(`${caseId}: rule table defaultOutcome must be IN_SCOPE or UNKNOWN`);
  }
  if (!Array.isArray(ruleTable.rules) || ruleTable.rules.length === 0) {
    throw new Error(`${caseId}: rule table must contain at least one rule`);
  }
  ruleTable.rules.forEach((r, i) => {
    if (!['APPLICABLE', 'NOT_APPLICABLE'].includes(r.effect)) {
      throw new Error(`${caseId}: rule[${i}] has invalid effect`);
    }
    assertPredicate(r.when, `${caseId}.rule[${i}].when`);
  });

  const snapshotDigest = scopeDigest('snapshot', { assetId: asset.assetId, caseId, observedAt });
  const ruleTableDigest = scopeDigest('ruleTable', ruleTable);
  const ctx = {
    caseId,
    asset,
    assetId: asset.assetId,
    ruleTable,
    ruleTableDigest,
    snapshotDigest,
    observedAt,
  };
  const extra = extras ? extras(ctx) : {};
  const waivers = extra.waivers ?? [];
  for (const waiver of waivers) {
    const parsed = SignedWaiverSchema.safeParse(waiver);
    if (!parsed.success) {
      throw new Error(`${caseId}: generated waiver failed SignedWaiverSchema: ${parsed.error.issues[0]?.message}`);
    }
  }
  cases.push({
    caseId,
    category,
    underdetermined: Boolean(underdetermined),
    input: {
      asset,
      ruleTable,
      snapshotDigest,
      observedAt,
      waivers,
      exclusionSignature: extra.exclusionSignature ?? null,
      humanConfirmation: extra.humanConfirmation ?? null,
    },
    expected,
  });
}

function buildCorpus() {
  // 1. in-scope-direct (200): every predicate operator and explicit null facts.
  for (let i = 0; i < 200; i += 1) {
    const facts = factsFor(i);
    const asset = newAsset({ facts });
    const ruleTable = makeTable({
      defaultOutcome: 'IN_SCOPE',
      rules: [rule(`r-in-${i}`, 'APPLICABLE', inScopePredicateFor(i, facts))],
    });
    addCase({
      category: 'in-scope-direct',
      asset,
      ruleTable,
      underdetermined: false,
      expected: { value: 'IN_SCOPE', reasonCode: 'MATCHED_APPLICABLE' },
    });
  }

  // 2. default-fallback (200): 100 default IN_SCOPE + 100 default UNKNOWN.
  for (let i = 0; i < 200; i += 1) {
    const defaultOutcome = i < 100 ? 'IN_SCOPE' : 'UNKNOWN';
    const facts = { ...factsFor(i), environment: 'staging' };
    const asset = newAsset({ facts });
    const ruleTable = makeTable({
      defaultOutcome,
      rules: [
        rule(`r-nomatch-${i}`, 'APPLICABLE', { op: 'eq', fact: 'environment', value: 'production' }),
      ],
    });
    addCase({
      category: 'default-fallback',
      asset,
      ruleTable,
      underdetermined: defaultOutcome === 'UNKNOWN',
      expected: { value: defaultOutcome, reasonCode: 'NO_MATCHING_RULE' },
    });
  }

  // 3. missing-facts (250): Kleene strong 3-valued underdetermination.
  const missingVariant = (i, base) => {
    switch (i % 10) {
      case 0:
        return { facts: omitKey(base, 'dataClass'), when: { op: 'eq', fact: 'dataClass', value: 'pii' } };
      case 1:
        return { facts: omitKey(base, 'jurisdiction'), when: { op: 'in', fact: 'jurisdiction', values: ['US', 'EU'] } };
      case 2:
        return { facts: omitKey(base, 'environment'), when: { op: 'eq', fact: 'environment', value: 'production' } };
      case 3:
        return {
          facts: { ...omitKey(base, 'dataClass'), environment: 'production' },
          when: {
            op: 'and',
            args: [
              { op: 'eq', fact: 'environment', value: 'production' },
              { op: 'in', fact: 'dataClass', values: ['pii', 'phi'] },
            ],
          },
        };
      case 4:
        return {
          facts: { ...omitKey(base, 'jurisdiction'), environment: 'staging' },
          when: {
            op: 'or',
            args: [
              { op: 'eq', fact: 'environment', value: 'production' },
              { op: 'eq', fact: 'jurisdiction', value: 'EU' },
            ],
          },
        };
      case 5:
        return {
          facts: omitKey(base, 'dataClass'),
          when: { op: 'not', arg: { op: 'eq', fact: 'dataClass', value: 'public' } },
        };
      case 6:
        return {
          facts: { ...omitKey(base, 'dataClass'), environment: 'production' },
          when: {
            op: 'and',
            args: [
              {
                op: 'or',
                args: [
                  { op: 'eq', fact: 'environment', value: 'production' },
                  { op: 'exists', fact: 'dataClass' },
                ],
              },
              { op: 'not', arg: { op: 'eq', fact: 'dataClass', value: 'public' } },
            ],
          },
        };
      case 7:
        return {
          facts: { ...omitKey(base, 'jurisdiction'), dataClass: 'public' },
          when: {
            op: 'or',
            args: [
              {
                op: 'and',
                args: [
                  { op: 'eq', fact: 'dataClass', value: 'pii' },
                  { op: 'eq', fact: 'jurisdiction', value: 'EU' },
                ],
              },
              { op: 'eq', fact: 'jurisdiction', value: 'US' },
            ],
          },
        };
      case 8:
        return {
          facts: { ...omitKey(base, 'dataClass'), environment: 'production' },
          when: {
            op: 'not',
            arg: {
              op: 'and',
              args: [
                { op: 'eq', fact: 'environment', value: 'production' },
                { op: 'eq', fact: 'dataClass', value: 'pii' },
              ],
            },
          },
        };
      default:
        return {
          facts: omitKey(base, 'assetRole'),
          when: { op: 'prefix', fact: 'assetRole', value: 'api-' },
        };
    }
  };
  for (let i = 0; i < 250; i += 1) {
    const { facts, when } = missingVariant(i, factsFor(i));
    const asset = newAsset({ facts });
    const ruleTable = makeTable({
      defaultOutcome: 'IN_SCOPE',
      rules: [
        rule(`r-mf-${i}`, 'APPLICABLE', when),
        ...(i % 10 === 9
          ? [rule(`r-mf-false-${i}`, 'APPLICABLE', { op: 'eq', fact: 'environment', value: 'never-env' })]
          : []),
      ],
    });
    addCase({
      category: 'missing-facts',
      asset,
      ruleTable,
      underdetermined: true,
      expected: { value: 'UNKNOWN', reasonCode: 'MISSING_FACTS' },
    });
  }

  // 4. fact-conflict (150): same-tier conflicting facts referenced by active rules.
  const conflictSpecs = [
    { fact: 'dataClass', value: 'pii', when: { op: 'in', fact: 'dataClass', values: ['pii', 'phi', 'pci'] } },
    { fact: 'jurisdiction', value: 'US', when: { op: 'in', fact: 'jurisdiction', values: ['US', 'EU'] } },
    { fact: 'environment', value: 'production', when: { op: 'eq', fact: 'environment', value: 'production' } },
    { fact: 'assetRole', value: 'api-gateway', when: { op: 'neq', fact: 'assetRole', value: 'retired-role' } },
    { fact: 'riskScore', value: 80, when: { op: 'gte', fact: 'riskScore', value: 50 } },
  ];
  for (let i = 0; i < 150; i += 1) {
    const spec = conflictSpecs[i % conflictSpecs.length];
    const facts = { ...factsFor(i), [spec.fact]: spec.value };
    const asset = newAsset({ facts, conflictingFacts: [spec.fact] });
    const ruleTable = makeTable({
      defaultOutcome: 'IN_SCOPE',
      rules: [rule(`r-fc-${i}`, 'APPLICABLE', spec.when)],
    });
    addCase({
      category: 'fact-conflict',
      asset,
      ruleTable,
      underdetermined: true,
      expected: { value: 'UNKNOWN', reasonCode: 'FACT_CONFLICT' },
    });
  }

  // 5. rule-conflict (200): APPLICABLE and NOT_APPLICABLE both evaluate TRUE.
  for (let i = 0; i < 200; i += 1) {
    const facts = factsFor(i);
    const trueWhens = [
      { op: 'eq', fact: 'environment', value: facts.environment },
      { op: 'in', fact: 'dataClass', values: [facts.dataClass, 'pii'] },
      { op: 'prefix', fact: 'ownerTeam', value: 'team-' },
      { op: 'gte', fact: 'riskScore', value: 0 },
      { op: 'exists', fact: 'jurisdiction' },
    ];
    const asset = newAsset({ facts });
    const ruleTable = makeTable({
      defaultOutcome: 'IN_SCOPE',
      rules: [
        rule(`r-rc-app-${i}`, 'APPLICABLE', trueWhens[i % trueWhens.length], { requiresHumanConfirmation: false }),
        rule(`r-rc-not-${i}`, 'NOT_APPLICABLE', trueWhens[(i + 1) % trueWhens.length], { requiresHumanConfirmation: false }),
      ],
    });
    addCase({
      category: 'rule-conflict',
      asset,
      ruleTable,
      underdetermined: true,
      expected: { value: 'UNKNOWN', reasonCode: 'CONFLICTING_RULES' },
    });
  }

  // 6. effective-dates (200): 100 table expired/not-yet-effective + 100 rule-level activation.
  for (let i = 0; i < 200; i += 1) {
    const facts = factsFor(i);
    const asset = newAsset({ facts });
    if (i < 100) {
      const expired = i < 50;
      const ruleTable = makeTable({
        defaultOutcome: 'IN_SCOPE',
        effectiveFrom: expired ? '2025-01-01T00:00:00.000Z' : '2027-01-01T00:00:00.000Z',
        effectiveUntil: expired ? '2026-01-01T00:00:00.000Z' : '2028-01-01T00:00:00.000Z',
        rules: [rule(`r-ed-table-${i}`, 'APPLICABLE', { op: 'eq', fact: 'environment', value: facts.environment })],
      });
      addCase({
        category: 'effective-dates',
        asset,
        ruleTable,
        underdetermined: true,
        expected: { value: 'UNKNOWN', reasonCode: 'TABLE_EXPIRED' },
      });
    } else {
      const j = i - 100;
      const matchWhen = j % 2 === 0
        ? { op: 'eq', fact: 'environment', value: facts.environment }
        : { op: 'in', fact: 'dataClass', values: [facts.dataClass, 'pii', 'phi'] };
      const ruleTable = makeTable({
        defaultOutcome: 'IN_SCOPE',
        rules: [
          rule(`r-ed-old-${i}`, 'NOT_APPLICABLE', matchWhen, {
            requiresHumanConfirmation: true,
            effectiveFrom: '2025-01-01T00:00:00.000Z',
            effectiveUntil: '2026-03-01T00:00:00.000Z',
          }),
          rule(`r-ed-future-${i}`, 'NOT_APPLICABLE', matchWhen, {
            requiresHumanConfirmation: true,
            effectiveFrom: '2026-09-01T00:00:00.000Z',
            effectiveUntil: '2027-06-01T00:00:00.000Z',
          }),
          rule(`r-ed-active-${i}`, 'APPLICABLE', matchWhen, {
            requiresHumanConfirmation: false,
            effectiveFrom: '2026-03-01T00:00:00.000Z',
            effectiveUntil: '2026-12-31T00:00:00.000Z',
          }),
        ],
      });
      addCase({
        category: 'effective-dates',
        asset,
        ruleTable,
        underdetermined: false,
        expected: { value: 'IN_SCOPE', reasonCode: 'MATCHED_APPLICABLE' },
      });
    }
  }

  // 7. missing-assets (150): 120 missing without waiver + 30 missing covered by valid waiver.
  for (let i = 0; i < 150; i += 1) {
    const facts = factsFor(i);
    const asset = newAsset({ facts, status: 'missing' });
    const ruleTable = makeTable({
      defaultOutcome: 'IN_SCOPE',
      rules: [rule(`r-ma-${i}`, 'APPLICABLE', { op: 'eq', fact: 'environment', value: facts.environment })],
    });
    if (i < 120) {
      addCase({
        category: 'missing-assets',
        asset,
        ruleTable,
        underdetermined: true,
        expected: { value: 'UNKNOWN', reasonCode: 'ASSET_MISSING' },
      });
    } else {
      const waiverKey = ACTIVE_KEYS[i % ACTIVE_KEYS.length];
      const exclusionKey = ACTIVE_KEYS[(i + 1) % ACTIVE_KEYS.length];
      addCase({
        category: 'missing-assets',
        asset,
        ruleTable,
        underdetermined: false,
        expected: { value: 'OUT_OF_SCOPE', reasonCode: 'APPROVED_EXCLUSION_WAIVER' },
        extras: (ctx) => {
          const waiver = makeValidWaiver(ctx, waiverKey, `wv-${ctx.caseId}`);
          const exclusionSignature = makeExclusionSignature(ctx, {
            signerKey: exclusionKey,
            waiverId: waiver.waiverId,
          });
          return { waivers: [waiver], exclusionSignature };
        },
      });
    }
  }

  // 8. signed-exclusions (250): 150 valid waiver exclusions + 100 human-confirmed NOT_APPLICABLE.
  for (let i = 0; i < 250; i += 1) {
    const facts = factsFor(i);
    const asset = newAsset({ facts });
    if (i < 150) {
      const ruleTable = makeTable({
        defaultOutcome: 'IN_SCOPE',
        rules: [rule(`r-se-w-${i}`, 'APPLICABLE', { op: 'eq', fact: 'environment', value: facts.environment })],
      });
      const waiverKey = ACTIVE_KEYS[i % ACTIVE_KEYS.length];
      const exclusionKey = ACTIVE_KEYS[(i + 1) % ACTIVE_KEYS.length];
      addCase({
        category: 'signed-exclusions',
        asset,
        ruleTable,
        underdetermined: false,
        expected: { value: 'OUT_OF_SCOPE', reasonCode: 'APPROVED_EXCLUSION_WAIVER' },
        extras: (ctx) => {
          const waiver = makeValidWaiver(ctx, waiverKey, `wv-${ctx.caseId}`);
          const exclusionSignature = makeExclusionSignature(ctx, {
            signerKey: exclusionKey,
            waiverId: waiver.waiverId,
          });
          return { waivers: [waiver], exclusionSignature };
        },
      });
    } else {
      const ruleTable = makeTable({
        defaultOutcome: 'IN_SCOPE',
        rules: [
          rule(
            `r-se-h-${i}`,
            'NOT_APPLICABLE',
            { op: 'in', fact: 'dataClass', values: [facts.dataClass, 'pii', 'phi'] },
            { requiresHumanConfirmation: true },
          ),
        ],
      });
      const humanKey = ACTIVE_KEYS[i % ACTIVE_KEYS.length];
      const exclusionKey = ACTIVE_KEYS[(i + 1) % ACTIVE_KEYS.length];
      addCase({
        category: 'signed-exclusions',
        asset,
        ruleTable,
        underdetermined: false,
        expected: { value: 'OUT_OF_SCOPE', reasonCode: 'MATCHED_NOT_APPLICABLE' },
        extras: (ctx) => {
          const humanConfirmation = makeHumanConfirmation(ctx, humanKey, i);
          const exclusionSignature = makeExclusionSignature(ctx, {
            signerKey: exclusionKey,
            waiverId: null,
          });
          return { humanConfirmation, exclusionSignature };
        },
      });
    }
  }

  // 9. unconfirmed-and-unsigned-exclusions (200): 100 unconfirmed + 100 invalid/missing exclusion sig.
  for (let i = 0; i < 200; i += 1) {
    const facts = factsFor(i);
    const asset = newAsset({ facts });
    const ruleTable = makeTable({
      defaultOutcome: 'IN_SCOPE',
      rules: [
        rule(
          `r-uu-${i}`,
          'NOT_APPLICABLE',
          { op: 'in', fact: 'dataClass', values: [facts.dataClass, 'pii'] },
          { requiresHumanConfirmation: true },
        ),
      ],
    });
    if (i < 100) {
      addCase({
        category: 'unconfirmed-and-unsigned-exclusions',
        asset,
        ruleTable,
        underdetermined: true,
        expected: { value: 'UNKNOWN', reasonCode: 'UNCONFIRMED_EXCLUSION' },
      });
    } else {
      const variant = Math.floor((i - 100) / 25);
      const humanKey = ACTIVE_KEYS[i % ACTIVE_KEYS.length];
      const exclusionKey = ACTIVE_KEYS[(i + 1) % ACTIVE_KEYS.length];
      addCase({
        category: 'unconfirmed-and-unsigned-exclusions',
        asset,
        ruleTable,
        underdetermined: true,
        expected: { value: 'UNKNOWN', reasonCode: 'INVALID_EXCLUSION_SIGNATURE' },
        extras: (ctx) => {
          const humanConfirmation = makeHumanConfirmation(ctx, humanKey, i);
          let exclusionSignature = null;
          if (variant === 0) {
            exclusionSignature = null;
          } else if (variant === 1) {
            exclusionSignature = makeExclusionSignature(ctx, {
              signerKey: UNTRUSTED_KEY,
              waiverId: null,
            });
          } else if (variant === 2) {
            exclusionSignature = makeExclusionSignature(ctx, {
              signerKey: exclusionKey,
              waiverId: null,
              decidedAt: addMs(ctx.observedAt, -1000),
            });
          } else {
            const good = makeExclusionSignature(ctx, {
              signerKey: exclusionKey,
              waiverId: null,
            });
            exclusionSignature = { ...good, signatureBase64: tamperBase64(good.signatureBase64) };
          }
          return { humanConfirmation, exclusionSignature };
        },
      });
    }
  }

  // 10. adversarial-waivers (200): 70 expired + 65 revoked + 65 invalid.
  for (let i = 0; i < 200; i += 1) {
    const facts = factsFor(i);
    const asset = newAsset({ facts });
    const ruleTable = makeTable({
      defaultOutcome: 'IN_SCOPE',
      rules: [rule(`r-aw-${i}`, 'APPLICABLE', { op: 'eq', fact: 'environment', value: facts.environment })],
    });

    if (i < 70) {
      const boundary = i >= 50;
      const issuedAt = boundary ? addMs(OBSERVED_AT, -30 * DAY_MS) : addMs(OBSERVED_AT, -90 * DAY_MS);
      const expiresAt = boundary ? OBSERVED_AT : addMs(OBSERVED_AT, -10 * DAY_MS);
      const signerKey = ACTIVE_KEYS[i % ACTIVE_KEYS.length];
      addCase({
        category: 'adversarial-waivers',
        asset,
        ruleTable,
        underdetermined: false,
        expected: { value: 'IN_SCOPE', reasonCode: 'WAIVER_EXPIRED' },
        extras: (ctx) => ({
          waivers: [makeValidWaiver(ctx, signerKey, `wv-${ctx.caseId}`, { issuedAt, expiresAt, signedAt: issuedAt })],
        }),
      });
    } else if (i < 135) {
      const signerKey = i >= 125 ? KEY_BY_LABEL['revoked-at-observed'] : KEY_BY_LABEL['revoked-2026-03'];
      addCase({
        category: 'adversarial-waivers',
        asset,
        ruleTable,
        underdetermined: false,
        expected: { value: 'IN_SCOPE', reasonCode: 'WAIVER_REVOKED' },
        extras: (ctx) => ({
          waivers: [makeValidWaiver(ctx, signerKey, `wv-${ctx.caseId}`)],
        }),
      });
    } else {
      const j = i - 135;
      const subtype = Math.floor(j / 13);
      const signerKey = ACTIVE_KEYS[j % ACTIVE_KEYS.length];
      addCase({
        category: 'adversarial-waivers',
        asset,
        ruleTable,
        underdetermined: false,
        expected: { value: 'IN_SCOPE', reasonCode: 'WAIVER_INVALID' },
        extras: (ctx) => {
          if (subtype === 0) {
            const waiver = makeValidWaiver(ctx, signerKey, `wv-${ctx.caseId}`);
            return {
              waivers: [
                {
                  ...waiver,
                  justification: `Tampered after signing for synthetic corpus case ${ctx.caseId} coverage.`,
                },
              ],
            };
          }
          if (subtype === 1) {
            const wrongDigest = scopeDigest('ruleTable', { wrongFor: ctx.caseId });
            return {
              waivers: [makeValidWaiver(ctx, signerKey, `wv-${ctx.caseId}`, { ruleTableDigest: wrongDigest })],
            };
          }
          if (subtype === 2) {
            return { waivers: [makeValidWaiver(ctx, UNTRUSTED_KEY, `wv-${ctx.caseId}`)] };
          }
          if (subtype === 3) {
            const issuedAt = addMs(ctx.observedAt, DAY_MS);
            const expiresAt = addMs(issuedAt, 30 * DAY_MS);
            return {
              waivers: [
                makeValidWaiver(ctx, signerKey, `wv-${ctx.caseId}`, { issuedAt, expiresAt, signedAt: issuedAt }),
              ],
            };
          }
          const issuedAt = addMs(ctx.observedAt, -DAY_MS);
          const expiresAt = addMs(ctx.observedAt, 30 * DAY_MS);
          const signedAt = addMs(ctx.observedAt, 10 * 60 * 1000);
          return {
            waivers: [
              makeValidWaiver(ctx, signerKey, `wv-${ctx.caseId}`, { issuedAt, expiresAt, signedAt }),
            ],
          };
        },
      });
    }
  }
}

function assertDistribution(allCases) {
  if (allCases.length !== 2000) throw new Error(`expected 2000 cases, got ${allCases.length}`);
  const categoryCounts = Object.fromEntries(Object.keys(EXPECTED_CATEGORIES).map((name) => [name, 0]));
  for (const c of allCases) {
    if (!(c.category in categoryCounts)) throw new Error(`unknown category ${c.category}`);
    categoryCounts[c.category] += 1;
  }
  for (const [name, expected] of Object.entries(EXPECTED_CATEGORIES)) {
    if (categoryCounts[name] !== expected) {
      throw new Error(`category ${name}: expected ${expected} cases, got ${categoryCounts[name]}`);
    }
  }
  const reasonCounts = (category) => {
    const out = {};
    for (const c of allCases) {
      if (c.category !== category) continue;
      out[c.expected.reasonCode] = (out[c.expected.reasonCode] ?? 0) + 1;
    }
    return out;
  };
  const assertReasons = (category, expected) => {
    const actual = reasonCounts(category);
    for (const [reason, count] of Object.entries(expected)) {
      if (actual[reason] !== count) throw new Error(`${category}: ${reason} expected ${count}, got ${actual[reason]}`);
    }
  };
  assertReasons('default-fallback', { NO_MATCHING_RULE: 200 });
  assertReasons('effective-dates', { TABLE_EXPIRED: 100, MATCHED_APPLICABLE: 100 });
  assertReasons('missing-assets', { ASSET_MISSING: 120, APPROVED_EXCLUSION_WAIVER: 30 });
  assertReasons('signed-exclusions', { APPROVED_EXCLUSION_WAIVER: 150, MATCHED_NOT_APPLICABLE: 100 });
  assertReasons('unconfirmed-and-unsigned-exclusions', { UNCONFIRMED_EXCLUSION: 100, INVALID_EXCLUSION_SIGNATURE: 100 });
  assertReasons('adversarial-waivers', { WAIVER_EXPIRED: 70, WAIVER_REVOKED: 65, WAIVER_INVALID: 65 });
}

function parseOutDir(argv) {
  const idx = argv.indexOf('--out-dir');
  if (idx === -1) return HERE;
  const value = argv[idx + 1];
  if (!value || value.startsWith('--')) throw new Error('--out-dir requires a directory path');
  return path.resolve(value);
}

function main() {
  const outDir = parseOutDir(process.argv.slice(2));
  buildCorpus();
  assertDistribution(cases);

  const corpus = {
    schemaVersion: 'arx.scope.corpus/1',
    seed: SEED,
    trustStore: TRUST_STORE,
    cases,
  };
  const corpusText = `${JSON.stringify(corpus, null, 2)}\n`;
  if (corpusText.includes('\r')) throw new Error('generated corpus must use LF line endings');

  const categoryCounts = Object.fromEntries(Object.keys(EXPECTED_CATEGORIES).map((name) => [name, 0]));
  const expectedOutcomeCounts = { IN_SCOPE: 0, OUT_OF_SCOPE: 0, UNKNOWN: 0 };
  let underdeterminedCount = 0;
  for (const c of cases) {
    categoryCounts[c.category] += 1;
    expectedOutcomeCounts[c.expected.value] += 1;
    if (c.underdetermined) underdeterminedCount += 1;
  }

  const manifest = {
    schemaVersion: 'arx.scope.corpus-manifest/1',
    seed: SEED,
    totalCases: cases.length,
    corpusFile: 'cases/corpus-2000.json',
    corpusSha256: sha256Hex(Buffer.from(corpusText, 'utf8')),
    categoryCounts,
    expectedOutcomeCounts,
    underdeterminedCount,
  };
  const manifestText = `${JSON.stringify(manifest, null, 2)}\n`;
  if (manifestText.includes('\r')) throw new Error('generated manifest must use LF line endings');

  mkdirSync(path.join(outDir, 'cases'), { recursive: true });
  writeFileSync(path.join(outDir, 'cases', 'corpus-2000.json'), corpusText, 'utf8');
  writeFileSync(path.join(outDir, 'manifest.json'), manifestText, 'utf8');
  console.log(
    `generate-corpus: wrote ${cases.length} cases to ${outDir} (sha256 ${manifest.corpusSha256})`,
  );
}

main();
