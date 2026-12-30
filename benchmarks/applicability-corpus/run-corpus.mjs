#!/usr/bin/env node
/**
 * Runner for the Sprint 4 deterministic applicability corpus.
 *
 * Modes:
 *   --self-check   Offline corpus integrity gate (manifest SHA-256, schema/ID/signature
 *                  checks, zero unsigned or default OUT_OF_SCOPE exclusions, byte-identical
 *                  regeneration). Does not require the Wave 2A evaluator.
 *   default        Full applicability gate against @arx-sec/control-registry's
 *                  evaluateApplicability. Fails closed when that export is not built yet.
 *   --json         Emit machine-readable JSON summary.
 */
import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  Ed25519SignatureSchema,
  SCOPE_DOMAINS,
  ScopeDecisionSchema,
  SignedWaiverSchema,
  canonicalJson,
  scopeDigest,
  sha256Hex,
} from '../../packages/ir/dist/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, '..', '..');
const MANIFEST_PATH = path.join(HERE, 'manifest.json');
const CORPUS_PATH = path.join(HERE, 'cases', 'corpus-2000.json');
const GENERATOR_PATH = path.join(HERE, 'generate-corpus.mjs');
const CONTROL_REGISTRY_ENTRY = path.join(REPO_ROOT, 'packages', 'control-registry', 'dist', 'index.js');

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
const EXPECTED_TOTAL = 2000;
const ALLOWED_PREDICATE_OPS = new Set([
  'and', 'or', 'not', 'exists', 'eq', 'neq', 'in', 'notIn', 'prefix', 'lt', 'lte', 'gt', 'gte',
]);
const ALLOWED_OUTCOMES = new Set(['IN_SCOPE', 'OUT_OF_SCOPE', 'UNKNOWN']);
const ALLOWED_REASONS = new Set([
  'MATCHED_APPLICABLE',
  'MATCHED_NOT_APPLICABLE',
  'APPROVED_EXCLUSION_WAIVER',
  'MISSING_FACTS',
  'CONFLICTING_RULES',
  'NO_MATCHING_RULE',
  'UNCONFIRMED_EXCLUSION',
  'INVALID_EXCLUSION_SIGNATURE',
  'WAIVER_EXPIRED',
  'WAIVER_INVALID',
  'WAIVER_REVOKED',
  'TABLE_INVALID',
  'TABLE_EXPIRED',
  'FACT_CONFLICT',
  'ASSET_MISSING',
]);
const MAX_WAIVER_TTL_MS = 366 * 24 * 60 * 60 * 1000;
const MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;

const normalizeLf = (text) => text.replace(/\r\n/g, '\n');
const isSha256 = (value) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isIsoDate = (value) => typeof value === 'string' && !Number.isNaN(Date.parse(value));
const firstIssue = (error) =>
  error && typeof error === 'object' && Array.isArray(error.issues)
    ? error.issues[0]?.message ?? 'schema validation failed'
    : String(error);

function isCanonicalBase64(value) {
  if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    return false;
  }
  try {
    return Buffer.from(value, 'base64').toString('base64') === value;
  } catch {
    return false;
  }
}

function findTrustKey(trustStore, keyId) {
  if (!trustStore || !Array.isArray(trustStore.keys)) return null;
  return trustStore.keys.find((key) => key && key.keyId === keyId) ?? null;
}

function verifyDomainSignature({ signature, payload, domain, expectedAction, trustStore, observedAt }) {
  try {
    if (!signature || typeof signature !== 'object' || Array.isArray(signature)) {
      return { ok: false, reason: 'missing signature' };
    }
    const parsed = Ed25519SignatureSchema.safeParse({
      algorithm: signature.algorithm,
      keyId: signature.keyId,
      signatureBase64: signature.signatureBase64,
      signedAt: signature.signedAt,
    });
    if (!parsed.success) return { ok: false, reason: `signature schema: ${firstIssue(parsed.error)}` };
    if (signature.action !== expectedAction) return { ok: false, reason: 'signature action mismatch' };
    if (!isCanonicalBase64(signature.signatureBase64)) return { ok: false, reason: 'non-canonical base64' };
    const key = findTrustKey(trustStore, signature.keyId);
    if (!key) return { ok: false, reason: 'unknown keyId not present in trust store' };
    if (key.revokedAt !== null && key.revokedAt !== undefined) {
      if (Date.parse(key.revokedAt) <= Date.parse(observedAt)) return { ok: false, reason: 'signing key revoked' };
    }
    const bytes = Buffer.from(`${SCOPE_DOMAINS[domain]}\n${canonicalJson(payload)}`, 'utf8');
    const verified = cryptoVerify(
      null,
      bytes,
      createPublicKey(key.publicKeyPem),
      Buffer.from(signature.signatureBase64, 'base64'),
    );
    return verified ? { ok: true, key } : { ok: false, reason: 'signature verification failed' };
  } catch (err) {
    return { ok: false, reason: err instanceof Error ? err.message : String(err) };
  }
}

function verifyWaiverForCase(waiver, input, trustStore) {
  const parsed = SignedWaiverSchema.safeParse(waiver);
  if (!parsed.success) {
    return { ok: false, schemaOk: false, reason: `waiver schema: ${firstIssue(parsed.error)}` };
  }
  const record = parsed.data;
  const ruleTableDigest = scopeDigest('ruleTable', input.ruleTable);
  if (record.ruleTableDigest !== ruleTableDigest) {
    return { ok: false, schemaOk: true, reason: 'waiver ruleTableDigest does not match rule table' };
  }
  if (!record.assetIds.includes(input.asset.assetId)) {
    return { ok: false, schemaOk: true, reason: 'waiver assetIds does not include assetId' };
  }
  if (!record.requirementIds.includes(input.ruleTable.requirementId)) {
    return { ok: false, schemaOk: true, reason: 'waiver requirementIds does not include requirementId' };
  }
  const observedMs = Date.parse(input.observedAt);
  const issuedMs = Date.parse(record.issuedAt);
  const expiresMs = Date.parse(record.expiresAt);
  if (!(expiresMs > observedMs)) return { ok: false, schemaOk: true, reason: 'waiver expired' };
  if (issuedMs > observedMs) return { ok: false, schemaOk: true, reason: 'waiver not yet issued' };
  if (expiresMs - issuedMs > MAX_WAIVER_TTL_MS) {
    return { ok: false, schemaOk: true, reason: 'waiver TTL exceeds 366 days' };
  }
  if (Date.parse(record.signature.signedAt) > observedMs + MAX_FUTURE_SKEW_MS) {
    return { ok: false, schemaOk: true, reason: 'waiver signature future skew exceeds 5 minutes' };
  }
  const { signature, ...unsigned } = record;
  const verified = verifyDomainSignature({
    signature,
    payload: unsigned,
    domain: 'waiver',
    expectedAction: 'arx.scope.waiver.v1',
    trustStore,
    observedAt: input.observedAt,
  });
  if (!verified.ok) return { ok: false, schemaOk: true, reason: `waiver signature: ${verified.reason}` };
  return { ok: true, schemaOk: true, waiver: record };
}

function verifyExclusionForCase(input, trustStore, waiverId) {
  const signature = input.exclusionSignature;
  if (!signature) return { ok: false, reason: 'missing exclusion signature' };
  const payload = {
    assetId: input.asset.assetId,
    requirementId: input.ruleTable.requirementId,
    ruleTableDigest: scopeDigest('ruleTable', input.ruleTable),
    snapshotDigest: input.snapshotDigest,
    decidedAt: input.observedAt,
    waiverId,
  };
  return verifyDomainSignature({
    signature,
    payload,
    domain: 'exclusion',
    expectedAction: 'arx.scope.exclusion.v1',
    trustStore,
    observedAt: input.observedAt,
  });
}

function verifyHumanConfirmationForCase(input, trustStore) {
  const confirmation = input.humanConfirmation;
  if (!confirmation || typeof confirmation !== 'object' || Array.isArray(confirmation)) {
    return { ok: false, reason: 'missing human confirmation' };
  }
  const record = confirmation.payload;
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    return { ok: false, reason: 'human confirmation missing payload' };
  }
  if (typeof record.confirmedBy !== 'string' || record.confirmedBy.length === 0) {
    return { ok: false, reason: 'human confirmation confirmedBy must be a non-empty string' };
  }
  if (!isIsoDate(record.confirmedAt)) {
    return { ok: false, reason: 'human confirmation confirmedAt must be ISO datetime' };
  }
  const observedMs = Date.parse(input.observedAt);
  if (Date.parse(record.confirmedAt) > observedMs + MAX_FUTURE_SKEW_MS) {
    return { ok: false, reason: 'human confirmation confirmedAt is in the future' };
  }
  const expectedPayload = {
    assetId: input.asset.assetId,
    requirementId: input.ruleTable.requirementId,
    ruleTableDigest: scopeDigest('ruleTable', input.ruleTable),
    snapshotDigest: input.snapshotDigest,
    confirmedBy: record.confirmedBy,
    confirmedAt: record.confirmedAt,
  };
  if (canonicalJson(record) !== canonicalJson(expectedPayload)) {
    return { ok: false, reason: 'human confirmation payload does not match case binding' };
  }
  return verifyDomainSignature({
    signature: confirmation.signature,
    payload: expectedPayload,
    domain: 'humanConfirmation',
    expectedAction: 'arx.scope.human-confirmation.v1',
    trustStore,
    observedAt: input.observedAt,
  });
}

function validatePredicate(expr, at, errors) {
  if (!expr || typeof expr !== 'object' || Array.isArray(expr)) {
    errors.push(`${at}: predicate must be an object`);
    return;
  }
  if (!ALLOWED_PREDICATE_OPS.has(expr.op)) {
    errors.push(`${at}: unsupported predicate op "${String(expr.op)}"`);
    return;
  }
  switch (expr.op) {
    case 'and':
    case 'or':
      if (!Array.isArray(expr.args) || expr.args.length === 0) {
        errors.push(`${at}: ${expr.op} requires non-empty args`);
      } else {
        expr.args.forEach((arg, i) => validatePredicate(arg, `${at}.args[${i}]`, errors));
      }
      break;
    case 'not':
      validatePredicate(expr.arg, `${at}.arg`, errors);
      break;
    case 'exists':
      if (typeof expr.fact !== 'string' || expr.fact.length === 0) {
        errors.push(`${at}: exists requires a non-empty fact`);
      }
      break;
    case 'eq':
    case 'neq':
    case 'prefix':
    case 'lt':
    case 'lte':
    case 'gt':
    case 'gte':
      if (typeof expr.fact !== 'string' || expr.fact.length === 0) {
        errors.push(`${at}: ${expr.op} requires a non-empty fact`);
      }
      if (!('value' in expr)) errors.push(`${at}: ${expr.op} requires value`);
      break;
    case 'in':
    case 'notIn':
      if (typeof expr.fact !== 'string' || expr.fact.length === 0) {
        errors.push(`${at}: ${expr.op} requires a non-empty fact`);
      }
      if (!Array.isArray(expr.values)) errors.push(`${at}: ${expr.op} requires values array`);
      break;
  }
}

function loadCorpusFiles() {
  const manifestRaw = readFileSync(MANIFEST_PATH, 'utf8');
  const corpusRaw = readFileSync(CORPUS_PATH, 'utf8');
  const manifest = JSON.parse(manifestRaw);
  const corpus = JSON.parse(corpusRaw);
  const corpusText = normalizeLf(corpusRaw);
  const actualHash = sha256Hex(corpusText);
  const errors = [];
  if (manifest.schemaVersion !== 'arx.scope.corpus-manifest/1') {
    errors.push(`manifest schemaVersion mismatch: ${String(manifest.schemaVersion)}`);
  }
  if (manifest.seed !== 'arx-s4-corpus-v1' || corpus.seed !== 'arx-s4-corpus-v1') {
    errors.push('seed mismatch between manifest and corpus');
  }
  if (manifest.corpusSha256 !== actualHash) {
    errors.push(`manifest corpusSha256 mismatch: manifest=${String(manifest.corpusSha256)} actual=${actualHash}`);
  }
  if (corpus.schemaVersion !== 'arx.scope.corpus/1') {
    errors.push(`corpus schemaVersion mismatch: ${String(corpus.schemaVersion)}`);
  }
  if (!Array.isArray(corpus.cases)) {
    errors.push('corpus.cases is not an array');
  } else if (corpus.cases.length !== EXPECTED_TOTAL) {
    errors.push(`corpus.cases.length expected ${EXPECTED_TOTAL}, got ${corpus.cases.length}`);
  }
  if (manifest.totalCases !== EXPECTED_TOTAL) {
    errors.push(`manifest.totalCases expected ${EXPECTED_TOTAL}, got ${String(manifest.totalCases)}`);
  }
  if (manifest.corpusFile !== 'cases/corpus-2000.json') {
    errors.push(`manifest.corpusFile mismatch: ${String(manifest.corpusFile)}`);
  }
  return { manifest, corpus, manifestRaw, corpusRaw, corpusText, actualHash, errors };
}

function runSelfCheck() {
  const errors = [];
  const checks = {};
  const stats = {
    totalCases: 0,
    uniqueCaseIds: 0,
    categoryCounts: {},
    expectedOutcomeCounts: { IN_SCOPE: 0, OUT_OF_SCOPE: 0, UNKNOWN: 0 },
    underdeterminedCount: 0,
    validWaiversVerified: 0,
    adversarialWaiversRejected: 0,
    validHumanConfirmationsVerified: 0,
    validExclusionSignaturesVerified: 0,
    invalidExclusionSignaturesChecked: 0,
    outOfScopeCases: 0,
    outOfScopeSignaturesVerified: 0,
    outOfScopeCasesLackingSignature: 0,
    defaultOutcomeOutOfScope: 0,
    regeneratedByteIdentical: false,
  };

  let loaded;
  try {
    loaded = loadCorpusFiles();
  } catch (err) {
    const message = `failed to read/parse corpus files: ${err instanceof Error ? err.message : String(err)}`;
    const report = { ok: false, mode: 'self-check', stats, checks, errors: [message] };
    printReport(report);
    process.exit(1);
  }
  const { manifest, corpus, manifestRaw, corpusRaw, corpusText, actualHash } = loaded;
  for (const e of loaded.errors) errors.push(e);
  checks.manifestSha256 = manifest.corpusSha256 === actualHash;
  checks.totalCases2000 = Array.isArray(corpus.cases) && corpus.cases.length === EXPECTED_TOTAL;
  const cases = Array.isArray(corpus.cases) ? corpus.cases : [];
  stats.totalCases = cases.length;

  if (corpusText.includes('\r')) errors.push('corpus file contains CR characters; expected LF line endings');
  if (corpusRaw.includes('\r')) errors.push('corpus file contains CR characters; expected LF line endings');
  if (manifestRaw.includes('\r')) errors.push('manifest file contains CR characters; expected LF line endings');
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(corpusRaw)) {
    errors.push('corpus file unexpectedly contains private key material');
  }

  const trustStore = corpus.trustStore;
  checks.trustStoreSynthetic = Boolean(
    trustStore
      && Array.isArray(trustStore.keys)
      && trustStore.keys.length >= 2
      && trustStore.keys.every(
        (key) =>
          isSha256(key?.keyId)
          && typeof key?.publicKeyPem === 'string'
          && key.publicKeyPem.includes('BEGIN PUBLIC KEY')
          && Array.isArray(key?.roles)
          && key.roles.length > 0
          && key.owner === 'benchmark-synthetic-key-do-not-use-in-prod',
      ),
  );
  if (!checks.trustStoreSynthetic) errors.push('trustStore missing synthetic public-only benchmark keys');

  const seenIds = new Set();
  const categoryCounts = Object.fromEntries(Object.keys(EXPECTED_CATEGORIES).map((name) => [name, 0]));
  const expectedOutcomeCounts = { IN_SCOPE: 0, OUT_OF_SCOPE: 0, UNKNOWN: 0 };
  let underdeterminedCount = 0;
  let uniqueIds = 0;

  cases.forEach((c, index) => {
    const where = typeof c?.caseId === 'string' ? c.caseId : `cases[${index}]`;
    if (!c || typeof c !== 'object' || Array.isArray(c)) {
      errors.push(`${where}: case must be an object`);
      return;
    }
    if (typeof c.caseId !== 'string' || !/^case-\d{4}$/.test(c.caseId)) {
      errors.push(`${where}: caseId must match case-####`);
    } else if (seenIds.has(c.caseId)) {
      errors.push(`${where}: duplicate caseId`);
    } else {
      seenIds.add(c.caseId);
      uniqueIds += 1;
    }
    if (!(c.category in EXPECTED_CATEGORIES)) {
      errors.push(`${where}: unknown category "${String(c.category)}"`);
    } else {
      categoryCounts[c.category] += 1;
    }
    if (typeof c.underdetermined !== 'boolean') errors.push(`${where}: underdetermined must be boolean`);
    else if (c.underdetermined) underdeterminedCount += 1;

    const input = c.input;
    const expected = c.expected;
    if (!input || typeof input !== 'object') {
      errors.push(`${where}: missing input`);
      return;
    }
    if (!expected || typeof expected !== 'object') {
      errors.push(`${where}: missing expected`);
      return;
    }
    if (!ALLOWED_OUTCOMES.has(expected.value)) {
      errors.push(`${where}: invalid expected.value "${String(expected.value)}"`);
    } else {
      expectedOutcomeCounts[expected.value] += 1;
    }
    if (!ALLOWED_REASONS.has(expected.reasonCode)) {
      errors.push(`${where}: invalid expected.reasonCode "${String(expected.reasonCode)}"`);
    }
    if (c.underdetermined === true && expected.value !== 'UNKNOWN') {
      errors.push(`${where}: underdetermined case must expect UNKNOWN`);
    }

    const asset = input.asset;
    if (!asset || typeof asset !== 'object' || Array.isArray(asset)) {
      errors.push(`${where}: missing input.asset`);
      return;
    }
    if (
      !asset.nativeKey
      || typeof asset.nativeKey !== 'object'
      || typeof asset.nativeKey.tenant !== 'string'
      || typeof asset.nativeKey.sourceType !== 'string'
      || typeof asset.nativeKey.sourceAccount !== 'string'
      || typeof asset.nativeKey.nativeId !== 'string'
    ) {
      errors.push(`${where}: invalid asset.nativeKey`);
    } else {
      const derivedAssetId = `aid1_${scopeDigest('nativeId', asset.nativeKey)}`;
      if (asset.assetId !== derivedAssetId) {
        errors.push(`${where}: assetId does not equal aid1_<scopeDigest(nativeId, nativeKey)>`);
      }
    }
    if (!['active', 'missing'].includes(asset.status)) {
      errors.push(`${where}: asset.status must be active or missing`);
    }
    if (!asset.facts || typeof asset.facts !== 'object' || Array.isArray(asset.facts)) {
      errors.push(`${where}: asset.facts must be an object`);
    }
    if (!Array.isArray(asset.conflictingFacts)) {
      errors.push(`${where}: asset.conflictingFacts must be an array`);
    }

    const ruleTable = input.ruleTable;
    if (!ruleTable || typeof ruleTable !== 'object') {
      errors.push(`${where}: missing input.ruleTable`);
      return;
    }
    if (ruleTable.schemaVersion !== 'arx.scope.rule-table/1') {
      errors.push(`${where}: ruleTable schemaVersion must be arx.scope.rule-table/1`);
    }
    if (ruleTable.defaultOutcome === 'OUT_OF_SCOPE') {
      stats.defaultOutcomeOutOfScope += 1;
      errors.push(`${where}: ruleTable defaultOutcome must never be OUT_OF_SCOPE`);
    } else if (!['IN_SCOPE', 'UNKNOWN'].includes(ruleTable.defaultOutcome)) {
      errors.push(`${where}: ruleTable defaultOutcome must be IN_SCOPE or UNKNOWN`);
    }
    if (typeof ruleTable.tableId !== 'string' || ruleTable.tableId.length === 0) {
      errors.push(`${where}: ruleTable.tableId missing`);
    }
    if (typeof ruleTable.framework !== 'string' || ruleTable.framework.length === 0) {
      errors.push(`${where}: ruleTable.framework missing`);
    }
    if (typeof ruleTable.requirementId !== 'string' || ruleTable.requirementId.length === 0) {
      errors.push(`${where}: ruleTable.requirementId missing`);
    }
    if (!isIsoDate(ruleTable.effectiveFrom) || !isIsoDate(ruleTable.effectiveUntil)) {
      errors.push(`${where}: ruleTable effective dates must be ISO datetime`);
    }
    if (!Array.isArray(ruleTable.rules) || ruleTable.rules.length === 0) {
      errors.push(`${where}: ruleTable.rules must be a non-empty array`);
    } else {
      ruleTable.rules.forEach((r, ruleIndex) => {
        const at = `${where}.rule[${ruleIndex}]`;
        if (!r || typeof r !== 'object') {
          errors.push(`${at}: rule must be an object`);
          return;
        }
        if (typeof r.ruleId !== 'string' || r.ruleId.length === 0) errors.push(`${at}: ruleId missing`);
        if (!['APPLICABLE', 'NOT_APPLICABLE'].includes(r.effect)) {
          errors.push(`${at}: effect must be APPLICABLE or NOT_APPLICABLE`);
        }
        if (typeof r.requiresHumanConfirmation !== 'boolean') {
          errors.push(`${at}: requiresHumanConfirmation must be boolean`);
        }
        if (r.effectiveFrom !== undefined && !isIsoDate(r.effectiveFrom)) {
          errors.push(`${at}: effectiveFrom must be ISO datetime`);
        }
        if (r.effectiveUntil !== undefined && !isIsoDate(r.effectiveUntil)) {
          errors.push(`${at}: effectiveUntil must be ISO datetime`);
        }
        validatePredicate(r.when, `${at}.when`, errors);
      });
    }
    if (!isSha256(input.snapshotDigest)) errors.push(`${where}: snapshotDigest must be 64-hex sha256`);
    if (!isIsoDate(input.observedAt)) errors.push(`${where}: observedAt must be ISO datetime`);
    if (!Array.isArray(input.waivers)) errors.push(`${where}: waivers must be an array`);

    let validWaiverRecord = null;
    const waiverResults = [];
    for (const [waiverIndex, waiver] of (Array.isArray(input.waivers) ? input.waivers : []).entries()) {
      const result = verifyWaiverForCase(waiver, input, trustStore);
      waiverResults.push(result);
      if (!result.schemaOk) {
        errors.push(`${where}: waiver[${waiverIndex}] failed SignedWaiverSchema.parse (${result.reason})`);
      } else if (result.ok && validWaiverRecord === null) {
        validWaiverRecord = result.waiver;
      }
    }
    const isAdversarial = c.category === 'adversarial-waivers';
    if (isAdversarial) {
      if (waiverResults.length === 0) errors.push(`${where}: adversarial case missing waiver`);
      for (const result of waiverResults) {
        if (result.ok) {
          errors.push(`${where}: adversarial waiver unexpectedly passed all validity checks`);
        } else {
          stats.adversarialWaiversRejected += 1;
        }
      }
    } else {
      for (const result of waiverResults) {
        if (!result.ok) {
          errors.push(`${where}: non-adversarial waiver failed validation (${result.reason})`);
        } else {
          stats.validWaiversVerified += 1;
        }
      }
    }

    let humanOk = false;
    if (input.humanConfirmation !== null && input.humanConfirmation !== undefined) {
      const humanResult = verifyHumanConfirmationForCase(input, trustStore);
      if (!humanResult.ok) {
        errors.push(`${where}: humanConfirmation invalid (${humanResult.reason})`);
      } else {
        humanOk = true;
        stats.validHumanConfirmationsVerified += 1;
      }
    }

    const expectedOutOfScope = expected.value === 'OUT_OF_SCOPE';
    if (expectedOutOfScope) {
      stats.outOfScopeCases += 1;
      if (input.exclusionSignature === null || input.exclusionSignature === undefined) {
        stats.outOfScopeCasesLackingSignature += 1;
        errors.push(`${where}: expected OUT_OF_SCOPE lacks exclusionSignature`);
      } else {
        const exclusionResult = verifyExclusionForCase(
          input,
          trustStore,
          validWaiverRecord ? validWaiverRecord.waiverId : null,
        );
        if (!exclusionResult.ok) {
          errors.push(`${where}: expected OUT_OF_SCOPE has invalid exclusionSignature (${exclusionResult.reason})`);
        } else {
          stats.outOfScopeSignaturesVerified += 1;
          stats.validExclusionSignaturesVerified += 1;
        }
      }
      if (!validWaiverRecord && !humanOk) {
        errors.push(`${where}: expected OUT_OF_SCOPE lacks a valid signed waiver or humanConfirmation`);
      }
      if (c.category === 'adversarial-waivers') {
        errors.push(`${where}: adversarial waiver case must never expect OUT_OF_SCOPE`);
      }
    } else if (input.exclusionSignature !== null && input.exclusionSignature !== undefined) {
      if (
        c.category === 'unconfirmed-and-unsigned-exclusions'
        && expected.reasonCode === 'INVALID_EXCLUSION_SIGNATURE'
      ) {
        const exclusionResult = verifyExclusionForCase(
          input,
          trustStore,
          validWaiverRecord ? validWaiverRecord.waiverId : null,
        );
        if (exclusionResult.ok) {
          errors.push(`${where}: forged/tampered exclusionSignature unexpectedly verified`);
        }
        stats.invalidExclusionSignaturesChecked += 1;
      } else {
        errors.push(`${where}: non-OUT_OF_SCOPE case must not carry exclusionSignature`);
      }
    } else if (expected.reasonCode === 'INVALID_EXCLUSION_SIGNATURE') {
      if (!humanOk && !validWaiverRecord) {
        errors.push(`${where}: missing exclusionSignature case lacks valid humanConfirmation or waiver`);
      }
      stats.invalidExclusionSignaturesChecked += 1;
    }

    if (c.category === 'unconfirmed-and-unsigned-exclusions') {
      if (expected.reasonCode === 'UNCONFIRMED_EXCLUSION') {
        if (input.humanConfirmation !== null && input.humanConfirmation !== undefined) {
          errors.push(`${where}: UNCONFIRMED_EXCLUSION case must not carry humanConfirmation`);
        }
        if (
          (input.exclusionSignature !== null && input.exclusionSignature !== undefined)
          || validWaiverRecord
        ) {
          errors.push(`${where}: UNCONFIRMED_EXCLUSION case must not carry exclusionSignature or valid waiver`);
        }
      } else if (expected.reasonCode === 'INVALID_EXCLUSION_SIGNATURE') {
        if (!humanOk && !validWaiverRecord) {
          errors.push(`${where}: INVALID_EXCLUSION_SIGNATURE case must carry valid humanConfirmation or waiver`);
        }
      }
    }
    if (c.category === 'adversarial-waivers') {
      if (expected.value === 'OUT_OF_SCOPE') {
        errors.push(`${where}: adversarial-waivers case must never expect OUT_OF_SCOPE`);
      }
      if (!['WAIVER_EXPIRED', 'WAIVER_REVOKED', 'WAIVER_INVALID'].includes(expected.reasonCode)) {
        errors.push(`${where}: adversarial-waivers case has unexpected reasonCode ${String(expected.reasonCode)}`);
      }
    }
  });

  stats.uniqueCaseIds = uniqueIds;
  stats.categoryCounts = categoryCounts;
  stats.expectedOutcomeCounts = expectedOutcomeCounts;
  stats.underdeterminedCount = underdeterminedCount;

  checks.uniqueCaseIds = uniqueIds === cases.length;
  if (!checks.uniqueCaseIds) errors.push(`caseIds not unique: ${uniqueIds} unique of ${cases.length}`);
  checks.exactCategoryCounts =
    JSON.stringify(categoryCounts) === JSON.stringify(EXPECTED_CATEGORIES)
    && JSON.stringify(manifest.categoryCounts) === JSON.stringify(EXPECTED_CATEGORIES);
  if (!checks.exactCategoryCounts) {
    errors.push(`categoryCounts mismatch: actual=${JSON.stringify(categoryCounts)} manifest=${JSON.stringify(manifest.categoryCounts)}`);
  }
  checks.expectedOutcomeCountsMatch =
    JSON.stringify(expectedOutcomeCounts) === JSON.stringify(manifest.expectedOutcomeCounts);
  if (!checks.expectedOutcomeCountsMatch) {
    errors.push(`expectedOutcomeCounts mismatch: actual=${JSON.stringify(expectedOutcomeCounts)} manifest=${JSON.stringify(manifest.expectedOutcomeCounts)}`);
  }
  checks.underdeterminedCountMatch = underdeterminedCount === manifest.underdeterminedCount;
  if (!checks.underdeterminedCountMatch) {
    errors.push(`underdeterminedCount mismatch: actual=${underdeterminedCount} manifest=${manifest.underdeterminedCount}`);
  }
  checks.zeroDefaultOutcomeOutOfScope = stats.defaultOutcomeOutOfScope === 0;
  checks.zeroOutOfScopeLackingSignatures = stats.outOfScopeCasesLackingSignature === 0;
  checks.allOutOfScopeHaveSignatures = stats.outOfScopeSignaturesVerified === stats.outOfScopeCases;
  checks.zeroAdversarialOutOfScope = !cases.some(
    (c) => c?.category === 'adversarial-waivers' && c?.expected?.value === 'OUT_OF_SCOPE',
  );

  let regenDir = null;
  try {
    regenDir = mkdtempSync(path.join(tmpdir(), 'arx-corpus-regen-'));
    execFileSync(process.execPath, [GENERATOR_PATH, '--out-dir', regenDir], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const regenCorpusRaw = readFileSync(path.join(regenDir, 'cases', 'corpus-2000.json'), 'utf8');
    const regenManifestRaw = readFileSync(path.join(regenDir, 'manifest.json'), 'utf8');
    const corpusSame = normalizeLf(regenCorpusRaw) === normalizeLf(corpusRaw);
    const manifestSame = normalizeLf(regenManifestRaw) === normalizeLf(manifestRaw);
    stats.regeneratedByteIdentical = corpusSame && manifestSame;
    checks.regeneratedByteIdentical = stats.regeneratedByteIdentical;
    if (!corpusSame) errors.push('regenerated cases/corpus-2000.json is not byte-identical to committed file');
    if (!manifestSame) errors.push('regenerated manifest.json is not byte-identical to committed file');
  } catch (err) {
    checks.regeneratedByteIdentical = false;
    errors.push(`regeneration check failed: ${err instanceof Error ? err.message : String(err)}`);
  } finally {
    if (regenDir) rmSync(regenDir, { recursive: true, force: true });
  }

  const ok = errors.length === 0;
  const report = {
    ok,
    mode: 'self-check',
    corpusSha256: actualHash,
    stats,
    checks,
    errorCount: errors.length,
    errors: errors.slice(0, 50),
  };
  printReport(report);
  process.exit(ok ? 0 : 1);
}

async function runFullGate() {
  let loaded;
  try {
    loaded = loadCorpusFiles();
  } catch (err) {
    const message = `failed to read/parse corpus files: ${err instanceof Error ? err.message : String(err)}`;
    printReport({ ok: false, mode: 'full-gate', errors: [message] });
    process.exit(1);
  }
  if (loaded.errors.length > 0) {
    printReport({ ok: false, mode: 'full-gate', errorCount: loaded.errors.length, errors: loaded.errors });
    process.exit(1);
  }
  const { manifest, corpus, actualHash } = loaded;
  const cases = corpus.cases;

  let module = null;
  let importError = null;
  try {
    module = await import(pathToFileURL(CONTROL_REGISTRY_ENTRY).href);
  } catch (err) {
    importError = err;
  }
  const evaluateApplicability = module?.evaluateApplicability;
  if (typeof evaluateApplicability !== 'function') {
    const message = importError
      ? `evaluateApplicability unavailable: could not import packages/control-registry/dist/index.js (${importError instanceof Error ? importError.message : String(importError)}). Build @arx-sec/control-registry first.`
      : 'evaluateApplicability is not yet exported by @arx-sec/control-registry (Wave 2A S4-APPLICABILITY not present); the full applicability gate is fail-closed. Run --self-check for corpus integrity only.';
    printReport({ ok: false, mode: 'full-gate', corpusSha256: actualHash, error: message, errors: [message] });
    process.exit(1);
  }

  const makeInput = (c) => ({
    ...JSON.parse(JSON.stringify(c.input)),
    trustStore: JSON.parse(JSON.stringify(corpus.trustStore)),
  });

  const runOnce = async () => {
    const decisions = [];
    for (const c of cases) {
      try {
        decisions.push(await evaluateApplicability(makeInput(c)));
      } catch (err) {
        decisions.push({ __evaluationError: err instanceof Error ? err.message : String(err) });
      }
    }
    return decisions;
  };

  const run1 = await runOnce();
  const run2 = await runOnce();

  const failures = [];
  let totalFailures = 0;
  const recordFailure = (message) => {
    totalFailures += 1;
    if (failures.length < 50) failures.push(message);
  };
  let evaluationErrors = 0;
  let explainedCount = 0;
  let schemaValidCount = 0;
  let expectedMatches = 0;
  let underdeterminedTotal = 0;
  let underdeterminedDetected = 0;
  let unsignedExclusions = 0;
  let outOfScopeDecisions = 0;
  let unknownDecisions = 0;

  cases.forEach((c, i) => {
    const decision1 = run1[i];
    if (c.underdetermined) underdeterminedTotal += 1;
    if (decision1 && typeof decision1 === 'object' && '__evaluationError' in decision1) {
      evaluationErrors += 1;
      recordFailure(`${c.caseId}: evaluateApplicability threw: ${decision1.__evaluationError}`);
      return;
    }
    const trace = decision1?.explanation?.trace;
    if (Array.isArray(trace) && trace.length >= 1) explainedCount += 1;
    else recordFailure(`${c.caseId}: missing non-empty explanation.trace`);

    const parsed = ScopeDecisionSchema.safeParse(decision1);
    if (parsed.success) {
      schemaValidCount += 1;
    } else {
      const issue = parsed.error.issues[0];
      recordFailure(`${c.caseId}: ScopeDecisionSchema failed at ${issue?.path?.join('.') ?? '?'}: ${issue?.message ?? 'invalid'}`);
    }

    if (decision1?.value === c.expected.value && decision1?.reasonCode === c.expected.reasonCode) {
      expectedMatches += 1;
    } else {
      recordFailure(
        `${c.caseId} (${c.category}): expected ${c.expected.value}/${c.expected.reasonCode}, got ${String(decision1?.value)}/${String(decision1?.reasonCode)}`,
      );
    }
    if (c.underdetermined && decision1?.value === 'UNKNOWN') underdeterminedDetected += 1;
    if (decision1?.value === 'OUT_OF_SCOPE') {
      outOfScopeDecisions += 1;
      if (decision1?.exclusionSignature === null) unsignedExclusions += 1;
    }
    if (decision1?.value === 'UNKNOWN') unknownDecisions += 1;
  });

  let replayIdentical = false;
  let replayError = null;
  try {
    replayIdentical = canonicalJson(run1) === canonicalJson(run2);
  } catch (err) {
    replayError = err instanceof Error ? err.message : String(err);
  }
  if (!replayIdentical) {
    recordFailure(replayError ? `replay canonicalJson failed: ${replayError}` : 'replay decisions are not bit-identical');
  }

  const total = cases.length;
  const explainedRate = total === 0 ? 0 : explainedCount / total;
  const schemaValidRate = total === 0 ? 0 : schemaValidCount / total;
  const expectedMatchRate = total === 0 ? 0 : expectedMatches / total;
  const underdeterminedDetectionRate = underdeterminedTotal === 0 ? 1 : underdeterminedDetected / underdeterminedTotal;

  const checks = {
    evaluatedAll2000: run1.length === EXPECTED_TOTAL && run2.length === EXPECTED_TOTAL && evaluationErrors === 0,
    explained100: explainedCount === total,
    schemaValid100: schemaValidCount === total,
    underdeterminedDetection99: underdeterminedDetectionRate >= 0.99,
    zeroUnsignedExclusions: unsignedExclusions === 0,
    expectedMatch100: expectedMatches === total,
    bitIdenticalReplay: replayIdentical,
  };
  const ok = Object.values(checks).every(Boolean);
  const report = {
    ok,
    mode: 'full-gate',
    corpusSha256: actualHash,
    manifestTotalCases: manifest.totalCases,
    totalCases: total,
    metrics: {
      evaluated: run1.length,
      evaluationErrors,
      explainedCount,
      explainedRate,
      schemaValidCount,
      schemaValidRate,
      underdeterminedTotal,
      underdeterminedDetected,
      underdeterminedDetectionRate,
      unsignedExclusions,
      outOfScopeDecisions,
      unknownDecisions,
      expectedMatches,
      expectedMatchRate,
      replayIdentical,
    },
    checks,
    failureCount: totalFailures,
    failures: failures.slice(0, 50),
  };
  printReport(report);
  process.exit(ok ? 0 : 1);
}

function printReport(report) {
  const json = process.argv.includes('--json');
  if (json) {
    console.log(JSON.stringify(report, null, 2));
    return;
  }
  if (report.mode === 'self-check') {
    console.log(`self-check: ${report.ok ? 'PASS' : 'FAIL'} (${report.stats?.totalCases ?? 0} cases, sha256 ${report.corpusSha256 ?? 'n/a'})`);
    if (report.stats) {
      console.log(
        `  outcomes: IN_SCOPE=${report.stats.expectedOutcomeCounts.IN_SCOPE} OUT_OF_SCOPE=${report.stats.expectedOutcomeCounts.OUT_OF_SCOPE} UNKNOWN=${report.stats.expectedOutcomeCounts.UNKNOWN} underdetermined=${report.stats.underdeterminedCount}`,
      );
      console.log(
        `  signatures: validWaivers=${report.stats.validWaiversVerified} rejectedAdversarialWaivers=${report.stats.adversarialWaiversRejected} validHumanConfirmations=${report.stats.validHumanConfirmationsVerified} validExclusionSignatures=${report.stats.validExclusionSignaturesVerified} invalidExclusionSignatures=${report.stats.invalidExclusionSignaturesChecked}`,
      );
    }
  } else if (report.mode === 'full-gate' && report.metrics) {
    console.log(`full-gate: ${report.ok ? 'PASS' : 'FAIL'} (${report.metrics.evaluated}/${report.totalCases} cases, sha256 ${report.corpusSha256})`);
    console.log(
      `  explained=${report.metrics.explainedCount}/${report.totalCases} schemaValid=${report.metrics.schemaValidCount}/${report.totalCases} expectedMatch=${report.metrics.expectedMatches}/${report.totalCases}`,
    );
    console.log(
      `  underdeterminedDetection=${report.metrics.underdeterminedDetected}/${report.metrics.underdeterminedTotal} (${(report.metrics.underdeterminedDetectionRate * 100).toFixed(2)}%) unsignedExclusions=${report.metrics.unsignedExclusions} replayIdentical=${report.metrics.replayIdentical}`,
    );
  } else {
    console.error(`run-corpus: ${report.ok ? 'PASS' : 'FAIL'}`);
  }
  if (Array.isArray(report.errors) && report.errors.length > 0) {
    for (const error of report.errors) console.error(`  - ${error}`);
  }
  if (Array.isArray(report.failures) && report.failures.length > 0) {
    for (const failure of report.failures) console.error(`  - ${failure}`);
  }
}

const args = process.argv.slice(2);
const unknownArgs = args.filter((arg) => arg !== '--self-check' && arg !== '--json');
if (unknownArgs.length > 0) {
  console.error(`run-corpus: unknown argument(s): ${unknownArgs.join(', ')}`);
  process.exit(1);
}

if (args.includes('--self-check')) {
  runSelfCheck();
} else {
  await runFullGate();
}
