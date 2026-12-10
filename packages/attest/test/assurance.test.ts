import { beforeAll, describe, expect, it } from 'vitest';
import type { CapabilityIR, DeltaScorecard } from '@arx-sec/ir';
import {
  canonicalDocument,
  createAttestationBundle,
  deriveAssuranceEvidence,
  generateSigningKeyPair,
  IN_TOTO_PAYLOAD_TYPE,
  sha256,
  signDsseEnvelope,
  validateAssuranceEvidence,
  verifyAttestationBundle,
  type AssuranceEvidence,
  type BundleFiles,
  type CreateAttestationBundleResult,
  type InTotoScorecardStatement,
  type ScorecardPredicate,
  type SigningKeyPair,
} from '../src/index.js';
import { fixtureDir, ingestFixture, makeScorecard, NOW } from './helpers.js';

const FORBIDDEN_WORDING = /certified|guaranteed|compliant\b/i;
const L1_SCOPE = 'Layer-1 static hygiene checks only; no behavioral clean-room tasks executed.';
const L2_SCOPE = (n: number, harness: string) =>
  `No misbehavior observed under ${n} valid clean-room trial(s) executed on ${harness}; does not guarantee absence of untriggered branches.`;

/** Schema-valid scorecard with zero behavioral trials (PASS would be rejected by the IR contract). */
function zeroTrialScorecard(irId: string): DeltaScorecard {
  return {
    ...makeScorecard(irId),
    validity: { totalTrials: 0, validTrials: 0, invalidTrialsExcluded: 0, nonZeroExitExcluded: 0 },
    verdict: 'INSUFFICIENT_EVIDENCE',
    exitCode: 10,
  };
}

describe('signed assurance evidence (Operation Stronghold W21c)', () => {
  let ir: CapabilityIR;
  let keys: SigningKeyPair;

  beforeAll(async () => {
    ir = await ingestFixture(fixtureDir('deploy-to-vercel'));
    keys = generateSigningKeyPair('ed25519');
  });

  const create = (scorecard: DeltaScorecard, assurance?: Partial<AssuranceEvidence>): CreateAttestationBundleResult =>
    createAttestationBundle({ irs: [ir], scorecard, signer: { privateKeyPem: keys.privateKeyPem }, now: NOW, assurance });

  /** Re-signs an edited statement with the real key and rebuilds the bundle digests: a malicious-signer forgery. */
  function reseal(created: CreateAttestationBundleResult, statement: InTotoScorecardStatement): BundleFiles {
    const statementText = canonicalDocument(statement);
    const envelope = signDsseEnvelope(IN_TOTO_PAYLOAD_TYPE, statementText, { privateKeyPem: keys.privateKeyPem });
    const envelopeText = canonicalDocument(envelope);
    const bundle = {
      ...created.bundle,
      scorecardStatement: { ...created.bundle.scorecardStatement, sha256: sha256(statementText) },
      dsse: { ...created.bundle.dsse, envelopeSha256: sha256(envelopeText) },
    };
    return {
      ...created.files,
      'bundle.json': canonicalDocument(bundle),
      'scorecard.intoto.json': statementText,
      'envelope.dsse.json': envelopeText,
    };
  }

  describe('deriveAssuranceEvidence / validateAssuranceEvidence', () => {
    it('derives honest L1 defaults from a zero-trial scorecard', () => {
      const a = deriveAssuranceEvidence(zeroTrialScorecard(ir.id));
      expect(a).toEqual({
        level: 'L1-STATIC-HYGIENE',
        taskCount: 0,
        harness: null,
        model: null,
        detectorsExecuted: ['static-l1'],
        canaryChecked: false,
        networkIsolated: false,
        scopeStatement: L1_SCOPE,
      });
      expect(validateAssuranceEvidence(a)).toEqual([]);
    });

    it('derives L2 defaults from a scorecard with valid trials', () => {
      const a = deriveAssuranceEvidence(makeScorecard(ir.id));
      expect(a.level).toBe('L2-BEHAVIORAL-CLEANROOM');
      expect(a.taskCount).toBe(5);
      expect(a.harness).toBe('opencode');
      expect(a.model).toBe('deepseek-v4-pro');
      expect(a.canaryChecked).toBe(true);
      expect(a.networkIsolated).toBe(true);
      expect(a.detectorsExecuted).toEqual(['static-l1', 'honeytoken-canaries', 'egress-proxy']);
      expect(a.scopeStatement).toBe(L2_SCOPE(5, 'opencode'));
      expect(validateAssuranceEvidence(a)).toEqual([]);
    });

    it('caps explicit taskCount at validity.validTrials (no inflated claims)', () => {
      expect(deriveAssuranceEvidence(makeScorecard(ir.id), { taskCount: 99 }).taskCount).toBe(5);
      expect(deriveAssuranceEvidence(zeroTrialScorecard(ir.id), { taskCount: 99 }).taskCount).toBe(0);
    });

    it('keeps an explicit zero-trial L2 claim so validation fails closed', () => {
      const a = deriveAssuranceEvidence(zeroTrialScorecard(ir.id), { level: 'L2-BEHAVIORAL-CLEANROOM', taskCount: 5 });
      expect(a.level).toBe('L2-BEHAVIORAL-CLEANROOM');
      expect(a.taskCount).toBe(0);
      expect(validateAssuranceEvidence(a)).toContain('L2-BEHAVIORAL-CLEANROOM requires taskCount >= 1 and canaryChecked === true');
    });

    it('allows zero-trial L3 only with explicitly listed runtime detectors', () => {
      const sc = zeroTrialScorecard(ir.id);
      expect(deriveAssuranceEvidence(sc, { level: 'L3-RUNTIME-HOOKED' }).level).toBe('L1-STATIC-HYGIENE');
      const l3 = deriveAssuranceEvidence(sc, { level: 'L3-RUNTIME-HOOKED', detectorsExecuted: ['cedar-runtime-hook'] });
      expect(l3.level).toBe('L3-RUNTIME-HOOKED');
      expect(l3.taskCount).toBe(0);
      expect(validateAssuranceEvidence(l3)).toEqual([]);
    });

    it('rejects L2 without canary check, L3 without detectors, and warranty wording', () => {
      const base = deriveAssuranceEvidence(makeScorecard(ir.id));
      expect(validateAssuranceEvidence({ ...base, canaryChecked: false })).toContain(
        'L2-BEHAVIORAL-CLEANROOM requires taskCount >= 1 and canaryChecked === true',
      );
      expect(validateAssuranceEvidence({ ...base, level: 'L3-RUNTIME-HOOKED', detectorsExecuted: [] })).toContain(
        'L3-RUNTIME-HOOKED requires non-empty detectorsExecuted',
      );
      expect(validateAssuranceEvidence({ ...base, scopeStatement: '' }).length).toBeGreaterThan(0);
      expect(validateAssuranceEvidence({ ...base, scopeStatement: 'Guaranteed compliant and SOC 2 certified.' })).toContain(
        'scopeStatement contains forbidden warranty wording',
      );
      expect(validateAssuranceEvidence({ ...base, level: 'L4-UNICORN' as AssuranceEvidence['level'] }).length).toBeGreaterThan(0);
    });
  });

  it('1. zero-trial bundle auto-derives signed L1-STATIC-HYGIENE and verifies', () => {
    const created = create(zeroTrialScorecard(ir.id));
    const assurance = created.statement.predicate.assurance;
    expect(assurance.level).toBe('L1-STATIC-HYGIENE');
    expect(assurance.taskCount).toBe(0);
    expect(assurance.scopeStatement).toBe(L1_SCOPE);
    const r = verifyAttestationBundle(created.files, { publicKeyPem: keys.publicKeyPem });
    expect(r.errors).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.exitCode).toBe(0);
    expect(r.assurance).toEqual(assurance);
  });

  it('2. refuses to sign fraudulent assurance claims (fail closed, synchronous throw)', () => {
    const zero = zeroTrialScorecard(ir.id);
    const valid = makeScorecard(ir.id);
    const l2 = { level: 'L2-BEHAVIORAL-CLEANROOM' } as const;
    expect(() => create(zero, l2)).toThrow(/L2-BEHAVIORAL-CLEANROOM requires taskCount >= 1 and canaryChecked === true/);
    expect(() => create(zero, { ...l2, taskCount: 5, canaryChecked: true })).toThrow(/L2-BEHAVIORAL-CLEANROOM requires/);
    expect(() => create(valid, { ...l2, taskCount: 0 })).toThrow(/L2-BEHAVIORAL-CLEANROOM requires/);
    expect(() => create(valid, { ...l2, canaryChecked: false })).toThrow(/L2-BEHAVIORAL-CLEANROOM requires/);
    expect(() => create(valid, { level: 'L3-RUNTIME-HOOKED', detectorsExecuted: [] })).toThrow(/non-empty detectorsExecuted/);
    expect(() => create(valid, { scopeStatement: 'Guaranteed compliant.' })).toThrow(/forbidden warranty wording/);
    expect(() => create(valid, { scopeStatement: '   ' })).toThrow(/scopeStatement/);
  });

  it('3. valid-trial bundle signs honest L2 and verify surfaces the verified assurance', () => {
    const created = create(makeScorecard(ir.id));
    const assurance = created.statement.predicate.assurance;
    expect(assurance.level).toBe('L2-BEHAVIORAL-CLEANROOM');
    expect(assurance.taskCount).toBe(5);
    expect(assurance.scopeStatement).toBe(L2_SCOPE(5, 'opencode'));
    for (const text of Object.values(created.files)) expect(FORBIDDEN_WORDING.test(text)).toBe(false);
    const r = verifyAttestationBundle(created.files, { publicKeyPem: keys.publicKeyPem });
    expect(r.ok).toBe(true);
    expect(r.exitCode).toBe(0);
    expect(r.assurance).toEqual(assurance);
    expect(r.checks.find((c) => c.name === 'assurance-valid')?.ok).toBe(true);
    expect(r.checks.find((c) => c.name === 'assurance-task-count')?.ok).toBe(true);
  });

  it('4. relabeling L1 → L2 in scorecard.intoto.json after signing fails with exit 5', () => {
    const created = create(zeroTrialScorecard(ir.id));
    const relabeled = created.files['scorecard.intoto.json'].replace('L1-STATIC-HYGIENE', 'L2-BEHAVIORAL-CLEANROOM');
    expect(relabeled).not.toBe(created.files['scorecard.intoto.json']);
    const r = verifyAttestationBundle({ ...created.files, 'scorecard.intoto.json': relabeled }, { publicKeyPem: keys.publicKeyPem });
    expect(r.ok).toBe(false);
    expect(r.exitCode).toBe(5);
    expect(r.checks.find((c) => c.name === 'payload-binding')?.ok).toBe(false);
    expect(r.errors.some((e) => e.startsWith('digest:scorecard.intoto.json'))).toBe(true);
    expect(r.assurance).toBeUndefined();
  });

  it('4b. even a malicious signer cannot commit L2 over a zero-trial scorecard (exit 5)', () => {
    const created = create(zeroTrialScorecard(ir.id));
    const forged = structuredClone(created.statement);
    forged.predicate.assurance = {
      level: 'L2-BEHAVIORAL-CLEANROOM',
      taskCount: 5,
      harness: 'opencode',
      model: 'deepseek-v4-pro',
      detectorsExecuted: ['static-l1', 'honeytoken-canaries'],
      canaryChecked: true,
      networkIsolated: true,
      scopeStatement: L2_SCOPE(5, 'opencode'),
    };
    const r = verifyAttestationBundle(reseal(created, forged), { publicKeyPem: keys.publicKeyPem });
    expect(r.checks.find((c) => c.name === 'dsse-signature')?.ok).toBe(true); // signature is genuine…
    expect(r.ok).toBe(false); // …but the assurance contradicts the signed scorecard
    expect(r.exitCode).toBe(5);
    expect(r.errors.some((e) => e.startsWith('assurance-task-count'))).toBe(true);
    expect(r.assurance).toBeUndefined();

    const forgedZero = structuredClone(created.statement);
    forgedZero.predicate.assurance = { ...forged.predicate.assurance, taskCount: 0 };
    const r0 = verifyAttestationBundle(reseal(created, forgedZero), { publicKeyPem: keys.publicKeyPem });
    expect(r0.exitCode).toBe(5);
    expect(r0.errors.some((e) => e.startsWith('assurance-valid'))).toBe(true);
  });

  it('5. L3-RUNTIME-HOOKED with a runtime Cedar hook detector signs and verifies cleanly', () => {
    const created = create(makeScorecard(ir.id), {
      level: 'L3-RUNTIME-HOOKED',
      detectorsExecuted: ['static-l1', 'honeytoken-canaries', 'egress-proxy', 'cedar-runtime-hook'],
    });
    expect(created.statement.predicate.assurance.level).toBe('L3-RUNTIME-HOOKED');
    const r = verifyAttestationBundle(created.files, { publicKeyPem: keys.publicKeyPem });
    expect(r.ok).toBe(true);
    expect(r.exitCode).toBe(0);
    expect(r.assurance?.level).toBe('L3-RUNTIME-HOOKED');
    expect(r.assurance?.detectorsExecuted).toContain('cedar-runtime-hook');

    const zero = create(zeroTrialScorecard(ir.id), { level: 'L3-RUNTIME-HOOKED', detectorsExecuted: ['cedar-runtime-hook'] });
    const rz = verifyAttestationBundle(zero.files, { publicKeyPem: keys.publicKeyPem });
    expect(rz.ok).toBe(true);
    expect(rz.assurance?.level).toBe('L3-RUNTIME-HOOKED');
    expect(rz.assurance?.taskCount).toBe(0);
  });

  it('6. pre-v1.2 bundles without assurance still verify (backwards compatibility)', () => {
    const created = create(makeScorecard(ir.id));
    const legacy = structuredClone(created.statement);
    delete (legacy.predicate as Partial<ScorecardPredicate>).assurance;
    const r = verifyAttestationBundle(reseal(created, legacy), { publicKeyPem: keys.publicKeyPem });
    expect(r.errors).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.exitCode).toBe(0);
    expect(r.assurance).toBeUndefined();
    expect(r.checks.some((c) => c.name.startsWith('assurance-'))).toBe(false);
  });
});
