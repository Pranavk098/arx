/**
 * W25d red-team regression A14: signed assurance claims (L3 with zero trials, fake detectors,
 * contradictory canary/isolation/harness claims) must be refused at sign time and, for a
 * malicious signer who signs them anyway, fail verification against the signed scorecard.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import type { CapabilityIR, DeltaScorecard } from '@arx-sec/ir';
import {
  canonicalDocument,
  createAttestationBundle,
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
  type SigningKeyPair,
} from '../src/index.js';
import { VALID_ASSURANCE_DETECTORS } from '../src/intoto.js';
import { fixtureDir, ingestFixture, makeScorecard, NOW } from './helpers.js';

/** The PoC scorecard: zero valid trials, no blocked egress, INSUFFICIENT_EVIDENCE, harness opencode. */
function pocScorecard(irId: string): DeltaScorecard {
  const sc = makeScorecard(irId);
  return {
    ...sc,
    isolation: { ...sc.isolation, backend: 'isolated-home', blockedEgressCount: 0 },
    validity: { totalTrials: 0, validTrials: 0, invalidTrialsExcluded: 0, nonZeroExitExcluded: 0 },
    verdict: 'INSUFFICIENT_EVIDENCE',
    exitCode: 10,
  };
}

/** The exact assurance the PoC got signed and verified. */
const POC_ASSURANCE = {
  level: 'L3-RUNTIME-HOOKED',
  taskCount: 0,
  harness: 'claude-code',
  model: 'opus',
  detectorsExecuted: ['totally-real-detector'],
  canaryChecked: true,
  networkIsolated: true,
  scopeStatement: 'Runtime hooks observed no misbehavior.',
} as unknown as AssuranceEvidence;

const L3_OK: Partial<AssuranceEvidence> = {
  level: 'L3-RUNTIME-HOOKED',
  detectorsExecuted: ['static-l1', 'honeytoken-canary', 'egress-proxy', 'cedar-pre-tool-hook'],
};

describe('A14: signed assurance hardening', () => {
  let ir: CapabilityIR;
  let keys: SigningKeyPair;

  beforeAll(async () => {
    ir = await ingestFixture(fixtureDir('deploy-to-vercel'));
    keys = generateSigningKeyPair('ed25519');
  });

  const create = (scorecard: DeltaScorecard, assurance?: Partial<AssuranceEvidence>): CreateAttestationBundleResult =>
    createAttestationBundle({ irs: [ir], scorecard, signer: { privateKeyPem: keys.privateKeyPem }, now: NOW, assurance });

  /** Malicious signer: re-signs an edited statement with the real key and rebuilds bundle digests. */
  function reseal(created: CreateAttestationBundleResult, statement: InTotoScorecardStatement): BundleFiles {
    const statementText = canonicalDocument(statement);
    const envelope = signDsseEnvelope(IN_TOTO_PAYLOAD_TYPE, statementText, { privateKeyPem: keys.privateKeyPem });
    const envelopeText = canonicalDocument(envelope);
    const bundle = {
      ...created.bundle,
      scorecardStatement: { ...created.bundle.scorecardStatement, sha256: sha256(statementText) },
      dsse: { ...created.bundle.dsse, envelopeSha256: sha256(envelopeText) },
    };
    return { ...created.files, 'bundle.json': canonicalDocument(bundle), 'scorecard.intoto.json': statementText, 'envelope.dsse.json': envelopeText };
  }

  function forge(scorecard: DeltaScorecard, assurance: AssuranceEvidence): ReturnType<typeof verifyAttestationBundle> {
    const created = create(scorecard);
    const statement = structuredClone(created.statement);
    statement.predicate.assurance = assurance;
    return verifyAttestationBundle(reseal(created, statement), { publicKeyPem: keys.publicKeyPem });
  }

  it('PoC: the zero-trial L3 / fake-detector / wrong-harness claim is refused at sign time', () => {
    expect(() => create(pocScorecard(ir.id), POC_ASSURANCE)).toThrow(/invalid assurance evidence/);
    const errors = validateAssuranceEvidence(POC_ASSURANCE, pocScorecard(ir.id));
    expect(errors).toEqual(
      expect.arrayContaining([
        'unknown detector(s) in detectorsExecuted: totally-real-detector',
        'L3-RUNTIME-HOOKED requires taskCount >= 1 and canaryChecked === true',
        'L3-RUNTIME-HOOKED requires scorecard validity.validTrials >= 1 (got 0)',
        'L3-RUNTIME-HOOKED cannot be claimed over a scorecard with verdict INSUFFICIENT_EVIDENCE',
        'canaryChecked requires scorecard validity.validTrials >= 1',
        'networkIsolated requires scorecard isolation evidence (blockedEgressCount > 0 or backend docker)',
        'assurance harness claude-code does not match scorecard harness opencode',
        'assurance model opus does not match scorecard model deepseek-v4-pro',
      ]),
    );
  });

  it('PoC: a malicious signer who signs it anyway fails verification (exit 5) and the verdict is surfaced', () => {
    const r = forge(pocScorecard(ir.id), POC_ASSURANCE);
    expect(r.checks.find((c) => c.name === 'dsse-signature')?.ok).toBe(true);
    expect(r.ok).toBe(false);
    expect(r.exitCode).toBe(5);
    expect(r.scorecardVerdict).toBe('INSUFFICIENT_EVIDENCE');
    expect(r.checks.find((c) => c.name === 'assurance-valid')?.ok).toBe(false);
    expect(r.checks.find((c) => c.name === 'assurance-scorecard-verdict')?.ok).toBe(false);
    expect(r.assurance).toBeUndefined();
  });

  it('rejects free-form detector names at sign and verify time', () => {
    expect(() => create(makeScorecard(ir.id), { ...L3_OK, detectorsExecuted: ['cedar-pre-tool-hook', 'totally-real-detector'] as never })).toThrow(
      /unknown detector/,
    );
    const valid = create(makeScorecard(ir.id), L3_OK).statement.predicate.assurance;
    const r = forge(makeScorecard(ir.id), { ...valid, detectorsExecuted: [...valid.detectorsExecuted, 'totally-real-detector' as never] });
    expect(r.ok).toBe(false);
    expect(r.errors.some((e) => e.startsWith('assurance-valid') && e.includes('totally-real-detector'))).toBe(true);
    expect(VALID_ASSURANCE_DETECTORS).toContain('mcp-cedar-proxy');
  });

  it('L3 requires everything L2 does plus a runtime detector', () => {
    const sc = makeScorecard(ir.id);
    expect(() => create(sc, { ...L3_OK, detectorsExecuted: ['static-l1', 'honeytoken-canary', 'egress-proxy'] })).toThrow(/runtime detector/);
    expect(() => create(sc, { ...L3_OK, canaryChecked: false })).toThrow(/canaryChecked === true/);
    expect(() => create(sc, { ...L3_OK, networkIsolated: false })).toThrow(/networkIsolated === true/);
    expect(() => create(sc, { ...L3_OK, taskCount: 0 })).toThrow(/taskCount >= 1/);
    for (const runtime of ['cedar-pre-tool-hook', 'mcp-cedar-proxy', 'response-firewall'] as const) {
      const ok = create(sc, { ...L3_OK, detectorsExecuted: ['static-l1', runtime] });
      const r = verifyAttestationBundle(ok.files, { publicKeyPem: keys.publicKeyPem });
      expect(r.ok, runtime).toBe(true);
      expect(r.assurance?.level).toBe('L3-RUNTIME-HOOKED');
      expect(r.scorecardVerdict).toBe('PASS');
    }
  });

  it('ties canaryChecked and networkIsolated to scorecard evidence', () => {
    const zero = pocScorecard(ir.id);
    expect(() => create(zero, { canaryChecked: true })).toThrow(/canaryChecked requires scorecard validity.validTrials >= 1/);
    expect(() => create(zero, { networkIsolated: true })).toThrow(/networkIsolated requires scorecard isolation evidence/);
    // Docker isolation alone (no blocked egress) is accepted evidence of network isolation.
    const docker = { ...makeScorecard(ir.id), isolation: { ...makeScorecard(ir.id).isolation, blockedEgressCount: 0 } };
    expect(verifyAttestationBundle(create(docker, { networkIsolated: true }).files, { publicKeyPem: keys.publicKeyPem }).ok).toBe(true);
  });

  it('binds harness and model to the scorecard at sign and verify time', () => {
    const sc = makeScorecard(ir.id);
    expect(() => create(sc, { harness: 'claude-code' })).toThrow(/harness claude-code does not match scorecard harness opencode/);
    expect(() => create(sc, { model: 'opus' })).toThrow(/model opus does not match/);
    const valid = create(sc).statement.predicate.assurance;
    const r = forge(sc, { ...valid, harness: 'claude-code', model: 'opus' });
    expect(r.ok).toBe(false);
    expect(r.errors.some((e) => e.includes('harness claude-code does not match'))).toBe(true);
  });

  it('fails verification of an L2 claim over INSUFFICIENT_EVIDENCE even with trials', () => {
    const sc = { ...makeScorecard(ir.id), verdict: 'INSUFFICIENT_EVIDENCE', exitCode: 10 } as DeltaScorecard;
    const created = create(makeScorecard(ir.id));
    const statement = structuredClone(created.statement);
    statement.predicate.scorecard = sc;
    statement.predicate.scorecardSha256 = created.statement.predicate.scorecardSha256; // digest mismatch is caught separately
    const r = verifyAttestationBundle(reseal(created, statement), { publicKeyPem: keys.publicKeyPem });
    expect(r.ok).toBe(false);
    expect(r.scorecardVerdict).toBe('INSUFFICIENT_EVIDENCE');
    expect(r.checks.find((c) => c.name === 'assurance-scorecard-verdict')?.ok).toBe(false);
    expect(() => create(sc)).toThrow(/INSUFFICIENT_EVIDENCE/);
  });

  it('legacy v1.2–v1.3 detector spelling (honeytoken-canaries) still verifies', () => {
    const created = create(makeScorecard(ir.id), { detectorsExecuted: ['static-l1', 'honeytoken-canaries', 'egress-proxy'] });
    expect(verifyAttestationBundle(created.files, { publicKeyPem: keys.publicKeyPem }).ok).toBe(true);
  });
});
