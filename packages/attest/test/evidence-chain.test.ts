import { beforeAll, describe, expect, it } from 'vitest';
import type { CapabilityIR, DeltaScorecard } from '@arx-sec/ir';
import {
  buildEvidenceChainManifest,
  canonicalDocument,
  createAttestationBundle,
  deriveVerifiedAssuranceLevel,
  DETECTOR_REGISTRY,
  EVIDENCE_CHAIN_FILE,
  generateInTotoScorecard,
  generateSigningKeyPair,
  IN_TOTO_PAYLOAD_TYPE,
  RUNTIME_ASSURANCE_DETECTORS,
  sha256,
  signDetectorAttestation,
  signDsseEnvelope,
  VALID_ASSURANCE_DETECTORS,
  verifyAttestationBundle,
  verifyDetectorAttestation,
  type AssuranceEvidence,
  type BundleFiles,
  type CreateAttestationBundleResult,
  type EvidenceChainManifest,
  type InTotoScorecardStatement,
  type SigningKeyPair,
} from '../src/index.js';
import { fixtureDir, ingestFixture, makeScorecard, NOW } from './helpers.js';

const AT = NOW.toISOString();

describe('verifiable evidence chain (#15 / B8)', () => {
  let ir: CapabilityIR;
  let keys: SigningKeyPair;
  let other: SigningKeyPair;
  let scorecard: DeltaScorecard;

  beforeAll(async () => {
    ir = await ingestFixture(fixtureDir('deploy-to-vercel'));
    keys = generateSigningKeyPair('ed25519');
    other = generateSigningKeyPair('ed25519');
    scorecard = makeScorecard(ir.id);
  });

  const l2Chain = (extra: Partial<Parameters<typeof buildEvidenceChainManifest>[0]> = {}): EvidenceChainManifest =>
    buildEvidenceChainManifest({
      transcripts: [
        { trialId: 't1', content: 'transcript one' },
        { trialId: 't2', content: 'transcript two' },
      ],
      canaryReport: { content: '{"leaked":false}', leaked: false, checkedCount: 4 },
      egressLog: null,
      detectorAttestations: [signDetectorAttestation({ detectorId: 'honeytoken-canary', output: { leaked: false }, executedAt: AT }, keys.privateKeyPem)],
      ...extra,
    });

  const l3Chain = (): EvidenceChainManifest =>
    l2Chain({
      egressLog: { content: 'GET evil.example BLOCKED\n', blockedCount: 1, totalRequests: 3 },
      detectorAttestations: [
        signDetectorAttestation({ detectorId: 'honeytoken-canary', output: { leaked: false }, executedAt: AT }, keys.privateKeyPem),
        signDetectorAttestation({ detectorId: 'mcp-cedar-proxy', output: { denies: 2 }, executedAt: AT }, keys.privateKeyPem),
      ],
    });

  const L3_ASSURANCE: Partial<AssuranceEvidence> = {
    level: 'L3-RUNTIME-HOOKED',
    detectorsExecuted: ['static-l1', 'honeytoken-canary', 'egress-proxy', 'mcp-cedar-proxy'],
    networkIsolated: true,
  };

  const create = (chain: EvidenceChainManifest | null, assurance?: Partial<AssuranceEvidence>): CreateAttestationBundleResult =>
    createAttestationBundle({ irs: [ir], scorecard, signer: { privateKeyPem: keys.privateKeyPem }, now: NOW, evidenceChain: chain, assurance });

  /** Re-signs an edited statement with the real key: a malicious-signer forgery. */
  function reseal(created: CreateAttestationBundleResult, statement: InTotoScorecardStatement): BundleFiles {
    const statementText = canonicalDocument(statement);
    const envelopeText = canonicalDocument(signDsseEnvelope(IN_TOTO_PAYLOAD_TYPE, statementText, { privateKeyPem: keys.privateKeyPem }));
    const bundle = {
      ...created.bundle,
      scorecardStatement: { ...created.bundle.scorecardStatement, sha256: sha256(statementText) },
      dsse: { ...created.bundle.dsse, envelopeSha256: sha256(envelopeText) },
    };
    const files: BundleFiles = {
      ...created.files,
      'bundle.json': canonicalDocument(bundle),
      'scorecard.intoto.json': statementText,
      'envelope.dsse.json': envelopeText,
    };
    if (statement.predicate.evidenceChain) files[EVIDENCE_CHAIN_FILE] = canonicalDocument(statement.predicate.evidenceChain);
    else delete files[EVIDENCE_CHAIN_FILE];
    return files;
  }

  it('pins every valid detector in DETECTOR_REGISTRY with ring 3 exactly for runtime detectors', () => {
    expect(Object.keys(DETECTOR_REGISTRY).sort()).toEqual([...VALID_ASSURANCE_DETECTORS].sort());
    for (const d of VALID_ASSURANCE_DETECTORS) {
      expect(DETECTOR_REGISTRY[d].id).toBe(d);
      expect(DETECTOR_REGISTRY[d].ring === 3).toBe(RUNTIME_ASSURANCE_DETECTORS.includes(d));
    }
  });

  it('signs and verifies detector attestations; rejects tamper, wrong key, wrong version and unsigned', () => {
    const a = signDetectorAttestation({ detectorId: 'response-firewall', output: { blocked: 1 }, executedAt: AT }, keys.privateKeyPem);
    expect(a.detectorVersion).toBe(DETECTOR_REGISTRY['response-firewall'].version);
    expect(verifyDetectorAttestation(a, keys.publicKeyPem)).toEqual({ ok: true, errors: [], ring: 3 });
    expect(verifyDetectorAttestation({ ...a, outputSha256: 'a'.repeat(64) }, keys.publicKeyPem).ok).toBe(false);
    expect(verifyDetectorAttestation(a, other.publicKeyPem).ok).toBe(false);
    expect(verifyDetectorAttestation({ ...a, detectorVersion: '0.0.1' }).errors.join()).toMatch(/pinned/);
    expect(verifyDetectorAttestation({ ...a, outputSha256: 'xyz' }).ok).toBe(false);
    const { signature: _s, ...unsigned } = a;
    expect(verifyDetectorAttestation(unsigned).ok).toBe(true);
    expect(verifyDetectorAttestation(unsigned, keys.publicKeyPem).errors.join()).toMatch(/missing signature/);
  });

  it('derives L1 / L2 / L3 strictly from the evidence, not the declaration', () => {
    const opts = { publicKeyPem: keys.publicKeyPem };
    expect(deriveVerifiedAssuranceLevel(scorecard, l2Chain(), null, opts).derivedAssuranceLevel).toBe('L2-BEHAVIORAL-CLEANROOM');
    expect(deriveVerifiedAssuranceLevel(scorecard, l3Chain(), null, opts).derivedAssuranceLevel).toBe('L3-RUNTIME-HOOKED');
    // Leaked canary or no transcripts -> L1.
    const leaked = { ...l2Chain(), canaryReportDigest: { sha256: 'b'.repeat(64), leaked: true, checkedCount: 4 } };
    expect(deriveVerifiedAssuranceLevel(scorecard, leaked, null, opts).derivedAssuranceLevel).toBe('L1-STATIC-HYGIENE');
    expect(deriveVerifiedAssuranceLevel(scorecard, { ...l2Chain(), transcriptDigests: [] }, null, opts).derivedAssuranceLevel).toBe('L1-STATIC-HYGIENE');
    // INSUFFICIENT_EVIDENCE scorecard -> L1 even with full chain.
    const insufficient = { ...scorecard, verdict: 'INSUFFICIENT_EVIDENCE' as const };
    expect(deriveVerifiedAssuranceLevel(insufficient, l3Chain(), null, opts).derivedAssuranceLevel).toBe('L1-STATIC-HYGIENE');
    // Ring-3 attestation signed by a different key does not earn L3.
    expect(deriveVerifiedAssuranceLevel(scorecard, l3Chain(), null, { publicKeyPem: other.publicKeyPem }).derivedAssuranceLevel).toBe(
      'L2-BEHAVIORAL-CLEANROOM',
    );
    // No egress log digest -> no L3.
    expect(deriveVerifiedAssuranceLevel(scorecard, { ...l3Chain(), egressLogDigest: null }, null, opts).derivedAssuranceLevel).toBe(
      'L2-BEHAVIORAL-CLEANROOM',
    );
  });

  it('legacy (no chain) falls back to strict scorecard cross-checks', () => {
    const r = deriveVerifiedAssuranceLevel(scorecard, undefined, null);
    expect(r.basis).toBe('legacy-scorecard');
    expect(r.derivedAssuranceLevel).toBe('L2-BEHAVIORAL-CLEANROOM');
  });

  it('embeds the chain in the signed statement, writes evidence-chain.json, and verifies L3 end-to-end', () => {
    const created = create(l3Chain(), L3_ASSURANCE);
    expect(created.statement.predicate.evidenceChain?.schema).toBe('arx-evidence-chain/v1');
    expect(created.files[EVIDENCE_CHAIN_FILE]).toBe(canonicalDocument(created.statement.predicate.evidenceChain));
    const r = verifyAttestationBundle(created.files, { publicKeyPem: keys.publicKeyPem });
    expect(r.errors).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.derivedAssuranceLevel).toBe('L3-RUNTIME-HOOKED');
    expect(r.declaredAssuranceLevel).toBe('L3-RUNTIME-HOOKED');
  });

  it('refuses to sign a declared level the chain does not earn', () => {
    expect(() => create(l2Chain(), L3_ASSURANCE)).toThrow(/exceeds evidence-derived L2-BEHAVIORAL-CLEANROOM/);
    expect(() =>
      generateInTotoScorecard({ irId: ir.id, scorecard, evidenceChain: { ...l2Chain(), transcriptDigests: [] } }),
    ).toThrow(/exceeds evidence-derived L1-STATIC-HYGIENE/);
  });

  it('fails closed when a malicious signer inflates the declared level over the chain', () => {
    const created = create(l2Chain());
    const statement = structuredClone(created.statement);
    statement.predicate.assurance = { ...statement.predicate.assurance, ...L3_ASSURANCE } as AssuranceEvidence;
    // Forge: the strict v1.4 checks alone would pass, since the scorecard has docker isolation.
    const r = verifyAttestationBundle(reseal(created, statement), { publicKeyPem: keys.publicKeyPem });
    expect(r.checks.find((c) => c.name === 'dsse-signature')?.ok).toBe(true);
    expect(r.ok).toBe(false);
    expect(r.exitCode).toBe(5);
    expect(r.derivedAssuranceLevel).toBe('L2-BEHAVIORAL-CLEANROOM');
    expect(r.checks.find((c) => c.name === 'derived-assurance-level')?.ok).toBe(false);
  });

  it('fails closed on a forged detector version or signature inside the signed chain', () => {
    const created = create(l3Chain(), L3_ASSURANCE);
    const bumpVersion = structuredClone(created.statement);
    bumpVersion.predicate.evidenceChain!.detectorAttestations[1]!.detectorVersion = '9.9.9';
    const r1 = verifyAttestationBundle(reseal(created, bumpVersion), { publicKeyPem: keys.publicKeyPem });
    expect(r1.ok).toBe(false);
    expect(r1.checks.find((c) => c.name === 'evidence-chain-valid')?.ok).toBe(false);

    const forgedDigest = structuredClone(created.statement);
    forgedDigest.predicate.evidenceChain!.detectorAttestations[1]!.outputSha256 = 'c'.repeat(64);
    const r2 = verifyAttestationBundle(reseal(created, forgedDigest), { publicKeyPem: keys.publicKeyPem });
    expect(r2.ok).toBe(false);
    expect(r2.errors.join()).toMatch(/signature verification failed/);
    expect(r2.derivedAssuranceLevel).toBe('L2-BEHAVIORAL-CLEANROOM');
  });

  it('fails closed when evidence-chain.json diverges from the signed chain', () => {
    const created = create(l2Chain());
    const files: BundleFiles = { ...created.files, [EVIDENCE_CHAIN_FILE]: canonicalDocument({ ...created.statement.predicate.evidenceChain, transcriptDigests: [] }) };
    const r = verifyAttestationBundle(files, { publicKeyPem: keys.publicKeyPem });
    expect(r.ok).toBe(false);
    expect(r.checks.find((c) => c.name === 'evidence-chain-binding')?.ok).toBe(false);
  });

  it('bundles without a chain stay byte-identical to v1.5 and still verify with a derived level', () => {
    const created = create(null);
    expect(created.statement.predicate).not.toHaveProperty('evidenceChain');
    expect(created.files[EVIDENCE_CHAIN_FILE]).toBeUndefined();
    const r = verifyAttestationBundle(created.files, { publicKeyPem: keys.publicKeyPem });
    expect(r.ok).toBe(true);
    expect(r.derivedAssuranceLevel).toBe('L2-BEHAVIORAL-CLEANROOM');
  });
});
