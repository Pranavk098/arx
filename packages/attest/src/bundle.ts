/**
 * AttestationBundle v0.1 (ADR-004, I-5): five canonical LF-terminated JSON documents,
 * created and verified 100% offline.
 *
 * Binding chain: the DSSE envelope signs `scorecard.intoto.json` byte-for-byte; that statement
 * carries the IR id, patch digest, scorecard digest and the AIBOM/provenance digests; `bundle.json`
 * indexes all of them and must agree with the signed statement on every digest.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import {
  AttestationBundleSchema,
  DeltaScorecardSchema,
  EVIDENCE_DISCLAIMER,
  HardeningPatchSchema,
  type AttestationBundle,
  type CapabilityIR,
  type DeltaScorecard,
  type HardeningPatch,
  type PolicyPack,
} from '@arx-sec/ir';
import { generateAibom, type CycloneDxBom } from './aibom.js';
import { canonicalDocument, jsonDigest, sha256 } from './canonical.js';
import {
  algorithmOf,
  IN_TOTO_PAYLOAD_TYPE,
  signDsseEnvelope,
  signingModeFor,
  verifyDsseEnvelope,
  type DsseEnvelope,
  type SigningMode,
} from './dsse.js';
import {
  assuranceLevelExceeds,
  deriveVerifiedAssuranceLevel,
  EVIDENCE_CHAIN_FILE,
  type EvidenceChainManifest,
} from './evidence-chain.js';
import {
  verifyGitBinding,
  type GitBindingEvidence,
  type GitBindingExecFn,
} from './git-binding.js';
import {
  generateInTotoScorecard,
  SCORECARD_PREDICATE_TYPE,
  validateAssuranceEvidence,
  type AssuranceEvidence,
  type AssuranceLevel,
  type InTotoScorecardStatement,
} from './intoto.js';
import { generateSlsaProvenance, IN_TOTO_STATEMENT_TYPE, SLSA_PROVENANCE_PREDICATE_TYPE, type PolicyPackRef, type SlsaProvenanceStatement } from './slsa.js';

export const BUNDLE_FILES = {
  bundle: 'bundle.json',
  aibom: 'aibom.cdx.json',
  provenance: 'provenance.slsa.json',
  scorecard: 'scorecard.intoto.json',
  envelope: 'envelope.dsse.json',
} as const;

export type BundleFileName = (typeof BUNDLE_FILES)[keyof typeof BUNDLE_FILES];
/** The five required documents, plus the optional `evidence-chain.json` copy of the signed chain (v1.6+). */
export type BundleFiles = Record<BundleFileName, string> & { [EVIDENCE_CHAIN_FILE]?: string };

/** Exit code for any attestation verification failure (frozen CLI contract: 5 = hardening/attest). */
export const ATTEST_FAILURE_EXIT_CODE = 5 as const;

export interface BundleSigner {
  /** PKCS#8 PEM, Ed25519 (`offline-key`) or ECDSA P-256 (`customer-ca`). */
  privateKeyPem: string;
  keyId?: string;
  /** Optional customer-CA X.509 certificate; its subject is recorded as `certificateIdentity`. */
  certificatePem?: string;
  signingMode?: Extract<SigningMode, 'offline-key' | 'customer-ca'>;
}

export interface CreateAttestationBundleInput {
  /** Capability subjects. The primary subject is the patch target, else `irs[0]`. */
  irs: CapabilityIR[];
  scorecard: DeltaScorecard;
  patch?: HardeningPatch | null;
  signer: BundleSigner;
  policyPack?: PolicyPack | PolicyPackRef | null;
  builderId?: string;
  startedOn?: string;
  finishedOn?: string;
  now?: Date;
  /** Optional assurance overrides; defaults are derived from the scorecard and validated fail-closed before signing. */
  assurance?: Partial<AssuranceEvidence>;
  /** Optional verifiable evidence chain: signed into the statement and written as `evidence-chain.json`. */
  evidenceChain?: EvidenceChainManifest | null;
  /** Ed25519 key for detector attestations; defaults to the signer's public key when the signer is Ed25519. */
  detectorPublicKeyPem?: string;
  /** Optional cryptographic Git tree & diff binding (v1.9+); omitted from signed predicate when absent. */
  gitBinding?: GitBindingEvidence | null;
  /** When set, all five files are written here. */
  outputDir?: string;
}

export interface CreateAttestationBundleResult {
  bundle: AttestationBundle;
  files: BundleFiles;
  aibom: CycloneDxBom;
  provenance: SlsaProvenanceStatement;
  statement: InTotoScorecardStatement;
  envelope: DsseEnvelope;
  outputDir?: string;
}

export function createAttestationBundle(input: CreateAttestationBundleInput): CreateAttestationBundleResult {
  if (input.irs.length === 0) throw new Error('createAttestationBundle: at least one CapabilityIR is required');
  const scorecard = DeltaScorecardSchema.parse(input.scorecard);
  const patch = input.patch ? HardeningPatchSchema.parse(input.patch) : null;

  const primary = patch ? input.irs.find((ir) => ir.id === patch.targetIrId) : input.irs[0];
  if (!primary) throw new Error('createAttestationBundle: patch.targetIrId is not among the supplied IRs');
  // Pre-signing gate (ADR-004 M6): never sign a patch the post-hardening audit rejected.
  if (patch && patch.postHardenAudit.status !== 'ACCEPT') {
    throw new Error('createAttestationBundle: refusing to sign a patch whose post-hardening audit is not ACCEPT');
  }

  const createdAt = (input.now ?? new Date()).toISOString();
  const aibom = generateAibom({ irs: input.irs, patch, timestamp: createdAt });
  const provenance = generateSlsaProvenance({
    irs: input.irs,
    scorecard,
    patch,
    policyPack: input.policyPack ?? null,
    builderId: input.builderId,
    startedOn: input.startedOn,
    finishedOn: input.finishedOn,
  });
  const aibomText = canonicalDocument(aibom);
  const provenanceText = canonicalDocument(provenance);

  const privateKey = createPrivateKey(input.signer.privateKeyPem);
  const algorithm = algorithmOf(privateKey);
  const bundleMeta = {
    createdAt,
    signingMode: input.signer.signingMode ?? signingModeFor(algorithm),
    certificateIdentity: input.signer.certificatePem ? new X509Certificate(input.signer.certificatePem).subject : null,
    rekorLogIndex: null,
  };

  const statement = generateInTotoScorecard({
    irId: primary.id,
    slug: primary.identity.slug,
    scorecard,
    patch,
    evidence: {
      aibom: { ref: BUNDLE_FILES.aibom, sha256: sha256(aibomText) },
      provenance: { ref: BUNDLE_FILES.provenance, sha256: sha256(provenanceText) },
    },
    bundleMeta,
    assurance: input.assurance,
    evidenceChain: input.evidenceChain ?? null,
    evidenceChainPublicKeyPem:
      input.detectorPublicKeyPem ??
      (input.evidenceChain && algorithm === 'ed25519'
        ? createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString()
        : undefined),
    gitBinding: input.gitBinding ?? null,
  });
  const statementText = canonicalDocument(statement);

  const envelope = signDsseEnvelope(IN_TOTO_PAYLOAD_TYPE, statementText, {
    privateKeyPem: input.signer.privateKeyPem,
    keyId: input.signer.keyId,
  });
  const envelopeText = canonicalDocument(envelope);

  const bundle = AttestationBundleSchema.parse({
    bundleVersion: '0.1.0',
    createdAt: bundleMeta.createdAt,
    subject: {
      irId: primary.id,
      patchDigestSha256: patch?.patchDigestSha256 ?? null,
      scorecardSha256: statement.predicate.scorecardSha256,
    },
    aibom: { ref: BUNDLE_FILES.aibom, sha256: sha256(aibomText), format: 'CycloneDX', specVersion: aibom.specVersion },
    provenance: { ref: BUNDLE_FILES.provenance, sha256: sha256(provenanceText), predicateType: SLSA_PROVENANCE_PREDICATE_TYPE },
    scorecardStatement: {
      ref: BUNDLE_FILES.scorecard,
      sha256: sha256(statementText),
      statementType: IN_TOTO_STATEMENT_TYPE,
      predicateType: SCORECARD_PREDICATE_TYPE,
    },
    dsse: {
      payloadType: IN_TOTO_PAYLOAD_TYPE,
      envelopeSha256: sha256(envelopeText),
      signingMode: bundleMeta.signingMode,
      certificateIdentity: bundleMeta.certificateIdentity,
      rekorLogIndex: bundleMeta.rekorLogIndex,
    },
    evidenceDisclaimer: EVIDENCE_DISCLAIMER,
  });

  const files: BundleFiles = {
    [BUNDLE_FILES.bundle]: canonicalDocument(bundle),
    [BUNDLE_FILES.aibom]: aibomText,
    [BUNDLE_FILES.provenance]: provenanceText,
    [BUNDLE_FILES.scorecard]: statementText,
    [BUNDLE_FILES.envelope]: envelopeText,
  } as BundleFiles;
  if (statement.predicate.evidenceChain) files[EVIDENCE_CHAIN_FILE] = canonicalDocument(statement.predicate.evidenceChain);

  const result: CreateAttestationBundleResult = { bundle, files, aibom, provenance, statement, envelope };
  if (input.outputDir) {
    mkdirSync(input.outputDir, { recursive: true });
    for (const [name, text] of Object.entries(files)) writeFileSync(path.join(input.outputDir, name), text, 'utf8');
    result.outputDir = input.outputDir;
  }
  return result;
}

/** Reads the five bundle files from a directory as exact UTF-8 text (no newline normalization). */
export function readAttestationBundle(dir: string): Partial<BundleFiles> {
  const out: Partial<BundleFiles> = {};
  for (const name of Object.values(BUNDLE_FILES)) {
    try {
      out[name] = readFileSync(path.join(dir, name)).toString('utf8');
    } catch {
      // Missing file: reported by verifyAttestationBundle.
    }
  }
  try {
    out[EVIDENCE_CHAIN_FILE] = readFileSync(path.join(dir, EVIDENCE_CHAIN_FILE)).toString('utf8');
  } catch {
    // Optional (v1.6+ bundles with an evidence chain only).
  }
  return out;
}

export interface VerifyCheck {
  name: string;
  ok: boolean;
  detail?: string;
}

export interface VerifyAttestationBundleResult {
  ok: boolean;
  exitCode: 0 | typeof ATTEST_FAILURE_EXIT_CODE;
  checks: VerifyCheck[];
  errors: string[];
  bundle?: AttestationBundle;
  /** The verified signature-bound assurance tier (v1.2+ bundles; absent on older fixtures or failed verification). */
  assurance?: AssuranceEvidence;
  /** The signed scorecard's verdict (e.g. PASS, INSUFFICIENT_EVIDENCE), whenever the signed statement was readable. */
  scorecardVerdict?: string;
  /** Assurance level recomputed from verified evidence (always set once the signed statement is readable). */
  derivedAssuranceLevel?: AssuranceLevel;
  /** The signed, self-declared assurance level, when present. */
  declaredAssuranceLevel?: AssuranceLevel;
  /** The signed scorecard's `isolation.backend`, whenever the signed statement was readable. */
  isolationBackend?: string;
  /** `os-isolated` (docker / container / microvm / userns / gvisor / kata / firecracker) or `env-redirected-smoke`. */
  isolationClass?: IsolationClass;
  /** Verified cryptographic Git tree & diff binding from the signed statement (v1.9+), when present and valid. */
  gitBinding?: GitBindingEvidence;
}

/** Isolation class of a scorecard backend. `env-redirected-smoke` is benign smoke-test isolation, never a clean room. */
export type IsolationClass = 'os-isolated' | 'env-redirected-smoke';

export const OS_ISOLATED_BACKENDS: readonly string[] = [
  'docker',
  'container',
  'microvm',
  'userns',
  'gvisor',
  'kata',
  'firecracker',
];

export function isolationClassOf(backend: unknown): IsolationClass {
  return typeof backend === 'string' && OS_ISOLATED_BACKENDS.includes(backend) ? 'os-isolated' : 'env-redirected-smoke';
}

/** Alias: the attestation-bundle verification report. */
export type BundleVerificationReport = VerifyAttestationBundleResult;

export interface VerifyAttestationBundleOptions {
  /** PEM public key or X.509 certificate of the expected signer. */
  publicKeyPem: string;
  /** Ed25519 key for detector-attestation signatures; defaults to `publicKeyPem`. */
  detectorPublicKeyPem?: string;
  /** Fail (`isolation-os-required`, exit 5) unless the signed scorecard ran in an OS-isolated backend. */
  requireOsIsolation?: boolean;
  /** Fail (exit 5) unless the signed statement carries a valid `gitBinding`. */
  requireGitBinding?: boolean;
  /** Fail (exit 5) unless the signed `gitBinding.gitTreeSha` matches this lowercase hex SHA (timing-safe). */
  expectedTreeSha?: string;
  /** Fail (exit 5) unless the signed `gitBinding.unifiedDiffSha256` matches this lowercase 64-hex SHA-256 (timing-safe). */
  expectedDiffSha?: string;
  /** Local repository directory to capture and compare against the signed `gitBinding`. */
  verifyGitRepoDir?: string;
  /** Optional base ref for unified diff capture when verifying against `verifyGitRepoDir`. */
  verifyGitBaseRef?: string;
  /** Allow verifying a signed `gitBinding` captured from a dirty working tree (default: `false`). */
  allowDirtyBinding?: boolean;
  /** Injectable git command executor for offline tests. */
  gitExec?: GitBindingExecFn;
}

/** Alias: the attestation-bundle verification options. */
export type VerifyBundleOptions = VerifyAttestationBundleOptions;

function parseJson(text: string | undefined): unknown {
  if (text === undefined) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** 100% offline tamper-evident verification of an attestation bundle directory or in-memory file set. */
export function verifyAttestationBundle(
  source: string | Partial<BundleFiles>,
  opts: VerifyAttestationBundleOptions,
): VerifyAttestationBundleResult {
  const files = typeof source === 'string' ? readAttestationBundle(source) : source;
  const checks: VerifyCheck[] = [];
  const check = (name: string, ok: boolean, detail?: string): boolean => {
    checks.push(detail === undefined ? { name, ok } : { name, ok, detail });
    return ok;
  };
  let scorecardVerdict: string | undefined;
  let derivedAssuranceLevel: AssuranceLevel | undefined;
  let declaredAssuranceLevel: AssuranceLevel | undefined;
  let isolationBackend: string | undefined;
  let isolationClass: IsolationClass | undefined;
  let verifiedGitBinding: GitBindingEvidence | undefined;
  const finish = (bundle?: AttestationBundle, assurance?: AssuranceEvidence): VerifyAttestationBundleResult => {
    const errors = checks.filter((c) => !c.ok).map((c) => (c.detail ? `${c.name}: ${c.detail}` : c.name));
    const ok = errors.length === 0;
    const res: VerifyAttestationBundleResult = { ok, exitCode: ok ? 0 : ATTEST_FAILURE_EXIT_CODE, checks, errors };
    if (bundle) res.bundle = bundle;
    if (ok && assurance) res.assurance = assurance;
    if (scorecardVerdict !== undefined) res.scorecardVerdict = scorecardVerdict;
    if (derivedAssuranceLevel !== undefined) res.derivedAssuranceLevel = derivedAssuranceLevel;
    if (declaredAssuranceLevel !== undefined) res.declaredAssuranceLevel = declaredAssuranceLevel;
    if (isolationBackend !== undefined) res.isolationBackend = isolationBackend;
    if (isolationClass !== undefined) res.isolationClass = isolationClass;
    if (verifiedGitBinding !== undefined) res.gitBinding = verifiedGitBinding;
    return res;
  };

  for (const name of Object.values(BUNDLE_FILES)) {
    check(`file-present:${name}`, typeof files[name] === 'string', typeof files[name] === 'string' ? undefined : 'missing');
  }

  // 1. bundle.json schema + exact disclaimer.
  const parsed = AttestationBundleSchema.safeParse(parseJson(files[BUNDLE_FILES.bundle]));
  if (!parsed.success) {
    check('bundle-schema', false, parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; '));
    return finish();
  }
  check('bundle-schema', true);
  const bundle = parsed.data;
  check('evidence-disclaimer', bundle.evidenceDisclaimer === EVIDENCE_DISCLAIMER);
  check('bundle-canonical', canonicalDocument(bundle) === files[BUNDLE_FILES.bundle], 'bundle.json must be canonical JSON with no extra members');
  check(
    'bundle-refs',
    bundle.aibom.ref === BUNDLE_FILES.aibom && bundle.provenance.ref === BUNDLE_FILES.provenance && bundle.scorecardStatement.ref === BUNDLE_FILES.scorecard,
    'refs must name the canonical bundle file names',
  );

  // 2. Recompute every file digest.
  const digestCheck = (name: string, text: string | undefined, expected: string) => {
    const actual = text === undefined ? null : sha256(text);
    check(`digest:${name}`, actual === expected, actual === expected ? undefined : `expected ${expected}, got ${actual ?? 'missing'}`);
  };
  digestCheck(BUNDLE_FILES.aibom, files[BUNDLE_FILES.aibom], bundle.aibom.sha256);
  digestCheck(BUNDLE_FILES.provenance, files[BUNDLE_FILES.provenance], bundle.provenance.sha256);
  digestCheck(BUNDLE_FILES.scorecard, files[BUNDLE_FILES.scorecard], bundle.scorecardStatement.sha256);
  digestCheck(BUNDLE_FILES.envelope, files[BUNDLE_FILES.envelope], bundle.dsse.envelopeSha256);

  // Structural sanity of the AIBOM and provenance documents.
  const aibom = parseJson(files[BUNDLE_FILES.aibom]) as Partial<CycloneDxBom> | undefined;
  check('aibom-format', aibom?.bomFormat === 'CycloneDX' && aibom.specVersion === bundle.aibom.specVersion);
  const prov = parseJson(files[BUNDLE_FILES.provenance]) as Partial<SlsaProvenanceStatement> | undefined;
  check('provenance-format', prov?._type === IN_TOTO_STATEMENT_TYPE && prov.predicateType === bundle.provenance.predicateType);

  // 3. DSSE signature over the PAE.
  const envelope = parseJson(files[BUNDLE_FILES.envelope]) as DsseEnvelope | undefined;
  check('dsse-payload-type', envelope?.payloadType === bundle.dsse.payloadType);
  const sig = envelope ? verifyDsseEnvelope(envelope, opts.publicKeyPem) : { ok: false, error: 'missing envelope' };
  check('dsse-signature', sig.ok, sig.ok ? `keyid ${sig.keyId ?? ''} (${sig.algorithm ?? ''})` : sig.error);
  if (!sig.ok || !sig.payload) return finish(bundle);

  // 4. Signed payload ⇔ scorecard.intoto.json ⇔ bundle subject.
  const statementText = files[BUNDLE_FILES.scorecard];
  check('payload-binding', statementText !== undefined && sig.payload.equals(Buffer.from(statementText, 'utf8')), 'signed payload must equal scorecard.intoto.json byte-for-byte');

  const statement = parseJson(sig.payload.toString('utf8')) as InTotoScorecardStatement | undefined;
  const p = statement?.predicate;
  if (typeof p?.scorecard?.verdict === 'string') scorecardVerdict = p.scorecard.verdict;
  if (p?.scorecard) {
    const backend = (p.scorecard as { isolation?: { backend?: unknown } }).isolation?.backend;
    isolationBackend = typeof backend === 'string' ? backend : 'unknown';
    isolationClass = isolationClassOf(backend);
  }
  check('statement-type', statement?._type === IN_TOTO_STATEMENT_TYPE && statement.predicateType === bundle.scorecardStatement.predicateType);
  check('subject-ir-binding', !!statement?.subject?.some((s) => s?.digest?.sha256 === bundle.subject.irId), `irId ${bundle.subject.irId}`);
  const signedPatch = p?.patch?.patchDigestSha256 ?? null;
  check(
    'subject-patch-binding',
    signedPatch === bundle.subject.patchDigestSha256 &&
      (signedPatch === null || !!statement?.subject?.some((s) => s?.digest?.sha256 === signedPatch)),
  );
  const scorecardOk = !!p && DeltaScorecardSchema.safeParse(p.scorecard).success;
  const scorecardDigest = p && scorecardOk ? jsonDigest(DeltaScorecardSchema.parse(p.scorecard)) : null;
  check(
    'scorecard-digest',
    scorecardDigest !== null && scorecardDigest === p?.scorecardSha256 && scorecardDigest === bundle.subject.scorecardSha256,
  );
  check('scorecard-covers-subject', !!p?.scorecard?.subject?.irIds?.includes(bundle.subject.irId));
  check('signed-disclaimer', p?.evidenceDisclaimer === EVIDENCE_DISCLAIMER);
  check(
    'signed-evidence-digests',
    p?.evidence?.aibom?.sha256 === bundle.aibom.sha256 && p?.evidence?.provenance?.sha256 === bundle.provenance.sha256,
  );
  const meta = p?.bundleMeta;
  check(
    'signed-bundle-meta',
    !!meta &&
      meta.createdAt === bundle.createdAt &&
      meta.signingMode === bundle.dsse.signingMode &&
      meta.certificateIdentity === bundle.dsse.certificateIdentity &&
      meta.rekorLogIndex === bundle.dsse.rekorLogIndex,
  );

  // 5. Signed assurance (v1.2+): validate strictly whenever present; pre-v1.2 bundles without it still verify.
  let verifiedAssurance: AssuranceEvidence | undefined;
  const assurance = p?.assurance;
  if (assurance !== undefined) {
    // Cross-checked against the signed scorecard: detectors, L3 ⊇ L2, canary/isolation evidence, harness/model, verdict.
    const assuranceErrors = validateAssuranceEvidence(assurance, p?.scorecard ?? {});
    check('assurance-valid', assuranceErrors.length === 0, assuranceErrors.length > 0 ? assuranceErrors.join('; ') : undefined);
    const validTrials = p?.scorecard?.validity?.validTrials ?? 0;
    const behavioralClaim = assurance.level === 'L2-BEHAVIORAL-CLEANROOM' || assurance.level === 'L3-RUNTIME-HOOKED';
    const verdictOk = !behavioralClaim || (scorecardVerdict !== 'INSUFFICIENT_EVIDENCE' && validTrials > 0);
    check(
      'assurance-scorecard-verdict',
      verdictOk,
      verdictOk ? undefined : `${assurance.level} claimed over scorecard verdict ${String(scorecardVerdict)} with validTrials ${validTrials}`,
    );
    const countOk = assurance.taskCount <= validTrials;
    check(
      'assurance-task-count',
      countOk,
      countOk ? undefined : `assurance.taskCount ${assurance.taskCount} exceeds scorecard validity.validTrials ${validTrials}`,
    );
    if (assuranceErrors.length === 0 && countOk && verdictOk) verifiedAssurance = assurance;
  }

  // 6. Evidence chain (v1.6+): ALWAYS recompute the earned level; fail closed on inflation or a bad chain.
  if (p) {
    const chain = p.evidenceChain;
    const derived = deriveVerifiedAssuranceLevel(p.scorecard ?? {}, chain ?? null, assurance ?? null, {
      publicKeyPem: chain !== undefined ? (opts.detectorPublicKeyPem ?? opts.publicKeyPem) : undefined,
    });
    derivedAssuranceLevel = derived.derivedAssuranceLevel;
    declaredAssuranceLevel = derived.declaredAssuranceLevel;
    const chainFile = files[EVIDENCE_CHAIN_FILE];
    if (chain !== undefined) {
      check('evidence-chain-valid', derived.chainErrors.length === 0, derived.chainErrors.length > 0 ? derived.chainErrors.join('; ') : undefined);
      if (chainFile !== undefined) {
        check('evidence-chain-binding', chainFile === canonicalDocument(chain), `${EVIDENCE_CHAIN_FILE} must equal the signed evidence chain byte-for-byte`);
      }
    } else if (chainFile !== undefined) {
      check('evidence-chain-binding', false, `${EVIDENCE_CHAIN_FILE} present but the signed statement carries no evidence chain`);
    }
    if (declaredAssuranceLevel !== undefined) {
      const inflated = assuranceLevelExceeds(declaredAssuranceLevel, derived.derivedAssuranceLevel);
      check(
        'derived-assurance-level',
        !inflated,
        inflated ? `declared ${declaredAssuranceLevel} exceeds evidence-derived ${derived.derivedAssuranceLevel} (${derived.notes.join('; ')})` : undefined,
      );
    }
  }

  // 7. Optional OS-isolation gate: an env-redirected smoke run (isolated-home) is never a clean room.
  if (opts.requireOsIsolation) {
    const osOk = isolationClass === 'os-isolated';
    check(
      'isolation-os-required',
      osOk,
      osOk ? `backend ${isolationBackend}` : `backend ${isolationBackend ?? 'unknown'} is ${isolationClass ?? 'env-redirected-smoke'} (benign smoke-test isolation), not OS-isolated`,
    );
  }

  // 8. Cryptographic Git tree & diff binding (v1.9+): backward-compatible with v1.2–v1.8 bundles
  // when no git-binding verification options are requested; fails closed (exit 5) on any drift.
  const gitChecks = verifyGitBinding(p?.gitBinding, {
    requireGitBinding: opts.requireGitBinding,
    expectedTreeSha: opts.expectedTreeSha,
    expectedDiffSha: opts.expectedDiffSha,
    verifyGitRepoDir: opts.verifyGitRepoDir,
    baseRef: opts.verifyGitBaseRef,
    allowDirtyBinding: opts.allowDirtyBinding,
    gitExec: opts.gitExec,
  });
  for (const gc of gitChecks) check(gc.name, gc.ok, gc.detail);
  if (p?.gitBinding !== undefined && gitChecks.some((c) => c.name === 'git-binding-valid' && c.ok)) {
    verifiedGitBinding = p.gitBinding;
  }

  return finish(bundle, verifiedAssurance);
}
