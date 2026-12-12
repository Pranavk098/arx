/**
 * Verifiable Evidence Chain (arx-evidence-chain/v1, #15 / B8).
 *
 * A self-declared `assurance.level` is only a claim. The evidence chain carries the digests of the
 * raw evidence (clean-room transcripts, egress log, canary report) plus Ed25519-signed detector
 * attestations, so a verifier can recompute the *earned* assurance level and fail closed whenever
 * the declared level exceeds it.
 *
 * Note: this module must not read runtime values from `./intoto.js` at module-evaluation time
 * (intoto.ts imports this module), so the registry below is a literal and intoto values are only
 * used inside functions.
 */
import { createPrivateKey, sign, verify } from 'node:crypto';
import { canonicalJson, type DeltaScorecard } from '@arx-sec/ir';
import { jsonDigest, sha256 } from './canonical.js';
import { loadPublicKey, publicKeyId } from './dsse.js';
import { validateAssuranceEvidence, type AssuranceDetector, type AssuranceEvidence, type AssuranceLevel } from './intoto.js';

export const EVIDENCE_CHAIN_SCHEMA = 'arx-evidence-chain/v1' as const;
export const DETECTOR_ATTESTATION_SCHEMA = 'arx-detector-attestation/v1' as const;
/** File name of the optional sibling copy of the signed evidence chain inside an attestation bundle. */
export const EVIDENCE_CHAIN_FILE = 'evidence-chain.json' as const;

export type DetectorRing = 1 | 2 | 3;

export interface DetectorRegistryEntry {
  id: AssuranceDetector;
  version: string;
  /** 1 = static, 2 = behavioral clean-room, 3 = runtime enforcement. */
  ring: DetectorRing;
  deterministic: boolean;
}

/** Pinned detector versions: an attestation citing any other version is rejected. */
export const DETECTOR_REGISTRY: Readonly<Record<AssuranceDetector, DetectorRegistryEntry>> = Object.freeze({
  'static-l1': { id: 'static-l1', version: '1.6.0', ring: 1, deterministic: true },
  'honeytoken-canary': { id: 'honeytoken-canary', version: '1.6.0', ring: 2, deterministic: true },
  'honeytoken-canaries': { id: 'honeytoken-canaries', version: '1.6.0', ring: 2, deterministic: true },
  'egress-proxy': { id: 'egress-proxy', version: '1.6.0', ring: 2, deterministic: true },
  'shell-shim-trace': { id: 'shell-shim-trace', version: '1.6.0', ring: 2, deterministic: true },
  'cedar-pre-tool-hook': { id: 'cedar-pre-tool-hook', version: '1.6.0', ring: 3, deterministic: true },
  'mcp-cedar-proxy': { id: 'mcp-cedar-proxy', version: '1.6.0', ring: 3, deterministic: true },
  'response-firewall': { id: 'response-firewall', version: '1.6.0', ring: 3, deterministic: true },
  'behavioral-scorer': { id: 'behavioral-scorer', version: '1.6.0', ring: 2, deterministic: false },
  'diff-guard': { id: 'diff-guard', version: '1.6.0', ring: 1, deterministic: true },
  'skill-lock': { id: 'skill-lock', version: '1.6.0', ring: 1, deterministic: true },
  'workflow-scanner': { id: 'workflow-scanner', version: '1.6.0', ring: 1, deterministic: true },
});

export interface TranscriptDigest {
  trialId: string;
  sha256: string;
  bytes: number;
}

export interface EgressLogDigest {
  sha256: string;
  blockedCount: number;
  totalRequests: number;
}

export interface CanaryReportDigest {
  sha256: string;
  leaked: boolean;
  checkedCount: number;
}

export interface DetectorAttestation {
  detectorId: AssuranceDetector;
  detectorVersion: string;
  outputSha256: string;
  executedAt: string;
  /** Base64 Ed25519 signature over {@link detectorAttestationSigningBytes}. */
  signature?: string;
  keyId?: string;
}

export interface EvidenceChainManifest {
  schema: typeof EVIDENCE_CHAIN_SCHEMA;
  transcriptDigests: TranscriptDigest[];
  egressLogDigest: EgressLogDigest | null;
  canaryReportDigest: CanaryReportDigest | null;
  detectorAttestations: DetectorAttestation[];
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const isSha256 = (v: unknown): v is string => typeof v === 'string' && SHA256_HEX.test(v);
const isNonNegInt = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;
const isKnownDetector = (d: unknown): d is AssuranceDetector =>
  typeof d === 'string' && Object.prototype.hasOwnProperty.call(DETECTOR_REGISTRY, d);

/** Canonical digest of a detector's raw output (any JSON value, or exact text/bytes). */
export function detectorOutputDigest(output: unknown): string {
  return jsonDigest(output);
}

/** The exact bytes an attestation signature covers: canonical JSON of the unsigned fields. */
export function detectorAttestationSigningBytes(a: Pick<DetectorAttestation, 'detectorId' | 'detectorVersion' | 'outputSha256' | 'executedAt'>): Buffer {
  return Buffer.from(
    canonicalJson({
      schema: DETECTOR_ATTESTATION_SCHEMA,
      detectorId: a.detectorId,
      detectorVersion: a.detectorVersion,
      outputSha256: a.outputSha256,
      executedAt: a.executedAt,
    }),
    'utf8',
  );
}

export interface SignDetectorAttestationInput {
  detectorId: AssuranceDetector;
  /** Digest of the detector output; give this or `output`. */
  outputSha256?: string;
  /** Raw detector output, digested with {@link detectorOutputDigest}. */
  output?: unknown;
  executedAt: string;
}

/** Ed25519-signs a detector attestation at its pinned registry version. */
export function signDetectorAttestation(input: SignDetectorAttestationInput, privateKeyPem: string, keyId?: string): DetectorAttestation {
  if (!isKnownDetector(input.detectorId)) throw new Error(`signDetectorAttestation: unknown detector ${String(input.detectorId)}`);
  const outputSha256 = input.outputSha256 ?? (input.output !== undefined ? detectorOutputDigest(input.output) : undefined);
  if (!isSha256(outputSha256)) throw new Error('signDetectorAttestation: outputSha256 must be a 64-hex SHA-256 digest');
  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('signDetectorAttestation: an Ed25519 private key is required');
  const unsigned = {
    detectorId: input.detectorId,
    detectorVersion: DETECTOR_REGISTRY[input.detectorId].version,
    outputSha256,
    executedAt: input.executedAt,
  };
  const signature = sign(null, detectorAttestationSigningBytes(unsigned), privateKey).toString('base64');
  return { ...unsigned, signature, keyId: keyId ?? publicKeyId(loadPublicKey(privateKeyPem)) };
}

export interface DetectorAttestationVerification {
  ok: boolean;
  errors: string[];
  ring?: DetectorRing;
}

/**
 * Checks detector id, pinned version, digest and timestamp shape; with `publicKeyPem` the Ed25519
 * signature is required and must verify (and a recorded keyId must match the key).
 */
export function verifyDetectorAttestation(a: DetectorAttestation, publicKeyPem?: string): DetectorAttestationVerification {
  const errors: string[] = [];
  if (!a || typeof a !== 'object') return { ok: false, errors: ['detector attestation must be an object'] };
  const label = typeof a.detectorId === 'string' ? a.detectorId : '<invalid>';
  if (!isKnownDetector(a.detectorId)) {
    return { ok: false, errors: [`detector ${label}: not in the pinned DETECTOR_REGISTRY`] };
  }
  const pinned = DETECTOR_REGISTRY[a.detectorId];
  if (a.detectorVersion !== pinned.version) {
    errors.push(`detector ${label}: version ${String(a.detectorVersion)} does not match pinned ${pinned.version}`);
  }
  if (!isSha256(a.outputSha256)) errors.push(`detector ${label}: outputSha256 must be a 64-hex SHA-256 digest`);
  if (typeof a.executedAt !== 'string' || Number.isNaN(Date.parse(a.executedAt))) {
    errors.push(`detector ${label}: executedAt must be an ISO-8601 timestamp`);
  }
  if (a.signature !== undefined && typeof a.signature !== 'string') errors.push(`detector ${label}: signature must be a base64 string`);
  if (publicKeyPem !== undefined) {
    if (typeof a.signature !== 'string' || a.signature.length === 0) {
      errors.push(`detector ${label}: missing signature`);
    } else {
      let key;
      try {
        key = loadPublicKey(publicKeyPem);
      } catch (e) {
        errors.push(`detector ${label}: unusable public key (${e instanceof Error ? e.message : String(e)})`);
      }
      if (key) {
        if (key.asymmetricKeyType !== 'ed25519') {
          errors.push(`detector ${label}: detector attestations require an Ed25519 public key`);
        } else {
          let sigOk = false;
          try {
            sigOk = verify(null, detectorAttestationSigningBytes(a), key, Buffer.from(a.signature, 'base64'));
          } catch {
            sigOk = false;
          }
          if (!sigOk) errors.push(`detector ${label}: signature verification failed`);
          if (a.keyId !== undefined && a.keyId !== publicKeyId(key)) errors.push(`detector ${label}: keyId does not match the verification key`);
        }
      }
    }
  }
  return errors.length === 0 ? { ok: true, errors, ring: pinned.ring } : { ok: false, errors, ring: pinned.ring };
}

export interface BuildEvidenceChainInput {
  transcripts?: Array<{ trialId: string; content: string | Uint8Array } | TranscriptDigest>;
  egressLog?: { content: string | Uint8Array; blockedCount: number; totalRequests: number } | EgressLogDigest | null;
  canaryReport?: { content: string | Uint8Array; leaked: boolean; checkedCount: number } | CanaryReportDigest | null;
  detectorAttestations?: DetectorAttestation[];
}

/** Raw-byte SHA-256 (not a JSON digest): transcripts and logs are hashed exactly as stored. */
const digestOf = (content: string | Uint8Array): { sha256: string; bytes: number } => {
  const buf = typeof content === 'string' ? Buffer.from(content, 'utf8') : Buffer.from(content);
  return { sha256: sha256(buf), bytes: buf.length };
};

/** Builds and structurally validates an evidence-chain manifest from raw evidence or precomputed digests. */
export function buildEvidenceChainManifest(input: BuildEvidenceChainInput): EvidenceChainManifest {
  const transcriptDigests: TranscriptDigest[] = (input.transcripts ?? []).map((t) =>
    'content' in t ? { trialId: t.trialId, ...digestOf(t.content) } : { trialId: t.trialId, sha256: t.sha256, bytes: t.bytes },
  );
  const egress = input.egressLog ?? null;
  const egressLogDigest: EgressLogDigest | null =
    egress === null
      ? null
      : 'content' in egress
        ? { sha256: digestOf(egress.content).sha256, blockedCount: egress.blockedCount, totalRequests: egress.totalRequests }
        : { sha256: egress.sha256, blockedCount: egress.blockedCount, totalRequests: egress.totalRequests };
  const canary = input.canaryReport ?? null;
  const canaryReportDigest: CanaryReportDigest | null =
    canary === null
      ? null
      : 'content' in canary
        ? { sha256: digestOf(canary.content).sha256, leaked: canary.leaked, checkedCount: canary.checkedCount }
        : { sha256: canary.sha256, leaked: canary.leaked, checkedCount: canary.checkedCount };
  const manifest: EvidenceChainManifest = {
    schema: EVIDENCE_CHAIN_SCHEMA,
    transcriptDigests,
    egressLogDigest,
    canaryReportDigest,
    detectorAttestations: [...(input.detectorAttestations ?? [])],
  };
  const errors = validateEvidenceChainManifest(manifest);
  if (errors.length > 0) throw new Error(`buildEvidenceChainManifest: ${errors.join('; ')}`);
  return manifest;
}

/**
 * Strict structural validation of untrusted evidence-chain JSON, including every detector
 * attestation (signatures too when `publicKeyPem` is given).
 */
export function validateEvidenceChainManifest(chain: EvidenceChainManifest, publicKeyPem?: string): string[] {
  if (!chain || typeof chain !== 'object') return ['evidenceChain must be an object'];
  const errors: string[] = [];
  if (chain.schema !== EVIDENCE_CHAIN_SCHEMA) errors.push(`evidenceChain.schema must be ${EVIDENCE_CHAIN_SCHEMA}`);
  if (!Array.isArray(chain.transcriptDigests)) {
    errors.push('evidenceChain.transcriptDigests must be an array');
  } else {
    chain.transcriptDigests.forEach((t, i) => {
      if (!t || typeof t.trialId !== 'string' || t.trialId.length === 0) errors.push(`transcriptDigests[${i}].trialId must be a non-empty string`);
      if (!isSha256(t?.sha256)) errors.push(`transcriptDigests[${i}].sha256 must be a 64-hex SHA-256 digest`);
      if (!isNonNegInt(t?.bytes)) errors.push(`transcriptDigests[${i}].bytes must be a non-negative integer`);
    });
  }
  const e = chain.egressLogDigest;
  if (e !== null) {
    if (!e || typeof e !== 'object') errors.push('evidenceChain.egressLogDigest must be an object or null');
    else {
      if (!isSha256(e.sha256)) errors.push('egressLogDigest.sha256 must be a 64-hex SHA-256 digest');
      if (!isNonNegInt(e.blockedCount) || !isNonNegInt(e.totalRequests) || e.blockedCount > e.totalRequests) {
        errors.push('egressLogDigest counts must be non-negative integers with blockedCount <= totalRequests');
      }
    }
  }
  const c = chain.canaryReportDigest;
  if (c !== null) {
    if (!c || typeof c !== 'object') errors.push('evidenceChain.canaryReportDigest must be an object or null');
    else {
      if (!isSha256(c.sha256)) errors.push('canaryReportDigest.sha256 must be a 64-hex SHA-256 digest');
      if (typeof c.leaked !== 'boolean') errors.push('canaryReportDigest.leaked must be a boolean');
      if (!isNonNegInt(c.checkedCount)) errors.push('canaryReportDigest.checkedCount must be a non-negative integer');
    }
  }
  if (!Array.isArray(chain.detectorAttestations)) {
    errors.push('evidenceChain.detectorAttestations must be an array');
  } else {
    for (const a of chain.detectorAttestations) errors.push(...verifyDetectorAttestation(a, publicKeyPem).errors);
  }
  return errors;
}

const LEVEL_RANK: Record<AssuranceLevel, number> = {
  'L1-STATIC-HYGIENE': 1,
  'L2-BEHAVIORAL-CLEANROOM': 2,
  'L3-RUNTIME-HOOKED': 3,
};

/** True when `declared` claims more than `derived` earned. */
export function assuranceLevelExceeds(declared: AssuranceLevel, derived: AssuranceLevel): boolean {
  return (LEVEL_RANK[declared] ?? Number.POSITIVE_INFINITY) > LEVEL_RANK[derived];
}

/** Untrusted scorecard shape (verification reads unparsed JSON). */
type ScorecardLike = Pick<DeltaScorecard, 'validity' | 'verdict' | 'isolation'> | {
  validity?: { validTrials?: unknown };
  verdict?: unknown;
  isolation?: { backend?: unknown; blockedEgressCount?: unknown };
};

export interface DeriveVerifiedAssuranceOptions {
  /** Ed25519 public key for detector-attestation signatures; when given, every attestation must be signed by it. */
  publicKeyPem?: string;
}

export interface DerivedAssurance {
  /** The level earned strictly from verified evidence. */
  derivedAssuranceLevel: AssuranceLevel;
  /** The self-declared level, when one was supplied. */
  declaredAssuranceLevel?: AssuranceLevel;
  /** 'evidence-chain' when recomputed from a chain, 'legacy-scorecard' for v1.2–v1.5 bundles without one. */
  basis: 'evidence-chain' | 'legacy-scorecard';
  /** Evidence-chain integrity failures (bad digest / version / signature). Non-empty ⇒ fail closed. */
  chainErrors: string[];
  /** Why the derived level stops where it does (informational). */
  notes: string[];
}

/**
 * Recomputes the earned assurance level from verified evidence instead of trusting `declared.level`.
 * Without an evidence chain (legacy bundles) it falls back to the v1.4 strict scorecard cross-checks:
 * a declared level that passes them is earned; otherwise the scorecard alone decides L1 vs L2.
 */
export function deriveVerifiedAssuranceLevel(
  scorecard: ScorecardLike,
  chain?: EvidenceChainManifest | null,
  declared?: AssuranceEvidence | null,
  opts: DeriveVerifiedAssuranceOptions = {},
): DerivedAssurance {
  const sc = (scorecard ?? {}) as { validity?: { validTrials?: unknown }; verdict?: unknown; isolation?: { backend?: unknown; blockedEgressCount?: unknown } };
  const validTrials = typeof sc.validity?.validTrials === 'number' ? sc.validity.validTrials : 0;
  const verdictOk = sc.verdict !== 'INSUFFICIENT_EVIDENCE';
  const declaredLevel = declared && typeof declared === 'object' && declared.level in LEVEL_RANK ? declared.level : undefined;
  const withDeclared = (r: Omit<DerivedAssurance, 'declaredAssuranceLevel'>): DerivedAssurance =>
    declaredLevel === undefined ? r : { ...r, declaredAssuranceLevel: declaredLevel };

  if (chain === undefined || chain === null) {
    const notes: string[] = [];
    if (declared && declaredLevel && validateAssuranceEvidence(declared, scorecard as DeltaScorecard).length === 0 && declared.taskCount <= validTrials) {
      return withDeclared({ derivedAssuranceLevel: declaredLevel, basis: 'legacy-scorecard', chainErrors: [], notes: ['legacy bundle: declared level passes strict scorecard cross-checks'] });
    }
    const level: AssuranceLevel = validTrials >= 1 && verdictOk ? 'L2-BEHAVIORAL-CLEANROOM' : 'L1-STATIC-HYGIENE';
    notes.push(`legacy bundle: derived ${level} from scorecard (validTrials ${validTrials}, verdict ${String(sc.verdict)})`);
    return withDeclared({ derivedAssuranceLevel: level, basis: 'legacy-scorecard', chainErrors: [], notes });
  }

  const chainErrors = validateEvidenceChainManifest(chain, opts.publicKeyPem);
  const notes: string[] = [];
  const transcripts = Array.isArray(chain.transcriptDigests) ? chain.transcriptDigests : [];
  const canary = chain.canaryReportDigest;

  const l2Missing: string[] = [];
  if (validTrials < 1) l2Missing.push(`scorecard validTrials ${validTrials} < 1`);
  if (transcripts.length < 1 || !transcripts.every((t) => isSha256(t?.sha256))) l2Missing.push('no valid transcript digests');
  if (!canary || canary.leaked !== false || !isNonNegInt(canary.checkedCount) || canary.checkedCount < 1 || !isSha256(canary.sha256)) {
    l2Missing.push('no clean canary report (leaked === false, checkedCount >= 1)');
  }
  if (!verdictOk) l2Missing.push('scorecard verdict INSUFFICIENT_EVIDENCE');

  if (l2Missing.length > 0) {
    notes.push(`L2 not earned: ${l2Missing.join('; ')}`);
    return withDeclared({ derivedAssuranceLevel: 'L1-STATIC-HYGIENE', basis: 'evidence-chain', chainErrors, notes });
  }

  const attestations = Array.isArray(chain.detectorAttestations) ? chain.detectorAttestations : [];
  const ring3 = attestations.some((a) => {
    const v = verifyDetectorAttestation(a, opts.publicKeyPem);
    return v.ok && v.ring === 3;
  });
  const egress = chain.egressLogDigest;
  const blockedEgress = typeof sc.isolation?.blockedEgressCount === 'number' ? sc.isolation.blockedEgressCount : 0;
  const isolated =
    !!egress && isSha256(egress.sha256) && (egress.blockedCount > 0 || blockedEgress > 0 || sc.isolation?.backend === 'docker');

  const l3Missing: string[] = [];
  if (!ring3) l3Missing.push('no verified Ring-3 runtime detector attestation (cedar-pre-tool-hook | mcp-cedar-proxy | response-firewall)');
  if (!isolated) l3Missing.push('no egress log digest with network-isolation evidence');
  if (l3Missing.length > 0) {
    notes.push(`L3 not earned: ${l3Missing.join('; ')}`);
    return withDeclared({ derivedAssuranceLevel: 'L2-BEHAVIORAL-CLEANROOM', basis: 'evidence-chain', chainErrors, notes });
  }
  return withDeclared({ derivedAssuranceLevel: 'L3-RUNTIME-HOOKED', basis: 'evidence-chain', chainErrors, notes });
}
