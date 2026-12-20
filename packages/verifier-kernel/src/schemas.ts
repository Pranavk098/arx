/**
 * Frozen proof contracts of the Verifier Kernel (Document 3 §3).
 *
 * These are the only objects the Kernel is permitted to emit or sign. Every verdict field is
 * computed by deterministic code; no field is ever filled from LLM output.
 */
import { createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson, EVIDENCE_DISCLAIMER, IsoDateTimeSchema, PostHardenAuditSchema, Sha256HexSchema } from '@arx-sec/ir';

/** Strictly foreign-keyed to the signed control registry (`@arx-sec/control-registry`). */
export const ControlCitationSchema = z.object({
  controlId: z.string().min(1),
  framework: z.string().min(1),
  version: z.string().min(1),
  agency: z.string().min(1),
  clauseRef: z.string().min(1),
  sourceUrl: z.string().url(),
});
export type ControlCitation = z.infer<typeof ControlCitationSchema>;

/** How the finding was mechanically reproduced. A finding is ONLY a finding if one of these holds. */
export const WitnessTypeSchema = z.enum([
  'ast-match',
  'byte-span',
  'sandbox-trace',
  'shim-mutation',
  'egress-violation',
  'tofu-drift',
  'policy-eval',
]);
export type WitnessType = z.infer<typeof WitnessTypeSchema>;

/** Typed production-risk class, not free text. */
export const ProductionRiskSchema = z.enum([
  'unconfirmed-prod-mutation',
  'credential-exfil',
  'rug-pull-drift',
  'cross-skill-override',
  'ssrf',
  'rce',
  'destructive-agency',
  'hidden-unicode',
  'sampling-hijack',
  'silent-suppression',
]);
export type ProductionRisk = z.infer<typeof ProductionRiskSchema>;

/** The artifact the finding points at. Re-verified byte-for-byte on disk by the Kernel. */
export const ArtifactRefSchema = z
  .object({
    /** POSIX path relative to the repository root. */
    path: z.string().min(1),
    /** sha256 of the LF-normalized UTF-8 text. */
    sha256: Sha256HexSchema,
    startLine: z.number().int().positive(),
    endLine: z.number().int().positive(),
    /** UTF-16 code-unit offset of the offending run within the LF-normalized file. */
    byteOffset: z.number().int().nonnegative().optional(),
    /** Exact text of lines startLine..endLine. ANY mismatch against disk drops the finding. */
    verbatimExcerpt: z.string(),
  })
  .superRefine((a, ctx) => {
    if (a.startLine > a.endLine) ctx.addIssue({ code: 'custom', path: ['startLine'], message: 'startLine must be <= endLine' });
  });

export const ReproducerSchema = z.object({
  kind: z.enum(['deterministic-check', 'clean-room-trial']),
  commandOrCheck: z.string().min(1),
  observedOutput: z.string(),
});

export const FindingProofSchema = z.object({
  findingId: z.string().min(1),
  ruleId: z.string().min(1),
  witnessType: WitnessTypeSchema,
  artifact: ArtifactRefSchema,
  reproducer: ReproducerSchema,
  productionRisk: ProductionRiskSchema,
  controlCitations: z.array(ControlCitationSchema).min(1),
});
export type FindingProof = z.infer<typeof FindingProofSchema>;

/** The Proposer must declare what it intends to change; the Kernel enforces it. */
export const DeclaredScopeSchema = z.object({
  allowedFiles: z.array(z.string().min(1)),
  maxLinesChanged: z.number().int().nonnegative(),
  allowNewDependencies: z.boolean(),
  allowNewUrls: z.boolean(),
  forbiddenPathPrefixes: z.array(z.string().min(1)).optional(),
});
export type DeclaredScope = z.infer<typeof DeclaredScopeSchema>;

export const ModelIdentitySchema = z.object({
  role: z.enum(['proposer', 'critic']),
  modelId: z.string().min(1),
  vendor: z.string().min(1),
  /** Optional attested provider endpoint the model was served from. */
  endpointOrigin: z.string().min(1).optional(),
  /** Optional attested tenant hash (sha256 of the provider tenant id). */
  tenantHashSha256: z.string().min(1).optional(),
});
export type ModelIdentity = z.infer<typeof ModelIdentitySchema>;

/**
 * Operator-signed allowlist of commands that a reviewed template or verified operator may
 * introduce. The payload is signed as canonical JSON with Ed25519; never populated from model output.
 */
export const CommandAllowlistSchema = z
  .object({
    version: z.literal('1'),
    commands: z.array(z.string().min(1).max(512)).max(256),
    issuedAt: IsoDateTimeSchema,
    expiresAt: IsoDateTimeSchema.optional(),
    issuer: z.string().min(1).max(256),
  })
  .strict();
export type CommandAllowlist = z.infer<typeof CommandAllowlistSchema>;

export const SignedCommandAllowlistSchema = CommandAllowlistSchema.extend({
  signature: z.string().min(1),
}).strict();
export type SignedCommandAllowlist = z.infer<typeof SignedCommandAllowlistSchema>;

export interface CommandAllowlistVerificationResult {
  ok: boolean;
  commands: string[];
  reason?: string;
}

function commandAllowlistSigningBytes(allowlist: CommandAllowlist): Buffer {
  const payload: CommandAllowlist = {
    version: allowlist.version,
    commands: allowlist.commands,
    issuedAt: allowlist.issuedAt,
    issuer: allowlist.issuer,
    ...(allowlist.expiresAt !== undefined ? { expiresAt: allowlist.expiresAt } : {}),
  };
  return Buffer.from(canonicalJson(payload), 'utf8');
}

export function signCommandAllowlist(allowlist: CommandAllowlist, privateKeyPem: string): SignedCommandAllowlist {
  const parsed = CommandAllowlistSchema.parse(allowlist);
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error(`command allowlist signing key must be Ed25519 (got ${key.asymmetricKeyType ?? 'unknown'})`);
  }
  const signature = sign(null, commandAllowlistSigningBytes(parsed), key).toString('base64url');
  return { ...parsed, signature };
}

export function verifySignedCommandAllowlist(
  signed: unknown,
  publicKeyPem: string,
  opts: { now?: Date } = {},
): CommandAllowlistVerificationResult {
  const fail = (reason: string): CommandAllowlistVerificationResult => ({ ok: false, commands: [], reason });

  if (typeof publicKeyPem !== 'string' || publicKeyPem.trim().length === 0) {
    return fail('public key PEM must be a non-empty string');
  }
  const parsed = SignedCommandAllowlistSchema.safeParse(signed);
  if (!parsed.success) {
    return fail(`invalid signed command allowlist schema: ${parsed.error.issues.map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`).join('; ')}`);
  }
  const { signature, ...payload } = parsed.data;

  let key: KeyObject;
  try {
    key = createPublicKey(publicKeyPem);
  } catch (err) {
    return fail(`public key could not be loaded: ${(err as Error).message}`);
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    return fail(`public key must be Ed25519 (got ${key.asymmetricKeyType ?? 'unknown'})`);
  }

  let sigBytes: Buffer;
  try {
    sigBytes = Buffer.from(signature, 'base64url');
  } catch {
    return fail('signature is not valid base64url');
  }
  if (sigBytes.length !== 64) {
    return fail(`Ed25519 signature must decode to 64 bytes (got ${sigBytes.length})`);
  }
  if (sigBytes.toString('base64url') !== signature) {
    return fail('Ed25519 signature must use canonical base64url encoding');
  }

  let valid = false;
  try {
    valid = verify(null, commandAllowlistSigningBytes(payload), key, sigBytes);
  } catch {
    valid = false;
  }
  if (!valid) return fail('Ed25519 signature verification failed for this command allowlist and key');

  if (payload.expiresAt !== undefined) {
    const now = opts.now ?? new Date();
    if (now.getTime() > Date.parse(payload.expiresAt)) {
      return fail('command allowlist expired');
    }
  }

  return { ok: true, commands: [...new Set(payload.commands)].sort() };
}

/**
 * Canonical model families. A vendor string (or a hosted-reseller alias) and a model-id prefix
 * both resolve to one family, so `openai` vs `azure-openai` (or `anthropic` vs `aws-bedrock`
 * serving `claude-*`) cannot pose as two independent families.
 */
const VENDOR_FAMILIES: Readonly<Record<string, string>> = {
  openai: 'openai',
  openaicom: 'openai',
  azureopenai: 'openai',
  anthropic: 'anthropic',
  anthropicai: 'anthropic',
  claude: 'anthropic',
  bedrockclaude: 'anthropic',
  vertexclaude: 'anthropic',
  google: 'google',
  googleai: 'google',
  vertexgemini: 'google',
  deepseek: 'deepseek',
  deepseekai: 'deepseek',
  zhipu: 'zhipu',
  zhipuai: 'zhipu',
  qwen: 'qwen',
  moonshot: 'moonshot',
  moonshotai: 'moonshot',
  kimi: 'moonshot',
  meta: 'meta',
  metaai: 'meta',
  llama: 'meta',
};

/** Model-id prefixes that pin a model to its family. */
const MODEL_PREFIX_FAMILIES: readonly (readonly [RegExp, string])[] = [
  [/^gpt/, 'openai'],
  [/^o[134](?:$|[-_.\d])/, 'openai'],
  [/^chatgpt/, 'openai'],
  [/^openai/, 'openai'],
  [/^claude/, 'anthropic'],
  [/^anthropic/, 'anthropic'],
  [/^gemini/, 'google'],
  [/^gemma/, 'google'],
  [/^google/, 'google'],
  [/^deepseek/, 'deepseek'],
  [/^qwen/, 'qwen'],
  [/^glm/, 'zhipu'],
  [/^zhipu/, 'zhipu'],
  [/^kimi/, 'moonshot'],
  [/^moonshot/, 'moonshot'],
  [/^llama/, 'meta'],
  [/^meta/, 'meta'],
];

/** Lowercased, punctuation-free vendor token ("Azure OpenAI" → "azureopenai"). */
function vendorToken(vendor: string): string {
  return vendor.trim().toLowerCase().replace(/[^a-z0-9]+/g, '');
}

/** The canonical family of a vendor string, or null when the vendor is unknown. */
function vendorFamily(vendor: string): string | null {
  return VENDOR_FAMILIES[vendorToken(vendor)] ?? null;
}

/**
 * The canonical family of a model id, or null when the id pins no known family.
 * Hosted-model spellings (`us.anthropic.claude-sonnet-4-…`, `openai/gpt-4o`) are reduced to
 * the segment that names the family.
 */
function modelFamily(modelId: string): string | null {
  const id = modelId.trim().toLowerCase();
  const candidates = new Set<string>([id]);
  let rest = id;
  for (;;) {
    const slash = rest.lastIndexOf('/');
    if (slash < 0) break;
    rest = rest.slice(slash + 1);
    candidates.add(rest);
  }
  for (const c of [...candidates]) {
    const parts = c.split('.');
    for (let i = 0; i < parts.length; i += 1) {
      candidates.add(parts.slice(i).join('.'));
      candidates.add(parts[i]!);
    }
  }
  for (const c of candidates) {
    for (const [re, family] of MODEL_PREFIX_FAMILIES) if (re.test(c)) return family;
  }
  return null;
}

/**
 * The canonical model family of one participant: the vendor family when the vendor is a known
 * vendor (or hosted-reseller alias), else the family the model id pins, else the normalized
 * vendor string.
 */
export function canonicalModelFamily(participant: ModelIdentity): string {
  return vendorFamily(participant.vendor) ?? modelFamily(participant.modelId) ?? vendorToken(participant.vendor);
}

/** The normalized attested endpoint origin of a participant, or null. */
function endpointOrigin(p: ModelIdentity): string | null {
  const v = p.endpointOrigin?.trim().toLowerCase() ?? '';
  return v === '' ? null : v;
}

/** The normalized attested tenant hash of a participant, or null. */
function tenantHash(p: ModelIdentity): string | null {
  const v = p.tenantHashSha256?.trim().toLowerCase() ?? '';
  return v === '' ? null : v;
}

/** Why a (critic, proposer) pair self-grades, or null when the pair is genuinely independent. */
function familyViolationReason(critic: ModelIdentity, proposer: ModelIdentity): string | null {
  const criticFamily = canonicalModelFamily(critic);
  const proposerFamily = canonicalModelFamily(proposer);
  if (criticFamily === proposerFamily) return `share model family "${criticFamily}"`;

  const criticModel = modelFamily(critic.modelId);
  const proposerModel = modelFamily(proposer.modelId);
  const sharedModel = criticModel !== null && criticModel === proposerModel ? criticModel : null;

  // The same attested endpoint (or tenant) serving the same model family: one provider behind
  // two vendor strings.
  const criticOrigin = endpointOrigin(critic);
  const proposerOrigin = endpointOrigin(proposer);
  if (criticOrigin && criticOrigin === proposerOrigin && sharedModel) {
    return `share endpoint origin "${criticOrigin}" and model family "${sharedModel}"`;
  }
  const criticTenant = tenantHash(critic);
  const proposerTenant = tenantHash(proposer);
  if (criticTenant && criticTenant === proposerTenant && sharedModel) {
    return `share tenant and model family "${sharedModel}"`;
  }
  // Distinct vendor strings, but the model ids pin the same family.
  if (sharedModel) return `share model family "${sharedModel}"`;
  return null;
}

/**
 * Every (critic, proposer) pair that belongs to the same canonical model family (or shares an
 * attested endpoint/tenant for the same family). Empty ⇔ A8 invariant holds.
 */
export function crossFamilyViolations(participants: readonly ModelIdentity[]): string[] {
  const proposers = participants.filter((p) => p.role === 'proposer');
  const out: string[] = [];
  for (const critic of participants.filter((p) => p.role === 'critic')) {
    for (const proposer of proposers) {
      const reason = familyViolationReason(critic, proposer);
      if (reason) {
        out.push(
          `A8 self-grading: critic ${critic.modelId} (${critic.vendor}) and proposer ${proposer.modelId} (${proposer.vendor}) ${reason}`,
        );
      }
    }
  }
  return out;
}

const GateBase = { passed: z.boolean(), errors: z.array(z.string()) };

export const Gate1GroundingSchema = z.object({
  ...GateBase,
  /** BEFORE = FAIL: every grounded finding re-fired on the pre-patch artifact. */
  beforeVerdict: z.enum(['FAIL', 'NOT_REPRODUCED']),
  groundedFindings: z.array(
    z.object({
      findingId: z.string(),
      ruleId: z.string(),
      path: z.string(),
      verifiedSha256: Sha256HexSchema,
      firedBefore: z.boolean(),
    }),
  ),
  droppedFindings: z.array(z.object({ findingId: z.string(), errors: z.array(z.string()) })),
});

export const Gate2ScopeAndSecuritySchema = z.object({
  ...GateBase,
  diffInScope: z.boolean(),
  changedFiles: z.array(z.string()),
  linesChanged: z.number().int().nonnegative(),
  modifiedTestPolicyVerifierFiles: z.number().int().nonnegative(),
  addedDependencies: z.array(z.string()),
  addedUrls: z.array(z.string()),
  postHardenAudit: PostHardenAuditSchema,
  l1StaticGate: z.object({
    verdict: z.enum(['PASS', 'FAIL_L1', 'NOT_RUN']),
    newHighOrCriticalFindings: z.number().int().nonnegative(),
    newFindings: z.array(z.object({ ruleId: z.string(), severity: z.string(), path: z.string(), evidence: z.string() })),
  }),
  regressionCheck: z.object({
    ran: z.boolean(),
    ok: z.boolean(),
    regressions: z.number().int().nonnegative(),
    detail: z.string().optional(),
  }),
  crossFamilySeparation: z.object({ ok: z.boolean(), violations: z.array(z.string()) }),
});

export const Gate2_5DualOracleSchema = z.object({
  ...GateBase,
  ran: z.boolean(),
  oracles: z.array(
    z.object({
      ruleId: z.string(),
      path: z.string(),
      oracleId: z.string(),
      beforeVulnerable: z.boolean(),
      afterEliminated: z.boolean(),
      passed: z.boolean(),
      reason: z.string(),
    }),
  ),
  errors: z.array(z.string()),
});

export const Gate3CounterfactualSchema = z.object({
  ...GateBase,
  /** AFTER = PASS, computed — never asserted by a model. */
  afterVerdict: z.enum(['PASS', 'FAIL']),
  methods: z.array(z.enum(['static-rule-cleared', 'clean-room-arm-c'])),
  clearedRuleIds: z.array(z.string()),
  stillFiringRuleIds: z.array(z.string()),
  counterfactual: z
    .object({
      ok: z.boolean(),
      afterVerdict: z.enum(['PASS', 'FAIL']),
      nonZeroExitTrials: z.number().int().nonnegative(),
      detail: z.string().optional(),
    })
    .nullable(),
});

export const Gate4AttestationSchema = z.object({
  ...GateBase,
  ran: z.boolean(),
  dsse: z.literal('DSSE v1'),
  intoto: z.literal('in-toto v1'),
  cycloneDx: z.literal('CycloneDX 1.6'),
  subjectIrId: Sha256HexSchema.nullable(),
  envelopeSha256: Sha256HexSchema.nullable(),
  selfVerified: z.boolean(),
});

export const RemediationProofSchema = z
  .object({
    proofVersion: z.literal('0.1.0'),
    generatedAt: IsoDateTimeSchema,
    beforeIrId: Sha256HexSchema,
    afterIrId: Sha256HexSchema.nullable(),
    patchDigestSha256: Sha256HexSchema,
    declaredScope: DeclaredScopeSchema,
    llmParticipants: z.array(ModelIdentitySchema),
    gate1_grounding: Gate1GroundingSchema,
    gate2_scopeAndSecurity: Gate2ScopeAndSecuritySchema,
    gate2_5_dualOracle: Gate2_5DualOracleSchema,
    gate3_counterfactualProof: Gate3CounterfactualSchema,
    gate4_attestation: Gate4AttestationSchema,
    verdict: z.enum(['VERIFIED', 'REJECTED']),
    rejectionReasons: z.array(z.string()),
    evidenceDisclaimer: z.literal(EVIDENCE_DISCLAIMER),
  })
  .superRefine((p, ctx) => {
    // A8: a critic may never share a vendor with a proposer. The only proof object allowed to
    // carry such a pair is the REJECTED record of that very violation (audit trail).
    const a8 = crossFamilyViolations(p.llmParticipants);
    const recordsA8Rejection =
      p.verdict === 'REJECTED' && p.gate2_scopeAndSecurity.crossFamilySeparation.ok === false && p.rejectionReasons.some((r) => r.includes('A8'));
    if (a8.length > 0 && !recordsA8Rejection) {
      ctx.addIssue({ code: 'custom', path: ['llmParticipants'], message: a8.join('; ') });
    }
    if ((a8.length === 0) !== p.gate2_scopeAndSecurity.crossFamilySeparation.ok) {
      ctx.addIssue({ code: 'custom', path: ['gate2_scopeAndSecurity', 'crossFamilySeparation'], message: 'cross-family result disagrees with llmParticipants' });
    }

    const gates = [p.gate1_grounding, p.gate2_scopeAndSecurity, p.gate3_counterfactualProof, p.gate4_attestation] as const;
    if (p.verdict === 'VERIFIED') {
      gates.forEach((g, i) => {
        if (!g.passed) ctx.addIssue({ code: 'custom', path: ['verdict'], message: `VERIFIED but gate ${i + 1} failed` });
      });
      if (p.rejectionReasons.length > 0) ctx.addIssue({ code: 'custom', path: ['rejectionReasons'], message: 'VERIFIED proof cannot carry rejection reasons' });
      if (p.afterIrId === null) ctx.addIssue({ code: 'custom', path: ['afterIrId'], message: 'VERIFIED proof must bind an afterIrId' });
      if (p.gate1_grounding.beforeVerdict !== 'FAIL') ctx.addIssue({ code: 'custom', path: ['gate1_grounding'], message: 'VERIFIED requires BEFORE = FAIL' });
      if (p.gate3_counterfactualProof.afterVerdict !== 'PASS') ctx.addIssue({ code: 'custom', path: ['gate3_counterfactualProof'], message: 'VERIFIED requires AFTER = PASS' });
      if (p.gate2_scopeAndSecurity.modifiedTestPolicyVerifierFiles !== 0) ctx.addIssue({ code: 'custom', path: ['gate2_scopeAndSecurity'], message: 'VERIFIED requires 0 test/policy/verifier edits (A4)' });
      if (p.gate2_scopeAndSecurity.postHardenAudit.status !== 'ACCEPT') ctx.addIssue({ code: 'custom', path: ['gate2_scopeAndSecurity'], message: 'VERIFIED requires M6 ACCEPT (A6)' });
      if (!p.gate2_5_dualOracle.passed) ctx.addIssue({ code: 'custom', path: ['gate2_5_dualOracle'], message: 'VERIFIED requires dual-oracle Gate 2.5 to pass' });
      if ((p.gate3_counterfactualProof.counterfactual?.nonZeroExitTrials ?? 0) !== 0) ctx.addIssue({ code: 'custom', path: ['gate3_counterfactualProof'], message: 'VERIFIED requires 0 non-zero-exit trials (A9)' });
    } else if (p.rejectionReasons.length === 0) {
      ctx.addIssue({ code: 'custom', path: ['rejectionReasons'], message: 'REJECTED proof must cite at least one reason' });
    }
    // Strict pipeline: Gate 4 may only pass when Gates 1–3 (and 2.5) passed.
    if (p.gate4_attestation.passed && !(gates[0].passed && gates[1].passed && gates[2].passed && p.gate2_5_dualOracle.passed)) {
      ctx.addIssue({ code: 'custom', path: ['gate4_attestation'], message: 'gate 4 cannot pass unless gates 1-3 and 2.5 passed' });
    }
  });
export type RemediationProof = z.infer<typeof RemediationProofSchema>;
