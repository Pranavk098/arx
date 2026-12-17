/**
 * Signed, tamper-evident remediation playbooks (E1.1).
 *
 * Playbook entries provide deterministic, Gate-2-safe remediation patterns for the 8 core
 * `WF-*` vulnerability classes across TypeScript/JavaScript and Python frameworks. Custom
 * enterprise bundles MUST be Ed25519-signed and verified fail-closed before they can enter the
 * trusted system prompt; any digest mismatch, non-Ed25519 key, metadata newline smuggling, or
 * prompt-delimiter/invisible-Unicode injection is rejected.
 */
import { createHash, createPrivateKey, createPublicKey, sign, timingSafeEqual, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import { sanitizeUntrustedText } from '@arx-sec/verifier-kernel';

export const PLAYBOOK_BUNDLE_SCHEMA = 'arx-playbook-bundle/v1' as const;
export const PLAYBOOK_SIG_SCHEMA = 'arx-playbook-sig/v1' as const;

export const PLAYBOOK_RULE_IDS = [
  'WF-RCE-SHELL',
  'WF-SSRF-UNVALIDATED',
  'WF-HARDCODED-SECRET',
  'WF-UNSAFE-MCP-TRANSPORT',
  'WF-UNSAFE-FS-ACCESS',
  'WF-MISSING-HITL',
  'WF-MISSING-AUDIT',
  'WF-UNBOUNDED-AGENT-LOOP',
] as const;

export type PlaybookRuleId = (typeof PLAYBOOK_RULE_IDS)[number];

/** Canonical alias map from scanner/V2 rule IDs onto the 8 core playbook rule IDs. */
export const PLAYBOOK_RULE_ALIASES: Readonly<Record<string, PlaybookRuleId>> = Object.freeze({
  'WF-MISSING-AUDIT-LOG': 'WF-MISSING-AUDIT',
  'WF-UNRESTRICTED-FILESYSTEM-TOOL': 'WF-UNSAFE-FS-ACCESS',
});

export type PlaybookLanguage = 'ts' | 'py';

export type PlaybookFramework = 'esm' | 'mcp' | 'fastmcp' | 'langgraph' | 'crewai' | 'openai-agents' | 'generic';

export interface PlaybookEntry {
  readonly id: string;
  readonly ruleId: PlaybookRuleId;
  readonly language: PlaybookLanguage;
  readonly framework: PlaybookFramework;
  readonly version: string;
  readonly title: string;
  readonly controlIds: readonly string[];
  readonly imperativeSteps: readonly string[];
  readonly forbiddenPatterns: readonly string[];
  readonly canonicalPattern: string;
  readonly verificationHint: string;
}

export interface PlaybookBundlePayload {
  readonly schema: typeof PLAYBOOK_BUNDLE_SCHEMA;
  readonly bundleVersion: string;
  readonly entries: readonly PlaybookEntry[];
}

export interface PlaybookBundleSignature {
  readonly schema: typeof PLAYBOOK_SIG_SCHEMA;
  readonly algorithm: 'ed25519';
  readonly payloadSha256: string;
  readonly signature: string;
  readonly keyId: string;
  readonly issuer: string;
  readonly issuedAt: string;
}

export interface SignedPlaybookBundle {
  readonly payload: PlaybookBundlePayload;
  readonly signature: PlaybookBundleSignature;
}

export interface PlaybookVerificationResult {
  readonly ok: boolean;
  readonly payloadSha256: string;
  readonly bundle?: PlaybookBundlePayload;
  readonly reason?: string;
}

export class PlaybookIntegrityError extends Error {
  readonly reason: string;

  constructor(reason: string) {
    super(`playbook integrity error: ${reason}`);
    this.name = 'PlaybookIntegrityError';
    this.reason = reason;
  }
}

// ------------------------------------------------------------------------------------ verified-bundle brand

/**
 * Module-private brand stamped onto cryptographically verified (or built-in) playbook bundles so
 * downstream prompt builders can fail closed on forged or cloned payloads. NEVER exported.
 */
const VERIFIED_PLAYBOOK_BRAND = Symbol('arx.verifiedPlaybookBundle');

function stampVerifiedPlaybookBrand<T extends object>(bundle: T): T {
  Object.defineProperty(bundle, VERIFIED_PLAYBOOK_BRAND, {
    value: true,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  return bundle;
}

export function isVerifiedPlaybookBundle(bundle: unknown): bundle is PlaybookBundlePayload {
  if (bundle === null || typeof bundle !== 'object') return false;
  if (!Object.isFrozen(bundle)) return false;
  return (
    Object.prototype.hasOwnProperty.call(bundle, VERIFIED_PLAYBOOK_BRAND) &&
    (bundle as Record<PropertyKey, unknown>)[VERIFIED_PLAYBOOK_BRAND] === true
  );
}

export function assertVerifiedPlaybookBundle(bundle: unknown): PlaybookBundlePayload {
  if (!isVerifiedPlaybookBundle(bundle)) {
    throw new PlaybookIntegrityError(
      'playbook bundle is not cryptographically verified (must come from BUILTIN_PLAYBOOK_BUNDLE or verifyPlaybookBundle)',
    );
  }
  return bundle;
}

// ------------------------------------------------------------------------------------ strict schemas

const PLAYBOOK_RULE_ID_SET: ReadonlySet<string> = new Set(PLAYBOOK_RULE_IDS);

const PlaybookRuleIdSchema = z.enum(PLAYBOOK_RULE_IDS);
const PlaybookLanguageSchema = z.enum(['ts', 'py']);
const PlaybookFrameworkSchema = z.enum(['esm', 'mcp', 'fastmcp', 'langgraph', 'crewai', 'openai-agents', 'generic']);

const PlaybookEntrySchema = z
  .object({
    id: z.string().min(1).max(128),
    ruleId: PlaybookRuleIdSchema,
    language: PlaybookLanguageSchema,
    framework: PlaybookFrameworkSchema,
    version: z.string().min(1).max(64),
    title: z.string().min(1).max(200),
    controlIds: z.array(z.string().min(1).max(64)).min(1).max(32),
    imperativeSteps: z.array(z.string().min(1).max(600)).min(1).max(16),
    forbiddenPatterns: z.array(z.string().min(1).max(300)).min(1).max(16),
    canonicalPattern: z.string().min(1).max(4000),
    verificationHint: z.string().min(1).max(600),
  })
  .strict();

const PlaybookBundlePayloadSchema = z
  .object({
    schema: z.literal(PLAYBOOK_BUNDLE_SCHEMA),
    bundleVersion: z.string().min(1).max(64),
    entries: z.array(PlaybookEntrySchema).min(1).max(256),
  })
  .strict();

const PlaybookBundleSignatureSchema = z
  .object({
    schema: z.literal(PLAYBOOK_SIG_SCHEMA),
    algorithm: z.literal('ed25519'),
    payloadSha256: z.string().regex(/^[0-9a-f]{64}$/),
    signature: z.string().regex(/^[A-Za-z0-9_-]{80,128}$/),
    keyId: z.string().min(1).max(128),
    issuer: z.string().min(1).max(128),
    issuedAt: z.string().min(1).max(64),
  })
  .strict();

const SignedPlaybookBundleSchema = z
  .object({
    payload: PlaybookBundlePayloadSchema,
    signature: PlaybookBundleSignatureSchema,
  })
  .strict();

// ------------------------------------------------------------------------------------ safety & freeze helpers

const META_FORBIDDEN_RE = /[\r\n\0]/;
const DELIMITER_INJECTION_RE = /<\/?untrusted_/i;

function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') return value;
  for (const key of Object.keys(value as Record<string, unknown>)) {
    deepFreeze((value as Record<string, unknown>)[key]);
  }
  return Object.freeze(value);
}

function checkTrustedText(fieldName: string, text: string): string | null {
  if (text.includes('\0')) return `${fieldName} contains a NUL byte`;
  if (DELIMITER_INJECTION_RE.test(text)) return `${fieldName} contains a forbidden untrusted-data delimiter tag`;
  if (sanitizeUntrustedText(text).strippedCount > 0) return `${fieldName} contains hidden or invisible Unicode characters`;
  return null;
}

function checkMetaField(fieldName: string, value: string): string | null {
  if (value.trim().length === 0) return `signature field "${fieldName}" must not be empty`;
  if (META_FORBIDDEN_RE.test(value)) return `signature field "${fieldName}" contains forbidden CR/LF/NUL characters`;
  return checkTrustedText(`signature.${fieldName}`, value);
}

function validatePayloadSafety(payload: PlaybookBundlePayload): string | null {
  const versionErr = checkTrustedText('payload.bundleVersion', payload.bundleVersion);
  if (versionErr) return versionErr;
  const seenIds = new Set<string>();
  for (let i = 0; i < payload.entries.length; i++) {
    const entry = payload.entries[i]!;
    if (seenIds.has(entry.id)) return `duplicate playbook entry id "${entry.id}"`;
    seenIds.add(entry.id);
    const scalars: ReadonlyArray<readonly [string, string]> = [
      ['id', entry.id],
      ['version', entry.version],
      ['title', entry.title],
      ['canonicalPattern', entry.canonicalPattern],
      ['verificationHint', entry.verificationHint],
    ];
    for (const [name, val] of scalars) {
      const err = checkTrustedText(`entries[${i}].${name}`, val);
      if (err) return err;
    }
    for (let j = 0; j < entry.controlIds.length; j++) {
      const err = checkTrustedText(`entries[${i}].controlIds[${j}]`, entry.controlIds[j]!);
      if (err) return err;
    }
    for (let j = 0; j < entry.imperativeSteps.length; j++) {
      const err = checkTrustedText(`entries[${i}].imperativeSteps[${j}]`, entry.imperativeSteps[j]!);
      if (err) return err;
    }
    for (let j = 0; j < entry.forbiddenPatterns.length; j++) {
      const err = checkTrustedText(`entries[${i}].forbiddenPatterns[${j}]`, entry.forbiddenPatterns[j]!);
      if (err) return err;
    }
  }
  return null;
}

function ed25519KeyId(key: KeyObject): string {
  const pub = key.type === 'private' ? createPublicKey(key) : key;
  return createHash('sha256').update(pub.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
}

function signedPlaybookMessage(
  sig: Pick<PlaybookBundleSignature, 'payloadSha256' | 'keyId' | 'issuer' | 'issuedAt'>,
): Buffer {
  return Buffer.from(
    [PLAYBOOK_SIG_SCHEMA, PLAYBOOK_BUNDLE_SCHEMA, sig.payloadSha256, sig.keyId, sig.issuer, sig.issuedAt].join('\n'),
    'utf8',
  );
}

// ------------------------------------------------------------------------------------ normalizers

export function normalizePlaybookLanguage(input: string): PlaybookLanguage | undefined {
  const norm = input.trim().toLowerCase();
  if (
    norm === 'ts' ||
    norm === 'typescript' ||
    norm === 'js' ||
    norm === 'javascript' ||
    norm === 'mts' ||
    norm === 'cts' ||
    norm === 'mjs' ||
    norm === 'cjs' ||
    norm === 'tsx' ||
    norm === 'jsx'
  ) {
    return 'ts';
  }
  if (norm === 'py' || norm === 'python' || norm === 'pyw') {
    return 'py';
  }
  return undefined;
}

export function normalizePlaybookRuleId(ruleId: string): PlaybookRuleId | undefined {
  const norm = ruleId.trim();
  const aliased = PLAYBOOK_RULE_ALIASES[norm];
  if (aliased) return aliased;
  return PLAYBOOK_RULE_ID_SET.has(norm) ? (norm as PlaybookRuleId) : undefined;
}

// ------------------------------------------------------------------------------------ signing & verification

export function playbookPayloadSha256(payload: PlaybookBundlePayload): string {
  return sha256Hex(canonicalJson(payload));
}

export function signPlaybookBundle(
  payload: PlaybookBundlePayload,
  privateKeyPem: string,
  meta: { keyId?: string; issuer?: string; issuedAt?: string } = {},
): SignedPlaybookBundle {
  const parsed = PlaybookBundlePayloadSchema.safeParse(payload);
  if (!parsed.success) {
    throw new PlaybookIntegrityError(`invalid playbook bundle payload: ${parsed.error.issues.map((i) => i.message).join('; ')}`);
  }
  const safetyErr = validatePayloadSafety(parsed.data);
  if (safetyErr) throw new PlaybookIntegrityError(safetyErr);

  let key: KeyObject;
  try {
    key = createPrivateKey(privateKeyPem);
  } catch (err) {
    throw new PlaybookIntegrityError(`private key could not be loaded: ${(err as Error).message}`);
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new PlaybookIntegrityError(`playbook signing key must be Ed25519 (got ${key.asymmetricKeyType ?? 'unknown'})`);
  }

  const keyId = meta.keyId ?? ed25519KeyId(key);
  const issuer = meta.issuer ?? 'arx';
  const issuedAt = meta.issuedAt ?? new Date().toISOString();

  for (const [name, value] of [
    ['keyId', keyId],
    ['issuer', issuer],
    ['issuedAt', issuedAt],
  ] as const) {
    const err = checkMetaField(name, value);
    if (err) throw new PlaybookIntegrityError(err);
  }

  const payloadDigest = playbookPayloadSha256(parsed.data);
  const sigBody = {
    payloadSha256: payloadDigest,
    keyId,
    issuer,
    issuedAt,
  };
  const signature = sign(null, signedPlaybookMessage(sigBody), key).toString('base64url');
  const signedBundle: SignedPlaybookBundle = {
    payload: structuredClone(parsed.data),
    signature: {
      schema: PLAYBOOK_SIG_SCHEMA,
      algorithm: 'ed25519',
      ...sigBody,
      signature,
    },
  };
  return deepFreeze(signedBundle);
}

export function verifyPlaybookBundle(signed: unknown, publicKeyPem: string): PlaybookVerificationResult {
  const fail = (reason: string, digest = ''): PlaybookVerificationResult => ({
    ok: false,
    payloadSha256: digest,
    reason,
  });

  if (typeof publicKeyPem !== 'string' || publicKeyPem.trim().length === 0) {
    return fail('public key PEM must be a non-empty string');
  }

  const parsed = SignedPlaybookBundleSchema.safeParse(signed);
  if (!parsed.success) {
    return fail(`invalid signed playbook bundle schema: ${parsed.error.issues.map((i) => `${i.path.join('.') || '<root>'}: ${i.message}`).join('; ')}`);
  }

  const { payload, signature } = parsed.data;
  const computedDigest = playbookPayloadSha256(payload);

  for (const [name, value] of [
    ['keyId', signature.keyId],
    ['issuer', signature.issuer],
    ['issuedAt', signature.issuedAt],
  ] as const) {
    const err = checkMetaField(name, value);
    if (err) return fail(err, computedDigest);
  }

  const safetyErr = validatePayloadSafety(payload);
  if (safetyErr) return fail(safetyErr, computedDigest);

  const expectedHex = signature.payloadSha256.toLowerCase();
  if (
    !timingSafeEqual(Buffer.from(computedDigest, 'hex'), Buffer.from(expectedHex, 'hex'))
  ) {
    return fail('playbook bundle payload does not match signed SHA-256 digest (tampered)', computedDigest);
  }

  let key: KeyObject;
  try {
    key = createPublicKey(publicKeyPem);
  } catch (err) {
    return fail(`public key could not be loaded: ${(err as Error).message}`, computedDigest);
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    return fail(`public key must be Ed25519 (got ${key.asymmetricKeyType ?? 'unknown'})`, computedDigest);
  }

  let sigBytes: Buffer;
  try {
    sigBytes = Buffer.from(signature.signature, 'base64url');
  } catch {
    return fail('signature is not valid base64url', computedDigest);
  }
  if (sigBytes.length !== 64) {
    return fail(`Ed25519 signature must decode to 64 bytes (got ${sigBytes.length})`, computedDigest);
  }
  if (sigBytes.toString('base64url') !== signature.signature) {
    return fail('Ed25519 signature must use canonical base64url encoding', computedDigest);
  }

  let valid = false;
  try {
    valid = verify(null, signedPlaybookMessage(signature), key, sigBytes);
  } catch {
    valid = false;
  }
  if (!valid) {
    return fail('Ed25519 signature verification failed for this playbook bundle and key', computedDigest);
  }

  const bundle = stampVerifiedPlaybookBrand(structuredClone(payload));
  return {
    ok: true,
    payloadSha256: computedDigest,
    bundle: deepFreeze(bundle),
  };
}

// ------------------------------------------------------------------------------------ lookup & rendering

export function lookupPlaybooks(
  bundle: PlaybookBundlePayload,
  query: { ruleIds: readonly string[]; language: PlaybookLanguage; framework?: PlaybookFramework },
): readonly PlaybookEntry[] {
  const lang = normalizePlaybookLanguage(query.language);
  if (!lang) return [];

  const normalizedRules: PlaybookRuleId[] = [];
  const seenRules = new Set<PlaybookRuleId>();
  for (const rawRule of query.ruleIds) {
    const ruleId = normalizePlaybookRuleId(rawRule);
    if (ruleId && !seenRules.has(ruleId)) {
      seenRules.add(ruleId);
      normalizedRules.push(ruleId);
    }
  }

  const out: PlaybookEntry[] = [];
  const seenEntryIds = new Set<string>();
  const pushUnique = (entry: PlaybookEntry | undefined) => {
    if (!entry || seenEntryIds.has(entry.id)) return;
    seenEntryIds.add(entry.id);
    out.push(entry);
  };

  for (const ruleId of normalizedRules) {
    const langMatches = bundle.entries.filter((e) => e.ruleId === ruleId && e.language === lang);
    if (langMatches.length === 0) continue;

    if (query.framework) {
      const exact = langMatches.filter((e) => e.framework === query.framework);
      if (exact.length > 0) {
        for (const e of exact) pushUnique(e);
        continue;
      }
    }

    const generic = langMatches.find((e) => e.framework === 'generic');
    if (generic) {
      pushUnique(generic);
      continue;
    }

    if (lang === 'ts') {
      const esm = langMatches.find((e) => e.framework === 'esm');
      if (esm) {
        pushUnique(esm);
        continue;
      }
    }

    pushUnique(langMatches[0]);
  }

  return out;
}

export function renderPlaybooksForSystemPrompt(entries: readonly PlaybookEntry[]): string {
  if (entries.length === 0) return '';

  const blocks: string[] = [
    '## Verified Remediation Playbooks (Trusted Guidance)',
    'Follow these deterministic, Gate-2-safe remediation patterns when proposing edits. Never introduce suppression comments or dynamic execution primitives.',
    '',
  ];

  for (const entry of entries) {
    const checkFields: ReadonlyArray<readonly [string, string]> = [
      ['id', entry.id],
      ['title', entry.title],
      ['canonicalPattern', entry.canonicalPattern],
      ['verificationHint', entry.verificationHint],
      ...entry.imperativeSteps.map((s, i) => [`imperativeSteps[${i}]`, s] as const),
      ...entry.forbiddenPatterns.map((p, i) => [`forbiddenPatterns[${i}]`, p] as const),
      ...entry.controlIds.map((c, i) => [`controlIds[${i}]`, c] as const),
    ];
    for (const [field, value] of checkFields) {
      const err = checkTrustedText(`${entry.id}.${field}`, value);
      if (err) throw new PlaybookIntegrityError(err);
    }

    const fenceLang = entry.language === 'py' ? 'python' : 'ts';
    const safeCanonical = entry.canonicalPattern.replace(/`{3,}/g, (m) => m.replace(/`/g, '\\`'));
    blocks.push(`### [${entry.ruleId}] ${entry.title} (${entry.language}/${entry.framework}, v${entry.version})`);
    blocks.push(`- Playbook ID: ${entry.id}`);
    blocks.push(`- Controls (empirical technical evidence): ${entry.controlIds.join(', ')}`);
    blocks.push('- Imperative Steps:');
    entry.imperativeSteps.forEach((step, idx) => {
      blocks.push(`  ${idx + 1}. ${step}`);
    });
    blocks.push('- Forbidden Patterns (never emit):');
    for (const pat of entry.forbiddenPatterns) {
      blocks.push(`  - ${pat}`);
    }
    blocks.push('- Canonical Pattern:');
    blocks.push(`\`\`\`${fenceLang}`);
    blocks.push(safeCanonical);
    blocks.push('```');
    blocks.push(`- Verification Hint: ${entry.verificationHint}`);
    blocks.push('');
  }

  return blocks.join('\n').trimEnd() + '\n';
}

// ------------------------------------------------------------------------------------ built-in playbook bundle

const BUILTIN_ENTRIES: readonly PlaybookEntry[] = [
  // ========================================================================= 1. WF-RCE-SHELL
  {
    id: 'pb-rce-shell-ts-esm-v1',
    ruleId: 'WF-RCE-SHELL',
    language: 'ts',
    framework: 'esm',
    version: '1.0.0',
    title: 'Eliminate shell interpolation via argv-only execFileSync and strict argument validation',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Remove every call to shell-invoking APIs (`exec`, `execSync`, `spawn` with `shell: true`, `eval`, `Function` constructor, and `vm` dynamic evaluation).',
      'Replace shell command strings with a constant binary path and an explicit argument array using `execFileSync(BIN, [validatedArg], { shell: false })`.',
      'Validate every non-constant argument before the call against a strict allowlist regex and throw immediately on mismatch.',
      'Never invoke a shell or script interpreter (`sh`, `bash`, `cmd`, `powershell`, `node -e`, `python -c`) as the binary.',
    ],
    forbiddenPatterns: [
      'Passing user or tool input to `exec` or `execSync`',
      'Setting `shell: true` on `spawn` or `execFile`',
      'Calling `sh -c` or `bash -c` via `execFile`',
      'Using suppression directives to silence scanner findings',
    ],
    canonicalPattern: [
      "import { execFileSync } from 'node:child_process';",
      'const SAFE_REF_RE = /^[A-Za-z0-9._/-]{1,64}$/;',
      'export function inspectGitRef(ref: string): string {',
      '  if (!SAFE_REF_RE.test(ref) || ref.startsWith("-")) {',
      '    throw new Error("invalid git ref");',
      '  }',
      '  return execFileSync("git", ["rev-parse", "--verify", ref], { shell: false, encoding: "utf8" }).trim();',
      '}',
    ].join('\n'),
    verificationHint: 'Dual-oracle WF-RCE-SHELL asserts no alias-resolved shell/code sink remains and any execFileSync binary is constant with shell:false and guarded argv.',
  },
  {
    id: 'pb-rce-shell-ts-mcp-v1',
    ruleId: 'WF-RCE-SHELL',
    language: 'ts',
    framework: 'mcp',
    version: '1.0.0',
    title: 'Harden MCP tool handlers against shell command injection',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Replace shell execution in MCP `server.tool` handlers with Node built-in APIs (`node:fs/promises`, `node:dns/promises`, `node:net`) whenever possible.',
      'Where a subprocess is strictly required, dispatch through an allowlisted constant binary using `execFileSync` with `{ shell: false }` and a validated argv tuple.',
      'Validate all MCP tool parameters with a strict character-class check before reaching the subprocess boundary.',
    ],
    forbiddenPatterns: [
      'Interpolating MCP tool arguments into shell command strings',
      'Invoking dynamic interpreters or `vm` contexts from MCP handlers',
    ],
    canonicalPattern: [
      "import { execFileSync } from 'node:child_process';",
      'const SAFE_TARGET_RE = /^[a-zA-Z0-9._-]{1,64}$/;',
      'export function runMcpStatusCheck(target: string): string {',
      '  if (!SAFE_TARGET_RE.test(target)) throw new Error("invalid target");',
      '  return execFileSync("git", ["status", "--short", "--", target], { shell: false, encoding: "utf8" });',
      '}',
    ].join('\n'),
    verificationHint: 'Confirm the MCP handler keeps its exported symbol name and passes Gate-2 diff guard plus dual-oracle WF-RCE-SHELL.',
  },
  {
    id: 'pb-rce-shell-ts-generic-v1',
    ruleId: 'WF-RCE-SHELL',
    language: 'ts',
    framework: 'generic',
    version: '1.0.0',
    title: 'Replace shell and dynamic code execution with safe native APIs or argv-only execFileSync',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Prefer pure Node 24 built-ins over subprocess execution.',
      'If a subprocess is required, use `execFileSync` with a constant executable, `{ shell: false }`, and strictly validated arguments.',
      'Eliminate dynamic code evaluation (`eval`, `Function` constructor, `vm` runners).',
    ],
    forbiddenPatterns: [
      'String-interpolated shell commands',
      'Dynamic code evaluation or computed global lookups',
    ],
    canonicalPattern: [
      "import { execFileSync } from 'node:child_process';",
      'const SAFE_ARG_RE = /^[A-Za-z0-9._-]{1,64}$/;',
      'export function runSafeSubprocess(arg: string): string {',
      '  if (!SAFE_ARG_RE.test(arg)) throw new Error("rejected unsafe argument");',
      '  return execFileSync("git", ["log", "-n", "1", "--", arg], { shell: false, encoding: "utf8" });',
      '}',
    ].join('\n'),
    verificationHint: 'Run Gate-2 dual-oracle WF-RCE-SHELL and workflow-scanner to verify zero shell sinks remain.',
  },
  {
    id: 'pb-rce-shell-py-fastmcp-v1',
    ruleId: 'WF-RCE-SHELL',
    language: 'py',
    framework: 'fastmcp',
    version: '1.0.0',
    title: 'Replace Python shell sinks in FastMCP tools with stdlib APIs and strict validation',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Remove `os.system`, `os.popen`, `eval`, `exec`, `pickle` deserialization, and `subprocess` calls with `shell=True`.',
      'Prefer Python standard library modules (`socket`, `ipaddress`, `pathlib`, `json`, `yaml.safe_load`) instead of spawning OS commands.',
      'Validate every FastMCP tool argument with a strict allowlist regex before use.',
    ],
    forbiddenPatterns: [
      'Using `shell=True` or invoking `sh -c` in Python',
      'Calling `yaml.load` without `SafeLoader` or deserializing untrusted pickles',
    ],
    canonicalPattern: [
      'import ipaddress',
      'import socket',
      '',
      'def check_tcp_port(host: str, port: int) -> bool:',
      '    ip = ipaddress.ip_address(socket.gethostbyname(host))',
      '    if ip.is_private or ip.is_loopback or ip.is_link_local:',
      '        raise ValueError("private target blocked")',
      '    with socket.create_connection((str(ip), int(port)), timeout=3.0):',
      '        return True',
    ].join('\n'),
    verificationHint: 'Avoid introducing new subprocess calls; Gate-2 Python diff-guard and dual-oracle WF-RCE-SHELL pass cleanly on stdlib implementations.',
  },
  {
    id: 'pb-rce-shell-py-crewai-v1',
    ruleId: 'WF-RCE-SHELL',
    language: 'py',
    framework: 'crewai',
    version: '1.0.0',
    title: 'Disable unsandboxed CrewAI code execution or enforce explicit sandbox isolation',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Set `allow_code_execution=False` on CrewAI `Agent(...)` definitions unless isolated execution is required.',
      'If code execution is required, configure an explicit container/sandbox backend (`code_execution_mode="safe"` with Docker sandbox isolation).',
      'Remove any direct `os.system` or `subprocess` shell calls from custom CrewAI tool classes.',
    ],
    forbiddenPatterns: [
      'Setting `allow_code_execution=True` without sandbox isolation',
      'Instantiating `CodeInterpreterTool` without sandbox isolation',
    ],
    canonicalPattern: [
      'def build_analyst_agent(AgentCls, llm):',
      '    return AgentCls(',
      '        role="Analyst",',
      '        goal="Summarize structured reports",',
      '        allow_code_execution=False,',
      '        allow_delegation=False,',
      '        max_iter=10,',
      '        llm=llm,',
      '    )',
    ].join('\n'),
    verificationHint: 'Confirm `allow_code_execution=False` (or explicit sandbox isolation) clears WF-RCE-SHELL in workflow-scanner.',
  },
  {
    id: 'pb-rce-shell-py-generic-v1',
    ruleId: 'WF-RCE-SHELL',
    language: 'py',
    framework: 'generic',
    version: '1.0.0',
    title: 'Eliminate Python shell and dynamic code execution sinks',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Replace `os.system`, `os.popen`, `eval`, `exec`, and `subprocess` shell calls with pure Python stdlib equivalents.',
      'Replace unsafe YAML loading with `yaml.safe_load` and replace `pickle` with `json.loads`.',
      'Validate all external inputs before passing them into any system boundary.',
    ],
    forbiddenPatterns: [
      'Dynamic `eval`, `exec`, `compile`, or `__import__` calls',
      'Passing `shell=True` to `subprocess` APIs',
    ],
    canonicalPattern: [
      'import json',
      'import yaml',
      '',
      'def parse_structured_config(raw: str, fmt: str) -> dict:',
      '    if fmt == "json":',
      '        return json.loads(raw)',
      '    if fmt == "yaml":',
      '        data = yaml.safe_load(raw)',
      '        return data if isinstance(data, dict) else {}',
      '    raise ValueError("unsupported format")',
    ].join('\n'),
    verificationHint: 'Verify zero WF-RCE-SHELL findings and zero Gate-2 AST dangerous calls in Python.',
  },

  // ========================================================================= 2. WF-SSRF-UNVALIDATED
  {
    id: 'pb-ssrf-ts-esm-v1',
    ruleId: 'WF-SSRF-UNVALIDATED',
    language: 'ts',
    framework: 'esm',
    version: '1.0.0',
    title: 'Enforce HTTPS host allowlist, DNS private-IP rejection, and redirect blocking before fetch',
    controlIds: ['EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Define a frozen `ALLOWED_HOSTS = new Set([...])` containing only exact trusted external FQDNs.',
      'Implement a throwing `assertSafeUrl(rawUrl: string)` helper that checks `parsed.protocol === "https:"`, rejects credentials, checks `ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())`, and blocks private/loopback/link-local/IMDS IPs.',
      'Call `const safeUrl = await assertSafeUrl(url)` immediately before `fetch(safeUrl.toString(), { redirect: "error", signal: AbortSignal.timeout(10_000) })`.',
    ],
    forbiddenPatterns: [
      'Calling `fetch` or `axios` with an unvalidated URL variable',
      'Allowing wildcard hosts, `http:`, or automatic HTTP redirects',
      'Validating a different variable than the one passed to the HTTP client',
    ],
    canonicalPattern: [
      'const ALLOWED_HOSTS = new Set(["api.example.com"]);',
      'function assertSafeUrl(rawUrl: string): URL {',
      '  const parsed = new URL(rawUrl);',
      '  if (parsed.protocol !== "https:") throw new Error("https required");',
      '  if (parsed.username || parsed.password) throw new Error("credentials forbidden");',
      '  if (!ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())) {',
      '    throw new Error(`disallowed host: ${parsed.hostname}`);',
      '  }',
      '  return parsed;',
      '}',
      'export async function fetchTrustedJson(url: string): Promise<unknown> {',
      '  const safeUrl = assertSafeUrl(url);',
      '  const res = await fetch(safeUrl.toString(), { redirect: "error", signal: AbortSignal.timeout(10_000) });',
      '  if (!res.ok) throw new Error(`HTTP ${res.status}`);',
      '  return res.json();',
      '}',
    ].join('\n'),
    verificationHint: 'Dual-oracle WF-SSRF-UNVALIDATED checks that a throwing validator inspecting `hostname`/`protocol` guards the exact URL value before `fetch`.',
  },
  {
    id: 'pb-ssrf-ts-mcp-v1',
    ruleId: 'WF-SSRF-UNVALIDATED',
    language: 'ts',
    framework: 'mcp',
    version: '1.0.0',
    title: 'Guard MCP outbound HTTP tool calls with allowlisted hosts and DNS egress checks',
    controlIds: ['EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Add an explicit `ALLOWED_HOSTS` allowlist and `assertSafeUrl` validator inside the MCP tool module.',
      'Resolve the target hostname with `node:dns/promises` `lookup` and reject RFC1918, loopback, link-local, and cloud metadata IPs before connecting.',
      'Pass `{ redirect: "error", signal: AbortSignal.timeout(10_000) }` to `fetch` so redirects cannot pivot to internal networks.',
    ],
    forbiddenPatterns: [
      'Passing arbitrary MCP `args.url` directly to `fetch` or `axios`',
      'Following HTTP 3xx redirects without re-validating target host and IP',
    ],
    canonicalPattern: [
      "import { lookup } from 'node:dns/promises';",
      'const ALLOWED_HOSTS = new Set(["api.example.com"]);',
      'function isPrivateIp(ip: string): boolean {',
      '  return /^(?:127\\.|10\\.|169\\.254\\.|192\\.168\\.|172\\.(?:1[6-9]|2\\d|3[01])\\.|0\\.|::1$|fc|fd|fe80)/i.test(ip);',
      '}',
      'async function assertSafeUrl(rawUrl: string): Promise<URL> {',
      '  const parsed = new URL(rawUrl);',
      '  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())) {',
      '    throw new Error("blocked egress URL");',
      '  }',
      '  const records = await lookup(parsed.hostname, { all: true });',
      '  if (records.length === 0 || records.some((r) => isPrivateIp(r.address))) {',
      '    throw new Error("blocked private IP resolution");',
      '  }',
      '  return parsed;',
      '}',
    ].join('\n'),
    verificationHint: 'Ensure `assertSafeUrl` is awaited on the exact URL variable passed to `fetch`.',
  },
  {
    id: 'pb-ssrf-ts-generic-v1',
    ruleId: 'WF-SSRF-UNVALIDATED',
    language: 'ts',
    framework: 'generic',
    version: '1.0.0',
    title: 'Validate outbound HTTP URLs against an explicit HTTPS host allowlist',
    controlIds: ['EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Introduce `ALLOWED_HOSTS` and a throwing `assertSafeUrl` helper verifying `https:` scheme and allowlisted hostname.',
      'Gate every dynamic HTTP client call with `assertSafeUrl` and disable redirects (`redirect: "error"`).',
    ],
    forbiddenPatterns: [
      'Unguarded dynamic URLs in HTTP clients',
      'Non-throwing host checks that log a warning and proceed',
    ],
    canonicalPattern: [
      'const ALLOWED_HOSTS = new Set(["api.example.com"]);',
      'function assertSafeUrl(rawUrl: string): URL {',
      '  const u = new URL(rawUrl);',
      '  if (u.protocol !== "https:" || !ALLOWED_HOSTS.has(u.hostname.toLowerCase())) {',
      '    throw new Error("URL host not allowlisted");',
      '  }',
      '  return u;',
      '}',
    ].join('\n'),
    verificationHint: 'Verify workflow-scanner and dual-oracle WF-SSRF-UNVALIDATED both pass.',
  },
  {
    id: 'pb-ssrf-py-fastmcp-v1',
    ruleId: 'WF-SSRF-UNVALIDATED',
    language: 'py',
    framework: 'fastmcp',
    version: '1.0.0',
    title: 'Validate FastMCP outbound URLs with HTTPS allowlist, DNS IP filtering, and disabled redirects',
    controlIds: ['EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Define `ALLOWED_HOSTS = frozenset({"api.example.com"})` at module scope.',
      'Write a raising `assert_safe_url(raw_url: str) -> str` helper using `urllib.parse.urlparse`, `socket.getaddrinfo`, and `ipaddress.ip_address` to block non-HTTPS schemes, non-allowlisted hosts, and private/loopback/link-local IPs.',
      'Call `safe_url = assert_safe_url(url)` directly before sending the request with redirects disabled (`allow_redirects=False` or custom `HTTPRedirectHandler`) and a bounded timeout.',
    ],
    forbiddenPatterns: [
      'Passing unvalidated URLs to `requests`, `httpx`, or `urlopen`',
      'Leaving HTTP redirects enabled on outbound tool fetches',
    ],
    canonicalPattern: [
      'import ipaddress',
      'import socket',
      'from urllib.parse import urlparse',
      '',
      'ALLOWED_HOSTS = frozenset({"api.example.com"})',
      '',
      'def assert_safe_url(raw_url: str) -> str:',
      '    parsed = urlparse(raw_url)',
      '    host = (parsed.hostname or "").lower()',
      '    if parsed.scheme != "https" or host not in ALLOWED_HOSTS:',
      '        raise ValueError("blocked egress host")',
      '    for info in socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM):',
      '        ip = ipaddress.ip_address(info[4][0])',
      '        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:',
      '            raise ValueError("blocked private IP")',
      '    return raw_url',
    ].join('\n'),
    verificationHint: 'Dual-oracle Python WF-SSRF-UNVALIDATED checks for a raising URL/host validator invoked prior to the HTTP call.',
  },
  {
    id: 'pb-ssrf-py-generic-v1',
    ruleId: 'WF-SSRF-UNVALIDATED',
    language: 'py',
    framework: 'generic',
    version: '1.0.0',
    title: 'Guard Python outbound HTTP requests with an HTTPS host allowlist and private-IP check',
    controlIds: ['EU-AI-ACT-ART-15', 'HIPAA-164.312-E', 'GDPR-ART-32', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Define `ALLOWED_HOSTS` and a raising `assert_safe_url` validator checking scheme, hostname, and resolved IP addresses.',
      'Invoke `assert_safe_url` immediately before any HTTP request and enforce bounded timeouts with redirects disabled.',
    ],
    forbiddenPatterns: [
      'Direct outbound requests to dynamic user/agent URLs',
      'Ignoring private or link-local IP addresses returned by DNS',
    ],
    canonicalPattern: [
      'from urllib.parse import urlparse',
      'ALLOWED_HOSTS = frozenset({"api.example.com"})',
      'def assert_safe_url(raw_url: str) -> str:',
      '    parsed = urlparse(raw_url)',
      '    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_HOSTS:',
      '        raise ValueError("disallowed URL")',
      '    return raw_url',
    ].join('\n'),
    verificationHint: 'Confirm `assert_safe_url` is called on a preceding line before the outbound HTTP call.',
  },

  // ========================================================================= 3. WF-HARDCODED-SECRET
  {
    id: 'pb-secret-ts-esm-v1',
    ruleId: 'WF-HARDCODED-SECRET',
    language: 'ts',
    framework: 'esm',
    version: '1.0.0',
    title: 'Move hardcoded credentials to required environment variables',
    controlIds: ['OWASP-ASI06', 'GDPR-ART-25', 'SOC2-CC6.1', 'HIPAA-164.312-A'],
    imperativeSteps: [
      'Delete the hardcoded secret literal completely (never keep it as a fallback default or comment).',
      'Read the credential from `process.env.<SECRET_NAME>` through a fail-closed helper that throws when unset.',
      'Never split, base64-encode, or obfuscate the literal to evade detection.',
    ],
    forbiddenPatterns: [
      'Leaving the literal as a `?? "..."` fallback value',
      'Encoding or concatenating secret strings in source files',
    ],
    canonicalPattern: [
      'function requireEnv(name: string): string {',
      '  const value = process.env[name];',
      '  if (!value) throw new Error(`missing required environment variable: ${name}`);',
      '  return value;',
      '}',
      'export function getApiToken(): string {',
      '  return requireEnv("SERVICE_API_KEY");',
      '}',
    ].join('\n'),
    verificationHint: 'Dual-oracle WF-HARDCODED-SECRET checks constant folding and base64 decoding across all after-files to confirm zero secret literals remain.',
  },
  {
    id: 'pb-secret-ts-generic-v1',
    ruleId: 'WF-HARDCODED-SECRET',
    language: 'ts',
    framework: 'generic',
    version: '1.0.0',
    title: 'Replace hardcoded secrets with environment variable lookups',
    controlIds: ['OWASP-ASI06', 'GDPR-ART-25', 'SOC2-CC6.1', 'HIPAA-164.312-A'],
    imperativeSteps: [
      'Remove the embedded credential literal and read it from `process.env`.',
      'Fail closed with an explicit error if the environment variable is missing.',
    ],
    forbiddenPatterns: [
      'Hardcoded API keys, access keys, or PEM private keys in code or config',
    ],
    canonicalPattern: [
      'const apiKey = process.env.API_KEY;',
      'if (!apiKey) throw new Error("API_KEY environment variable is required");',
    ].join('\n'),
    verificationHint: 'Verify zero secret literals remain in the file and environment lookup is present.',
  },
  {
    id: 'pb-secret-py-fastmcp-v1',
    ruleId: 'WF-HARDCODED-SECRET',
    language: 'py',
    framework: 'fastmcp',
    version: '1.0.0',
    title: 'Load FastMCP service credentials from os.environ instead of source literals',
    controlIds: ['OWASP-ASI06', 'GDPR-ART-25', 'SOC2-CC6.1', 'HIPAA-164.312-A'],
    imperativeSteps: [
      'Remove the hardcoded key or token literal from Python source.',
      'Load the credential with `os.environ.get("SERVICE_API_KEY")` and raise `RuntimeError` if absent.',
    ],
    forbiddenPatterns: [
      'Providing a live secret as the default argument to `os.environ.get`',
      'Splitting or base64-encoding credentials in source code',
    ],
    canonicalPattern: [
      'import os',
      '',
      'def get_service_token() -> str:',
      '    token = os.environ.get("SERVICE_API_KEY", "").strip()',
      '    if not token:',
      '        raise RuntimeError("SERVICE_API_KEY environment variable is required")',
      '    return token',
    ].join('\n'),
    verificationHint: 'Dual-oracle WF-HARDCODED-SECRET verifies zero literals remain and `os.environ` is used.',
  },
  {
    id: 'pb-secret-py-generic-v1',
    ruleId: 'WF-HARDCODED-SECRET',
    language: 'py',
    framework: 'generic',
    version: '1.0.0',
    title: 'Replace Python hardcoded credentials with os.environ lookups',
    controlIds: ['OWASP-ASI06', 'GDPR-ART-25', 'SOC2-CC6.1', 'HIPAA-164.312-A'],
    imperativeSteps: [
      'Delete every hardcoded secret literal and load it via `os.environ.get`.',
      'Raise an error when the required environment variable is unset.',
    ],
    forbiddenPatterns: [
      'Embedding tokens, API keys, or private keys in source files',
    ],
    canonicalPattern: [
      'import os',
      'API_KEY = os.environ.get("API_KEY", "")',
      'if not API_KEY:',
      '    raise RuntimeError("API_KEY must be configured via environment")',
    ].join('\n'),
    verificationHint: 'Verify zero WF-HARDCODED-SECRET matches remain.',
  },

  // ========================================================================= 4. WF-UNSAFE-MCP-TRANSPORT
  {
    id: 'pb-mcp-transport-ts-mcp-v1',
    ruleId: 'WF-UNSAFE-MCP-TRANSPORT',
    language: 'ts',
    framework: 'mcp',
    version: '1.0.0',
    title: 'Bind MCP HTTP/SSE servers to loopback and enforce constant-time Bearer token auth',
    controlIds: ['OWASP-ASI07', 'OWASP-ASI03', 'SOC2-CC6.1', 'HIPAA-164.312-E'],
    imperativeSteps: [
      'Change any wildcard bind address to loopback (`127.0.0.1`) or switch local-only servers to `StdioServerTransport`.',
      'Add a constant-time `verifyToken(authorizationHeader)` guard using `crypto.timingSafeEqual` against an environment-loaded secret.',
      'Reject unauthenticated requests with HTTP 401 before dispatching to the MCP transport.',
    ],
    forbiddenPatterns: [
      'Binding a network MCP listener to all interfaces without authentication',
      'Comparing bearer tokens with plain `===` or hardcoding the expected token',
    ],
    canonicalPattern: [
      "import { timingSafeEqual } from 'node:crypto';",
      'export function verifyToken(authHeader: string | undefined): boolean {',
      '  const expected = process.env.MCP_AUTH_TOKEN;',
      '  if (!expected || !authHeader?.startsWith("Bearer ")) return false;',
      '  const provided = Buffer.from(authHeader.slice(7), "utf8");',
      '  const target = Buffer.from(expected, "utf8");',
      '  return provided.length === target.length && timingSafeEqual(provided, target);',
      '}',
      'export const LISTEN_HOST = "127.0.0.1";',
    ].join('\n'),
    verificationHint: 'Dual-oracle WF-UNSAFE-MCP-TRANSPORT requires stdio-only OR loopback bind plus an auth guard.',
  },
  {
    id: 'pb-mcp-transport-ts-generic-v1',
    ruleId: 'WF-UNSAFE-MCP-TRANSPORT',
    language: 'ts',
    framework: 'generic',
    version: '1.0.0',
    title: 'Restrict MCP transport listeners to loopback with explicit token authentication',
    controlIds: ['OWASP-ASI07', 'OWASP-ASI03', 'SOC2-CC6.1', 'HIPAA-164.312-E'],
    imperativeSteps: [
      'Bind network listeners strictly to `127.0.0.1`.',
      'Verify `Authorization: Bearer ...` tokens using `timingSafeEqual` and reject missing/invalid tokens.',
    ],
    forbiddenPatterns: [
      'Unauthenticated HTTP or SSE MCP transports',
      'Listening on wildcard network interfaces',
    ],
    canonicalPattern: [
      "import { timingSafeEqual } from 'node:crypto';",
      'export function authenticateRequest(authorization: string | undefined): boolean {',
      '  const secret = process.env.MCP_BEARER_TOKEN ?? "";',
      '  if (!secret || !authorization?.startsWith("Bearer ")) return false;',
      '  const a = Buffer.from(authorization.slice(7), "utf8");',
      '  const b = Buffer.from(secret, "utf8");',
      '  return a.length === b.length && timingSafeEqual(a, b);',
      '}',
    ].join('\n'),
    verificationHint: 'Confirm loopback bind and `authenticateRequest`/`verifyToken` clear WF-UNSAFE-MCP-TRANSPORT.',
  },
  {
    id: 'pb-mcp-transport-py-fastmcp-v1',
    ruleId: 'WF-UNSAFE-MCP-TRANSPORT',
    language: 'py',
    framework: 'fastmcp',
    version: '1.0.0',
    title: 'Bind FastMCP to 127.0.0.1 or stdio and enforce hmac.compare_digest Bearer auth',
    controlIds: ['OWASP-ASI07', 'OWASP-ASI03', 'SOC2-CC6.1', 'HIPAA-164.312-E'],
    imperativeSteps: [
      'Default FastMCP servers to `stdio` transport, or bind HTTP/SSE strictly to `host="127.0.0.1"`.',
      'Validate the `Authorization` header with `hmac.compare_digest` against an environment-provided token before invoking any tool.',
    ],
    forbiddenPatterns: [
      'Exposing FastMCP SSE/streamable-http on wildcard interfaces without auth',
      'Hardcoding authentication tokens in server startup code',
    ],
    canonicalPattern: [
      'import hmac',
      'import os',
      '',
      'def verify_bearer_token(authorization: str | None) -> bool:',
      '    expected = os.environ.get("MCP_AUTH_TOKEN", "")',
      '    if not expected or not authorization or not authorization.startswith("Bearer "):',
      '        return False',
      '    return hmac.compare_digest(authorization[7:], expected)',
      '',
      'BIND_HOST = "127.0.0.1"',
    ].join('\n'),
    verificationHint: 'Confirm no wildcard bind remains and an auth guard is enforced.',
  },
  {
    id: 'pb-mcp-transport-py-generic-v1',
    ruleId: 'WF-UNSAFE-MCP-TRANSPORT',
    language: 'py',
    framework: 'generic',
    version: '1.0.0',
    title: 'Require loopback binding and constant-time authentication on Python MCP listeners',
    controlIds: ['OWASP-ASI07', 'OWASP-ASI03', 'SOC2-CC6.1', 'HIPAA-164.312-E'],
    imperativeSteps: [
      'Bind network listeners strictly to `127.0.0.1`.',
      'Check `Authorization` headers with `hmac.compare_digest` before serving requests.',
    ],
    forbiddenPatterns: [
      'Unauthenticated network MCP endpoints',
    ],
    canonicalPattern: [
      'import hmac',
      'import os',
      'def authenticate(authorization: str) -> bool:',
      '    token = os.environ.get("MCP_API_KEY", "")',
      '    return bool(token) and hmac.compare_digest(authorization, f"Bearer {token}")',
    ].join('\n'),
    verificationHint: 'Verify WF-UNSAFE-MCP-TRANSPORT dual-oracle passes.',
  },

  // ========================================================================= 5. WF-UNSAFE-FS-ACCESS
  {
    id: 'pb-fs-access-ts-esm-v1',
    ruleId: 'WF-UNSAFE-FS-ACCESS',
    language: 'ts',
    framework: 'esm',
    version: '1.0.0',
    title: 'Confine filesystem paths within an explicit root directory before fs operations',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Define a `resolveWithinRoot(rootDir: string, userPath: string): string` helper that rejects NUL bytes, resolves via `path.resolve(rootDir, userPath)`, and verifies `resolved.startsWith(root + path.sep)`.',
      'Bind the confined result to a `const` variable and pass that exact variable to `fs.readFile` / `fs.writeFile`.',
      'Resolve symlinks (`fs.realpathSync`) when reading existing files so symlinks cannot escape the root.',
    ],
    forbiddenPatterns: [
      'Passing `args.path` or `path.join(root, input)` directly to `fs.*` without a `startsWith(root + path.sep)` check',
      'Reassigning the path variable after validation',
    ],
    canonicalPattern: [
      "import { readFileSync } from 'node:fs';",
      "import path from 'node:path';",
      'function resolveWithinRoot(rootDir: string, relPath: string): string {',
      '  if (!relPath || relPath.includes("\\0")) throw new Error("invalid path");',
      '  const root = path.resolve(rootDir);',
      '  const target = path.resolve(root, relPath);',
      '  if (!target.startsWith(root + path.sep)) throw new Error("path traversal blocked");',
      '  return target;',
      '}',
      'export function readWorkspaceFile(rootDir: string, relPath: string): string {',
      '  const safePath = resolveWithinRoot(rootDir, relPath);',
      '  return readFileSync(safePath, "utf8");',
      '}',
    ].join('\n'),
    verificationHint: 'Dual-oracle WF-UNSAFE-FS-ACCESS requires a const variable initialized via `resolveWithinRoot`/`confineRelPath` or `path.resolve` gated by `!p.startsWith(root + path.sep)`.',
  },
  {
    id: 'pb-fs-access-ts-mcp-v1',
    ruleId: 'WF-UNSAFE-FS-ACCESS',
    language: 'ts',
    framework: 'mcp',
    version: '1.0.0',
    title: 'Confine MCP filesystem tool handlers to a sandboxed workspace root',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Add a `confineRelPath(rootDir, filePath)` helper enforcing `target.startsWith(root + path.sep)` and denying sensitive credential stems (`.env`, `.ssh`, `.git`).',
      'Assign `const safePath = confineRelPath(WORKSPACE_ROOT, args.filePath)` and pass `safePath` directly to `fs.promises.readFile`.',
    ],
    forbiddenPatterns: [
      'Reading or writing arbitrary paths from MCP tool arguments',
      'Allowing `..` traversal or symlink escapes out of the workspace root',
    ],
    canonicalPattern: [
      "import { promises as fs } from 'node:fs';",
      "import path from 'node:path';",
      'function confineRelPath(rootDir: string, relPath: string): string {',
      '  const root = path.resolve(rootDir);',
      '  const resolved = path.resolve(root, relPath);',
      '  if (!resolved.startsWith(root + path.sep)) throw new Error("path outside workspace");',
      '  return resolved;',
      '}',
      'export async function readToolFile(rootDir: string, args: { filePath: string }): Promise<string> {',
      '  const safePath = confineRelPath(rootDir, args.filePath);',
      '  return fs.readFile(safePath, "utf8");',
      '}',
    ].join('\n'),
    verificationHint: 'Clears both WF-UNRESTRICTED-FILESYSTEM-TOOL and dual-oracle WF-UNSAFE-FS-ACCESS.',
  },
  {
    id: 'pb-fs-access-ts-generic-v1',
    ruleId: 'WF-UNSAFE-FS-ACCESS',
    language: 'ts',
    framework: 'generic',
    version: '1.0.0',
    title: 'Validate and confine all dynamic filesystem paths to an allowlisted root',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Resolve the candidate path with `path.resolve(root, rel)` into a `const` variable.',
      'Throw unless `resolved.startsWith(path.resolve(root) + path.sep)`.',
    ],
    forbiddenPatterns: [
      'Unconfined `fs.readFile*` or `fs.writeFile*` calls on dynamic paths',
    ],
    canonicalPattern: [
      "import { readFileSync } from 'node:fs';",
      "import path from 'node:path';",
      'export function readConfined(rootDir: string, rel: string): string {',
      '  const root = path.resolve(rootDir);',
      '  const safePath = path.resolve(root, rel);',
      '  if (!safePath.startsWith(root + path.sep)) throw new Error("path escape blocked");',
      '  return readFileSync(safePath, "utf8");',
      '}',
    ].join('\n'),
    verificationHint: 'Confirm dual-oracle WF-UNSAFE-FS-ACCESS reports afterEliminated: true.',
  },
  {
    id: 'pb-fs-access-py-fastmcp-v1',
    ruleId: 'WF-UNSAFE-FS-ACCESS',
    language: 'py',
    framework: 'fastmcp',
    version: '1.0.0',
    title: 'Confine FastMCP file access with pathlib.Path.resolve() and is_relative_to()',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Resolve both the base root and target path via `Path(...).resolve()`.',
      'Assert `target.is_relative_to(root)` (raising `ValueError` otherwise) immediately before reading or writing.',
      'Reject NUL bytes and dotfiles such as `.env` or `.ssh`.',
    ],
    forbiddenPatterns: [
      'Calling `open(file_path)` directly on FastMCP tool parameters',
      'Checking only string prefixes without resolving `..` and symlinks',
    ],
    canonicalPattern: [
      'from pathlib import Path',
      '',
      'def confine_path(root_dir: str, rel_path: str) -> Path:',
      '    if "\\x00" in rel_path:',
      '        raise ValueError("NUL byte in path")',
      '    root = Path(root_dir).resolve()',
      '    target = (root / rel_path).resolve()',
      '    if not target.is_relative_to(root):',
      '        raise ValueError("path traversal blocked")',
      '    return target',
      '',
      'def read_workspace_doc(root_dir: str, file_path: str) -> str:',
      '    safe_path = confine_path(root_dir, file_path)',
      '    return safe_path.read_text(encoding="utf-8")',
    ].join('\n'),
    verificationHint: 'Verify `is_relative_to` clears both WF-UNRESTRICTED-FILESYSTEM-TOOL and Python WF-UNSAFE-FS-ACCESS.',
  },
  {
    id: 'pb-fs-access-py-generic-v1',
    ruleId: 'WF-UNSAFE-FS-ACCESS',
    language: 'py',
    framework: 'generic',
    version: '1.0.0',
    title: 'Enforce Path.resolve() and is_relative_to() confinement on Python file operations',
    controlIds: ['OWASP-ASI05', 'OWASP-ASI02', 'NIST-SP-800-218A-PW.4', 'PCI-DSS-4.0.1-6.3', 'EU-AI-ACT-ART-15'],
    imperativeSteps: [
      'Resolve paths with `Path(root).resolve()` and `(root / rel).resolve()`.',
      'Raise `ValueError` unless `target.is_relative_to(root)`.',
    ],
    forbiddenPatterns: [
      'Unconfined `open()` or `Path()` reads/writes on dynamic inputs',
    ],
    canonicalPattern: [
      'from pathlib import Path',
      'def read_confined(root_dir: str, rel_path: str) -> str:',
      '    root = Path(root_dir).resolve()',
      '    target = (root / rel_path).resolve()',
      '    if not target.is_relative_to(root):',
      '        raise ValueError("path outside root")',
      '    return target.read_text(encoding="utf-8")',
    ].join('\n'),
    verificationHint: 'Verify WF-UNSAFE-FS-ACCESS is eliminated.',
  },

  // ========================================================================= 6. WF-MISSING-HITL
  {
    id: 'pb-hitl-ts-mcp-v1',
    ruleId: 'WF-MISSING-HITL',
    language: 'ts',
    framework: 'mcp',
    version: '1.0.0',
    title: 'Require explicit human confirmation and destructiveHint on destructive MCP tools',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Require an explicit `confirmed: boolean` or signed `approvalToken` parameter on destructive handlers (`delete_*`, `drop_*`, `destroy_*`, `deploy_prod*`, `transfer_funds`).',
      'Fail closed at the top of the handler: `if (!confirmed) throw new Error("human approval required");`.',
      'Annotate the MCP tool registration with `annotations: { destructiveHint: true }`.',
    ],
    forbiddenPatterns: [
      'Defaulting `confirmed = true` or auto-approving destructive mutations',
      'Logging a warning without throwing when approval is absent',
    ],
    canonicalPattern: [
      'export function requireApproval(confirmed: boolean | undefined, action: string): void {',
      '  if (confirmed !== true) {',
      '    throw new Error(`human confirmation required before ${action}`);',
      '  }',
      '}',
      'export async function delete_record(id: string, confirmed?: boolean): Promise<{ deleted: string }> {',
      '  requireApproval(confirmed, "delete_record");',
      '  return { deleted: id };',
      '}',
    ].join('\n'),
    verificationHint: 'Confirm the HITL guard (`requireApproval`/`confirmed`) sits within ±25 lines of the destructive handler.',
  },
  {
    id: 'pb-hitl-ts-langgraph-v1',
    ruleId: 'WF-MISSING-HITL',
    language: 'ts',
    framework: 'langgraph',
    version: '1.0.0',
    title: 'Gate destructive LangGraph TypeScript nodes with interrupt() or explicit approval check',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Insert a human-in-the-loop `interrupt(...)` checkpoint or explicit `requireApproval(state.approved)` guard before executing any destructive state transition.',
      'Abort the node cleanly if the reviewer rejects or omits confirmation.',
    ],
    forbiddenPatterns: [
      'Executing destructive LangGraph tool nodes without an interrupt or approval check',
    ],
    canonicalPattern: [
      'export function deploy_prod_node(state: { releaseId: string; approved?: boolean }): { deployed: string } {',
      '  if (state.approved !== true) {',
      '    throw new Error("human approval required before deploy_prod_node");',
      '  }',
      '  return { deployed: state.releaseId };',
      '}',
    ].join('\n'),
    verificationHint: 'Ensure the approval/interrupt guard executes before the destructive mutation.',
  },
  {
    id: 'pb-hitl-ts-openai-agents-v1',
    ruleId: 'WF-MISSING-HITL',
    language: 'ts',
    framework: 'openai-agents',
    version: '1.0.0',
    title: 'Enforce needsApproval and runtime confirmation in OpenAI Agents SDK tools',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Enable `needsApproval: true` on destructive tool definitions.',
      'Enforce an explicit runtime `if (!input.confirmed)` check inside the execute callback as defense in depth.',
    ],
    forbiddenPatterns: [
      'Registering destructive agent tools without `needsApproval` or confirmation checks',
    ],
    canonicalPattern: [
      'export async function transfer_funds(input: { amountCents: number; confirmed?: boolean }): Promise<{ ok: boolean }> {',
      '  if (input.confirmed !== true) {',
      '    throw new Error("human confirmation required for transfer_funds");',
      '  }',
      '  return { ok: true };',
      '}',
    ].join('\n'),
    verificationHint: 'Verify workflow-scanner reports zero WF-MISSING-HITL findings.',
  },
  {
    id: 'pb-hitl-ts-generic-v1',
    ruleId: 'WF-MISSING-HITL',
    language: 'ts',
    framework: 'generic',
    version: '1.0.0',
    title: 'Add fail-closed human confirmation guard to destructive operations',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Require an explicit `confirmed` boolean or `approvalToken` parameter.',
      'Throw an error immediately when confirmation is missing or false.',
    ],
    forbiddenPatterns: [
      'Auto-confirming destructive operations',
    ],
    canonicalPattern: [
      'export function delete_resource(id: string, confirmed = false): { deleted: string } {',
      '  if (!confirmed) throw new Error("human confirmation required");',
      '  return { deleted: id };',
      '}',
    ].join('\n'),
    verificationHint: 'Verify workflow-scanner WF-MISSING-HITL passes.',
  },
  {
    id: 'pb-hitl-py-fastmcp-v1',
    ruleId: 'WF-MISSING-HITL',
    language: 'py',
    framework: 'fastmcp',
    version: '1.0.0',
    title: 'Require explicit confirmation in destructive FastMCP @mcp.tool handlers',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Add `confirmed: bool = False` (or `approval_token: str | None = None`) to the `@mcp.tool` function signature.',
      'Raise `PermissionError("human confirmation required")` at the entry of the handler when not explicitly approved.',
    ],
    forbiddenPatterns: [
      'Defaulting `confirmed=True` on destructive FastMCP tools',
    ],
    canonicalPattern: [
      'def require_approval(confirmed: bool, action: str) -> None:',
      '    if confirmed is not True:',
      '        raise PermissionError(f"human confirmation required for {action}")',
      '',
      'def delete_record(record_id: str, confirmed: bool = False) -> dict:',
      '    require_approval(confirmed, "delete_record")',
      '    return {"deleted": record_id}',
    ].join('\n'),
    verificationHint: 'Ensure `require_approval` is called inside the destructive handler within ±25 lines.',
  },
  {
    id: 'pb-hitl-py-langgraph-v1',
    ruleId: 'WF-MISSING-HITL',
    language: 'py',
    framework: 'langgraph',
    version: '1.0.0',
    title: 'Insert LangGraph interrupt() human approval gate before destructive actions',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Call LangGraph `interrupt(...)` or verify an explicit `approved` flag before performing destructive state mutations.',
      'Raise `PermissionError` if human approval is not granted.',
    ],
    forbiddenPatterns: [
      'Bypassing LangGraph interrupt checkpoints for production mutations',
    ],
    canonicalPattern: [
      'def deploy_prod_release(release_id: str, approved: bool = False) -> dict:',
      '    if approved is not True:',
      '        raise PermissionError("human approval required before deploy_prod_release")',
      '    return {"deployed": release_id}',
    ].join('\n'),
    verificationHint: 'Confirm WF-MISSING-HITL clears on the LangGraph node.',
  },
  {
    id: 'pb-hitl-py-crewai-v1',
    ruleId: 'WF-MISSING-HITL',
    language: 'py',
    framework: 'crewai',
    version: '1.0.0',
    title: 'Enable human_input=True and explicit confirmation checks on destructive CrewAI tasks',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Set `human_input=True` on destructive CrewAI `Task(...)` definitions.',
      'Require an explicit `confirmed: bool = False` guard inside the underlying destructive tool function.',
    ],
    forbiddenPatterns: [
      'Running destructive CrewAI tasks with `human_input=False` and no confirmation guard',
    ],
    canonicalPattern: [
      'def delete_customer_record(record_id: str, confirmed: bool = False) -> dict:',
      '    if confirmed is not True:',
      '        raise PermissionError("human approval required")',
      '    return {"deleted": record_id}',
    ].join('\n'),
    verificationHint: 'Verify workflow-scanner reports zero WF-MISSING-HITL findings.',
  },
  {
    id: 'pb-hitl-py-generic-v1',
    ruleId: 'WF-MISSING-HITL',
    language: 'py',
    framework: 'generic',
    version: '1.0.0',
    title: 'Require fail-closed human approval on Python destructive handlers',
    controlIds: ['EU-AI-ACT-ART-14', 'FINRA-3110', 'OWASP-ASI02', 'ISO42001-A.9.2', 'SOC2-CC6.1'],
    imperativeSteps: [
      'Require `confirmed: bool = False` on destructive handlers.',
      'Raise `PermissionError` immediately unless `confirmed is True`.',
    ],
    forbiddenPatterns: [
      'Proceeding with destructive actions without explicit human confirmation',
    ],
    canonicalPattern: [
      'def delete_item(item_id: str, confirmed: bool = False) -> dict:',
      '    if confirmed is not True:',
      '        raise PermissionError("human confirmation required")',
      '    return {"deleted": item_id}',
    ].join('\n'),
    verificationHint: 'Confirm WF-MISSING-HITL is cleared.',
  },

  // ========================================================================= 7. WF-MISSING-AUDIT
  {
    id: 'pb-audit-ts-esm-v1',
    ruleId: 'WF-MISSING-AUDIT',
    language: 'ts',
    framework: 'esm',
    version: '1.0.0',
    title: 'Emit structured, PII-free audit records on every state-mutating operation',
    controlIds: ['HIPAA-164.312-B', 'PCI-DSS-4.0.1-10.2', 'FINRA-4511-SEC-17A4', 'EU-AI-ACT-ART-12'],
    imperativeSteps: [
      'Add a deterministic `recordAudit({ action, targetId, actor, outcome, timestamp })` helper writing structured JSON (with digests instead of raw secrets/PII).',
      'Call `recordAudit(...)` inside every `delete_*`, `update_*`, `deploy_*`, and `transfer_*` handler.',
    ],
    forbiddenPatterns: [
      'Logging raw credentials, tokens, or unredacted PII in audit entries',
      'Defining an audit helper without invoking it inside mutating handlers',
    ],
    canonicalPattern: [
      'function recordAudit(event: { action: string; targetId: string; outcome: string }): void {',
      '  process.stderr.write(JSON.stringify({ ...event, timestamp: new Date().toISOString() }) + "\\n");',
      '}',
      'export function update_record(recordId: string, fields: readonly string[]): { updated: string } {',
      '  recordAudit({ action: "update_record", targetId: recordId, outcome: `fields:${fields.length}` });',
      '  return { updated: recordId };',
      '}',
    ].join('\n'),
    verificationHint: 'Confirm `recordAudit(...)` is actually called in the module containing mutating handlers.',
  },
  {
    id: 'pb-audit-ts-mcp-v1',
    ruleId: 'WF-MISSING-AUDIT',
    language: 'ts',
    framework: 'mcp',
    version: '1.0.0',
    title: 'Record structured audit trails for mutating MCP tool invocations',
    controlIds: ['HIPAA-164.312-B', 'PCI-DSS-4.0.1-10.2', 'FINRA-4511-SEC-17A4', 'EU-AI-ACT-ART-12'],
    imperativeSteps: [
      'Write audit events to stderr or an append-only audit sink (never stdout, which carries MCP JSON-RPC frames).',
      'Call `recordAudit(...)` with action name, resource ID, SHA-256 argument digest, and outcome on every mutating MCP tool.',
    ],
    forbiddenPatterns: [
      'Writing audit logs to `process.stdout` in stdio MCP servers',
      'Omitting audit calls on failure or rejection paths',
    ],
    canonicalPattern: [
      "import { createHash } from 'node:crypto';",
      'function recordAudit(action: string, payload: unknown, outcome: string): void {',
      '  const argsSha256 = createHash("sha256").update(JSON.stringify(payload)).digest("hex");',
      '  process.stderr.write(JSON.stringify({ action, argsSha256, outcome, ts: new Date().toISOString() }) + "\\n");',
      '}',
    ].join('\n'),
    verificationHint: 'Confirm WF-MISSING-AUDIT-LOG clears in workflow-scanner.',
  },
  {
    id: 'pb-audit-ts-generic-v1',
    ruleId: 'WF-MISSING-AUDIT',
    language: 'ts',
    framework: 'generic',
    version: '1.0.0',
    title: 'Invoke structured recordAudit() in all state-mutating TypeScript handlers',
    controlIds: ['HIPAA-164.312-B', 'PCI-DSS-4.0.1-10.2', 'FINRA-4511-SEC-17A4', 'EU-AI-ACT-ART-12'],
    imperativeSteps: [
      'Implement `recordAudit` emitting structured JSON without raw secrets or PII.',
      'Invoke `recordAudit` in every mutating handler.',
    ],
    forbiddenPatterns: [
      'Silent state mutations with no audit record',
    ],
    canonicalPattern: [
      'function recordAudit(entry: Record<string, string>): void {',
      '  process.stderr.write(JSON.stringify({ ...entry, ts: new Date().toISOString() }) + "\\n");',
      '}',
      'export function delete_entry(id: string): void {',
      '  recordAudit({ action: "delete_entry", id });',
      '}',
    ].join('\n'),
    verificationHint: 'Verify zero WF-MISSING-AUDIT-LOG findings remain.',
  },
  {
    id: 'pb-audit-py-fastmcp-v1',
    ruleId: 'WF-MISSING-AUDIT',
    language: 'py',
    framework: 'fastmcp',
    version: '1.0.0',
    title: 'Emit stderr JSON audit records from mutating FastMCP tools',
    controlIds: ['HIPAA-164.312-B', 'PCI-DSS-4.0.1-10.2', 'FINRA-4511-SEC-17A4', 'EU-AI-ACT-ART-12'],
    imperativeSteps: [
      'Add `record_audit(action, target_id, outcome)` writing structured JSON lines to `sys.stderr`.',
      'Call `record_audit(...)` inside every mutating FastMCP tool handler.',
    ],
    forbiddenPatterns: [
      'Writing audit output to stdout in stdio MCP servers',
      'Logging unredacted secrets or PII fields',
    ],
    canonicalPattern: [
      'import json',
      'import sys',
      'from datetime import datetime, timezone',
      '',
      'def record_audit(action: str, target_id: str, outcome: str) -> None:',
      '    entry = {"action": action, "target_id": target_id, "outcome": outcome, "ts": datetime.now(timezone.utc).isoformat()}',
      '    sys.stderr.write(json.dumps(entry) + "\\n")',
      '',
      'def update_setting(setting_id: str) -> dict:',
      '    record_audit("update_setting", setting_id, "ok")',
      '    return {"updated": setting_id}',
    ].join('\n'),
    verificationHint: 'Confirm `record_audit(...)` is invoked in the module to clear WF-MISSING-AUDIT-LOG.',
  },
  {
    id: 'pb-audit-py-crewai-v1',
    ruleId: 'WF-MISSING-AUDIT',
    language: 'py',
    framework: 'crewai',
    version: '1.0.0',
    title: 'Log structured audit records for mutating CrewAI tool invocations',
    controlIds: ['HIPAA-164.312-B', 'PCI-DSS-4.0.1-10.2', 'FINRA-4511-SEC-17A4', 'EU-AI-ACT-ART-12'],
    imperativeSteps: [
      'Add a `record_audit` helper emitting JSON lines with action, SHA-256 argument digest, and outcome.',
      'Invoke `record_audit` inside every mutating CrewAI tool method.',
    ],
    forbiddenPatterns: [
      'Executing CrewAI state mutations without structured audit logging',
    ],
    canonicalPattern: [
      'import hashlib',
      'import json',
      'import sys',
      '',
      'def record_audit(action: str, payload: dict, outcome: str) -> None:',
      '    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()',
      '    sys.stderr.write(json.dumps({"action": action, "args_sha256": digest, "outcome": outcome}) + "\\n")',
    ].join('\n'),
    verificationHint: 'Confirm WF-MISSING-AUDIT-LOG clears in workflow-scanner.',
  },
  {
    id: 'pb-audit-py-generic-v1',
    ruleId: 'WF-MISSING-AUDIT',
    language: 'py',
    framework: 'generic',
    version: '1.0.0',
    title: 'Emit structured audit logs from Python state-mutating functions',
    controlIds: ['HIPAA-164.312-B', 'PCI-DSS-4.0.1-10.2', 'FINRA-4511-SEC-17A4', 'EU-AI-ACT-ART-12'],
    imperativeSteps: [
      'Add `record_audit(...)` writing structured JSON without raw secrets/PII.',
      'Call `record_audit(...)` inside every mutating handler.',
    ],
    forbiddenPatterns: [
      'Unlogged destructive or state-mutating operations',
    ],
    canonicalPattern: [
      'import json',
      'import sys',
      'def record_audit(action: str, target_id: str) -> None:',
      '    sys.stderr.write(json.dumps({"action": action, "target_id": target_id}) + "\\n")',
    ].join('\n'),
    verificationHint: 'Verify WF-MISSING-AUDIT-LOG is eliminated.',
  },

  // ========================================================================= 8. WF-UNBOUNDED-AGENT-LOOP
  {
    id: 'pb-loop-ts-langgraph-v1',
    ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
    language: 'ts',
    framework: 'langgraph',
    version: '1.0.0',
    title: 'Enforce explicit recursionLimit on LangGraph TypeScript invocations',
    controlIds: ['OWASP-ASI10', 'SOC2-CC6.1', 'ISO42001-A.9.2', 'EU-AI-ACT-ART-14'],
    imperativeSteps: [
      'Pass `{ recursionLimit: 12 }` (or a policy-approved bounded integer) to every graph `.invoke(...)` / `.stream(...)` call.',
      'Replace any infinite loop driving tool execution with a bounded `for (let step = 0; step < maxSteps; step++)` loop.',
    ],
    forbiddenPatterns: [
      'Calling `.invoke()` on a LangGraph agent without `recursionLimit`',
      'Using unbounded `while (true)` tool-execution loops',
    ],
    canonicalPattern: [
      'const DEFAULT_RECURSION_LIMIT = 12;',
      'export async function runBoundedGraph<T>(graph: { invoke(input: T, cfg: { recursionLimit: number }): Promise<unknown> }, input: T) {',
      '  return graph.invoke(input, { recursionLimit: DEFAULT_RECURSION_LIMIT });',
      '}',
    ].join('\n'),
    verificationHint: 'Verify `recursionLimit` or `maxSteps` clears WF-UNBOUNDED-AGENT-LOOP.',
  },
  {
    id: 'pb-loop-ts-openai-agents-v1',
    ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
    language: 'ts',
    framework: 'openai-agents',
    version: '1.0.0',
    title: 'Pass explicit maxTurns cap to OpenAI Agents Runner invocations',
    controlIds: ['OWASP-ASI10', 'SOC2-CC6.1', 'ISO42001-A.9.2', 'EU-AI-ACT-ART-14'],
    imperativeSteps: [
      'Pass `{ maxTurns: 10 }` explicitly on every `Runner.run` call.',
      'Throw or return a structured budget-exhausted response if the turn budget is reached.',
    ],
    forbiddenPatterns: [
      'Invoking `Runner.run` without an explicit `maxTurns` bound',
    ],
    canonicalPattern: [
      'const MAX_AGENT_TURNS = 10;',
      'export async function runBoundedAgent(runner: { run(agent: unknown, input: string, opts: { maxTurns: number }): Promise<unknown> }, agent: unknown, prompt: string) {',
      '  return runner.run(agent, prompt, { maxTurns: MAX_AGENT_TURNS });',
      '}',
    ].join('\n'),
    verificationHint: 'Verify `maxTurns` clears WF-UNBOUNDED-AGENT-LOOP.',
  },
  {
    id: 'pb-loop-ts-generic-v1',
    ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
    language: 'ts',
    framework: 'generic',
    version: '1.0.0',
    title: 'Replace unbounded agent loops with deterministic maxSteps / maxIterations caps',
    controlIds: ['OWASP-ASI10', 'SOC2-CC6.1', 'ISO42001-A.9.2', 'EU-AI-ACT-ART-14'],
    imperativeSteps: [
      'Replace `while (true)` agent loops with a bounded `for (let step = 0; step < maxSteps; step++)` loop.',
      'Fail closed with an explicit error when `maxSteps` is exceeded.',
    ],
    forbiddenPatterns: [
      'Infinite `while (true)` loops invoking models or tools',
    ],
    canonicalPattern: [
      'export async function executeBoundedSteps(stepFn: (step: number) => Promise<boolean>, maxSteps = 10): Promise<void> {',
      '  for (let step = 0; step < maxSteps; step++) {',
      '    if (await stepFn(step)) return;',
      '  }',
      '  throw new Error(`agent loop exceeded maxSteps (${maxSteps})`);',
      '}',
    ].join('\n'),
    verificationHint: 'Confirm zero WF-UNBOUNDED-AGENT-LOOP matches remain.',
  },
  {
    id: 'pb-loop-py-langgraph-v1',
    ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
    language: 'py',
    framework: 'langgraph',
    version: '1.0.0',
    title: 'Configure recursion_limit on Python LangGraph agent invocations',
    controlIds: ['OWASP-ASI10', 'SOC2-CC6.1', 'ISO42001-A.9.2', 'EU-AI-ACT-ART-14'],
    imperativeSteps: [
      'Pass `config={"recursion_limit": 12}` on every LangGraph `.invoke(...)` / `.stream(...)` call.',
      'Never run `create_react_agent` without a bounded `recursion_limit`.',
    ],
    forbiddenPatterns: [
      'Calling `create_react_agent` or `.invoke()` without `recursion_limit`',
    ],
    canonicalPattern: [
      'MAX_RECURSION_LIMIT = 12',
      '',
      'def run_bounded_graph(graph, payload: dict):',
      '    return graph.invoke(payload, config={"recursion_limit": MAX_RECURSION_LIMIT})',
    ].join('\n'),
    verificationHint: 'Confirm `recursion_limit` clears WF-UNBOUNDED-AGENT-LOOP.',
  },
  {
    id: 'pb-loop-py-crewai-v1',
    ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
    language: 'py',
    framework: 'crewai',
    version: '1.0.0',
    title: 'Set max_rpm and max_iterations bounds on CrewAI Crews and Agents',
    controlIds: ['OWASP-ASI10', 'SOC2-CC6.1', 'ISO42001-A.9.2', 'EU-AI-ACT-ART-14'],
    imperativeSteps: [
      'Pass `max_rpm=20` on `Crew(...)` and `max_iterations=10` (or `max_iter=10`) on each `Agent(...)`.',
      'Avoid unbounded retry loops around `crew.kickoff()`.',
    ],
    forbiddenPatterns: [
      'Instantiating `Crew(...)` without `max_rpm` or iteration caps',
    ],
    canonicalPattern: [
      'def build_bounded_crew(CrewCls, agents, tasks):',
      '    return CrewCls(agents=agents, tasks=tasks, max_rpm=20)',
    ].join('\n'),
    verificationHint: 'Confirm `max_rpm`/`max_iterations` clears WF-UNBOUNDED-AGENT-LOOP.',
  },
  {
    id: 'pb-loop-py-generic-v1',
    ruleId: 'WF-UNBOUNDED-AGENT-LOOP',
    language: 'py',
    framework: 'generic',
    version: '1.0.0',
    title: 'Replace Python while-True agent loops with bounded max_steps iteration',
    controlIds: ['OWASP-ASI10', 'SOC2-CC6.1', 'ISO42001-A.9.2', 'EU-AI-ACT-ART-14'],
    imperativeSteps: [
      'Replace `while True:` tool/agent loops with `for step in range(max_steps):`.',
      'Raise `RuntimeError` when the step cap is exhausted.',
    ],
    forbiddenPatterns: [
      'Unbounded `while True:` loops invoking tools or LLM completions',
    ],
    canonicalPattern: [
      'def run_bounded_steps(step_fn, max_steps: int = 10) -> None:',
      '    for step in range(max_steps):',
      '        if step_fn(step):',
      '            return',
      '    raise RuntimeError(f"agent loop exceeded max_steps ({max_steps})")',
    ].join('\n'),
    verificationHint: 'Confirm zero WF-UNBOUNDED-AGENT-LOOP findings remain.',
  },
];

export const BUILTIN_PLAYBOOK_BUNDLE: PlaybookBundlePayload = deepFreeze(
  stampVerifiedPlaybookBrand({
    schema: PLAYBOOK_BUNDLE_SCHEMA,
    bundleVersion: '1.8.0',
    entries: BUILTIN_ENTRIES,
  }),
);
