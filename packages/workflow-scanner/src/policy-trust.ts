/**
 * Policy trust boundary for the workflow scanner (issue #12 / B5).
 *
 * Three defenses against an untrusted PR turning the scanner's own policy against it:
 *   1. `loadTrustedBaseBranchPolicy` reads `arx.rules.yaml` / `arx.rules.json` / `.arxignore`
 *      strictly from a trusted base ref via `git show` (never the PR working tree) and reports
 *      every policy file the PR added/modified/deleted as `tamperedFiles`.
 *   2. `signEnterprisePolicyPack` / `verifyEnterprisePolicyPack` — Ed25519 org signatures over
 *      canonicalized policy bytes (node:crypto only; SPKI PEM keys, compatible with
 *      `@arx-sec/attest` TrustBundle public keys), with key rotation, expiry and revocation.
 *   3. `validateSanitizersAgainstRepo` — an approved sanitizer must actually be defined or
 *      imported in the scanned repo (or explicitly trusted-external); a name that exists
 *      nowhere, or shadows a sink, is rejected.
 */
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { normalizeLf } from '@arx-sec/verifier-kernel';
import { z } from 'zod';
import { parseEnterpriseRules, sanitizerCollision, type EnterpriseRulesConfig } from './enterprise-rules.js';
import { parseIgnoreText, type IgnoreRule } from './ignore.js';
import { maskBare } from './rules.js';

/** Policy files that must come from the trusted base branch, never the PR working tree. */
export const POLICY_FILE_PATHS = ['arx.rules.yaml', 'arx.rules.json', '.arxignore'] as const;
export type PolicyFilePath = (typeof POLICY_FILE_PATHS)[number];

export interface TamperedPolicyFile {
  path: PolicyFilePath;
  kind: 'added' | 'modified' | 'deleted';
}

/** Enterprise rules plus the optional `trustedExternalSanitizers` schema field. */
export type PolicyTrustRules = EnterpriseRulesConfig & { trustedExternalSanitizers?: string[] };

export interface TrustedBaseBranchPolicy {
  baseRef: string;
  /** LF-normalized base-ref content of each policy file; null = absent at the base ref. */
  baseFiles: Record<PolicyFilePath, string | null>;
  /** Parsed strictly from base-ref bytes (yaml wins over json, same precedence as the loader). */
  enterpriseRules: PolicyTrustRules | null;
  /** The base-ref policy file the rules were parsed from (for signature verification). */
  policySource: { path: PolicyFilePath; text: string } | null;
  arxIgnore: IgnoreRule[];
  tamperedFiles: TamperedPolicyFile[];
}

// ---------------------------------------------------------------------------------------------
// Base-branch policy loader
// ---------------------------------------------------------------------------------------------

// Plain refs only: no leading `-` (flag injection), no `..` (range injection), no shell
// metacharacters. `^`/`~` are allowed for ancestry refs (HEAD^, main~1).
const GIT_REF_RE = /^[A-Za-z0-9._/@^~-]+$/;

/** Throws unless `ref` is a plain git ref safe to pass as a single argv element. */
export function validateGitRef(ref: string): void {
  if (!GIT_REF_RE.test(ref) || ref.startsWith('-') || ref.includes('..')) {
    throw new Error(`invalid baseRef "${ref}": expected a plain git ref (no flags, ranges or shell metacharacters)`);
  }
}

function gitOutput(repoRoot: string, args: readonly string[]): string {
  return execFileSync('git', args, {
    cwd: repoRoot,
    shell: false,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 16 * 1024 * 1024,
  });
}

/** `git show <ref>:<path>` content (LF-normalized), or null when the path is absent at the ref. */
function showAtRef(repoRoot: string, ref: string, relPath: string): string | null {
  try {
    return normalizeLf(gitOutput(repoRoot, ['show', `${ref}:${relPath}`]));
  } catch {
    return null;
  }
}

/**
 * Loads the policy files strictly from `<baseRef>` and compares them against the working tree
 * (HEAD / uncommitted files). Any added/modified/deleted policy file is reported in
 * `tamperedFiles` so the scanner can emit a critical `WF-POLICY-TAMPER` finding.
 */
export function loadTrustedBaseBranchPolicy(repoRoot: string, baseRef: string): TrustedBaseBranchPolicy {
  const root = path.resolve(repoRoot);
  validateGitRef(baseRef);
  try {
    gitOutput(root, ['rev-parse', '--verify', `${baseRef}^{commit}`]);
  } catch {
    throw new Error(`baseRef "${baseRef}" does not resolve to a commit in ${root}`);
  }

  const baseFiles = {} as Record<PolicyFilePath, string | null>;
  const tamperedFiles: TamperedPolicyFile[] = [];
  for (const name of POLICY_FILE_PATHS) {
    const baseText = showAtRef(root, baseRef, name);
    baseFiles[name] = baseText;
    const abs = path.join(root, name);
    const workText = existsSync(abs) ? normalizeLf(readFileSync(abs, 'utf8')) : null;
    if (baseText === null && workText !== null) tamperedFiles.push({ path: name, kind: 'added' });
    else if (baseText !== null && workText === null) tamperedFiles.push({ path: name, kind: 'deleted' });
    else if (baseText !== null && workText !== null && baseText !== workText) tamperedFiles.push({ path: name, kind: 'modified' });
  }

  let enterpriseRules: PolicyTrustRules | null = null;
  let policySource: { path: PolicyFilePath; text: string } | null = null;
  for (const name of ['arx.rules.yaml', 'arx.rules.json'] as const) {
    const text = baseFiles[name];
    if (text === null) continue;
    enterpriseRules = parseEnterpriseRules(text, name);
    const trustedExternalSanitizers = extractTrustedExternalSanitizers(text, name);
    if (trustedExternalSanitizers.length > 0) enterpriseRules = { ...enterpriseRules, trustedExternalSanitizers };
    policySource = { path: name, text };
    break;
  }

  return {
    baseRef,
    baseFiles,
    enterpriseRules,
    policySource,
    arxIgnore: parseIgnoreText(baseFiles['.arxignore'] ?? ''),
    tamperedFiles,
  };
}

/**
 * Extracts the optional `trustedExternalSanitizers` string list from raw policy text.
 * shortcut: targeted single-field extraction — the shared Zod schema in enterprise-rules.ts
 * strips unknown keys, and that file is owned elsewhere; upgrade when the schema gains the field.
 */
export function extractTrustedExternalSanitizers(rawText: string, fileName?: string): string[] {
  const trimmed = rawText.trim();
  const unquote = (s: string) => s.trim().replace(/^['"]|['"]$/g, '');
  if ((fileName !== undefined && /\.json$/i.test(fileName)) || trimmed.startsWith('{')) {
    try {
      const data = JSON.parse(trimmed) as { trustedExternalSanitizers?: unknown };
      return Array.isArray(data.trustedExternalSanitizers)
        ? data.trustedExternalSanitizers.filter((x): x is string => typeof x === 'string')
        : [];
    } catch {
      return [];
    }
  }
  // YAML subset: top-level `trustedExternalSanitizers: [a, b]` or an indented `- item` block.
  const lines = rawText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = /^trustedExternalSanitizers:\s*(.*)$/.exec(lines[i]!);
    if (!m) continue;
    const rest = m[1]!.trim();
    if (rest.startsWith('[') && rest.endsWith(']')) {
      return rest.slice(1, -1).split(',').map(unquote).filter((s) => s !== '');
    }
    const out: string[] = [];
    for (let j = i + 1; j < lines.length; j++) {
      const item = /^\s+-\s+(.+)$/.exec(lines[j]!);
      if (!item) break;
      const v = unquote(item[1]!.replace(/\s+#.*$/, ''));
      if (v !== '') out.push(v);
    }
    return out;
  }
  return [];
}

// ---------------------------------------------------------------------------------------------
// Org-signed policy packs (Ed25519, node:crypto only)
// ---------------------------------------------------------------------------------------------

const PolicyPackSignatureSchema = z.object({
  schema: z.literal('arx-policy-pack-sig/v1'),
  policySha256: z.string().regex(/^[0-9a-f]{64}$/),
  signature: z.string().min(1),
  keyId: z.string().min(1),
  issuer: z.string().min(1),
  issuedAt: z.string().min(1),
  expiresAt: z.string().min(1).optional(),
});
export type PolicyPackSignature = z.infer<typeof PolicyPackSignatureSchema>;

export interface PolicyPackSignOptions {
  /** PKCS#8 PEM Ed25519 private key. */
  privateKeyPem: string;
  keyId: string;
  issuer: string;
  issuedAt?: Date;
  expiresAt?: Date;
}

/** Canonical policy bytes: LF-normalized UTF-8 text. */
function canonicalPolicyBytes(policyText: string): Buffer {
  return Buffer.from(normalizeLf(policyText), 'utf8');
}

/** Signs the canonicalized policy bytes with an org Ed25519 key. */
export function signEnterprisePolicyPack(policyText: string, opts: PolicyPackSignOptions): PolicyPackSignature {
  const key = createPrivateKey(opts.privateKeyPem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('policy pack signing requires an Ed25519 private key');
  const data = canonicalPolicyBytes(policyText);
  return {
    schema: 'arx-policy-pack-sig/v1',
    policySha256: createHash('sha256').update(data).digest('hex'),
    signature: sign(null, data, key).toString('base64'),
    keyId: opts.keyId,
    issuer: opts.issuer,
    issuedAt: (opts.issuedAt ?? new Date()).toISOString(),
    ...(opts.expiresAt ? { expiresAt: opts.expiresAt.toISOString() } : {}),
  };
}

export interface PolicyPackVerifyOptions {
  /** Single active SPKI PEM public key. */
  publicKeyPem?: string;
  /** Active key set for rotation; the entry whose keyId matches the signature is used. */
  publicKeys?: readonly { keyId: string; publicKeyPem: string; revoked?: boolean }[];
  revokedKeyIds?: readonly string[];
  now?: Date;
}

export type PolicyPackVerifyResult = { ok: true; keyId: string } | { ok: false; error: string };

/**
 * Verifies an org signature over the canonicalized policy bytes. Fails closed on any tamper,
 * expiry, revocation, missing key or invalid signature — never throws for bad input.
 */
export function verifyEnterprisePolicyPack(policyText: string, signature: unknown, opts: PolicyPackVerifyOptions): PolicyPackVerifyResult {
  const parsed = PolicyPackSignatureSchema.safeParse(signature);
  if (!parsed.success) {
    return { ok: false, error: `invalid policy signature envelope: ${parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ')}` };
  }
  const sig = parsed.data;
  if (Number.isNaN(Date.parse(sig.issuedAt))) return { ok: false, error: 'invalid issuedAt timestamp' };
  if (sig.expiresAt !== undefined) {
    const exp = Date.parse(sig.expiresAt);
    if (Number.isNaN(exp)) return { ok: false, error: 'invalid expiresAt timestamp' };
    if ((opts.now ?? new Date()).getTime() > exp) return { ok: false, error: `policy pack signature expired at ${sig.expiresAt}` };
  }
  if ((opts.revokedKeyIds ?? []).includes(sig.keyId)) return { ok: false, error: `signing key "${sig.keyId}" is revoked` };

  const data = canonicalPolicyBytes(policyText);
  if (createHash('sha256').update(data).digest('hex') !== sig.policySha256) {
    return { ok: false, error: 'policy bytes do not match policySha256 (policy pack tampered)' };
  }
  const sigBytes = Buffer.from(sig.signature, 'base64');
  if (sigBytes.length === 0) return { ok: false, error: 'empty signature' };

  const candidates = opts.publicKeys
    ? opts.publicKeys.filter((k) => !k.revoked && k.keyId === sig.keyId)
    : opts.publicKeyPem
      ? [{ publicKeyPem: opts.publicKeyPem }]
      : [];
  if (candidates.length === 0) return { ok: false, error: `no active public key matches keyId "${sig.keyId}"` };
  for (const c of candidates) {
    try {
      const key = createPublicKey(c.publicKeyPem);
      if (key.asymmetricKeyType !== 'ed25519') continue;
      if (verify(null, data, key, sigBytes)) return { ok: true, keyId: sig.keyId };
    } catch {
      // Unparseable PEM: fail closed via the final error below.
    }
  }
  return { ok: false, error: 'Ed25519 signature verification failed' };
}

// ---------------------------------------------------------------------------------------------
// Semantic sanitizer definition validator
// ---------------------------------------------------------------------------------------------

export interface SanitizerValidationIssue {
  name: string;
  category: string;
  reason: 'undefined' | 'sink-collision';
  message: string;
}

const CODE_EXT_KIND: Record<string, 'js' | 'py' | 'go'> = {
  '.ts': 'js', '.tsx': 'js', '.mts': 'js', '.cts': 'js',
  '.js': 'js', '.jsx': 'js', '.mjs': 'js', '.cjs': 'js',
  '.py': 'py',
  '.go': 'go',
};

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Definition/import shapes that prove a sanitizer name exists as real code (not a mention). */
function definitionPatterns(name: string): RegExp[] {
  const n = escapeRe(name);
  return [
    new RegExp(`\\b(?:function|def|class)\\s+${n}\\b`),
    new RegExp(`\\bfunc\\s+(?:\\([^)]*\\)\\s*)?${n}\\b`), // Go package func or receiver method
    new RegExp(`\\b(?:const|let|var)\\s+${n}\\b`),
    new RegExp(`(?<![\\w$])${n}\\s*\\([^)]*\\)\\s*(?::[^={]+)?\\s*\\{`), // class/object method
    new RegExp(`\\bimport\\b[^\\n]*\\b${n}\\b`), // JS/Go import (incl. named imports)
    new RegExp(`\\bfrom\\s+[\\w.]+\\s+import\\b[^\\n]*\\b${n}\\b`), // Python from-import
  ];
}

/**
 * Verifies every `approvedSanitizers` entry is actually defined as a function/const/method or
 * imported somewhere in the scanned repo, or explicitly listed in `trustedExternalSanitizers`.
 * Names that exist nowhere — or shadow a sink/builtin — are reported for rejection.
 */
export function validateSanitizersAgainstRepo(rules: PolicyTrustRules, repoFiles: Readonly<Record<string, string>>): SanitizerValidationIssue[] {
  const masked: string[] = [];
  for (const [rel, text] of Object.entries(repoFiles)) {
    const kind = CODE_EXT_KIND[path.extname(rel).toLowerCase()];
    if (kind) masked.push(maskBare(text, kind));
  }
  const trustedExternal = new Set((rules.trustedExternalSanitizers ?? []).map((n) => n.trim()));
  const issues: SanitizerValidationIssue[] = [];
  for (const [category, names] of Object.entries(rules.approvedSanitizers)) {
    if (!Array.isArray(names)) continue;
    for (const raw of names as string[]) {
      const name = raw.trim();
      if (name === '') continue;
      if (sanitizerCollision([name])) {
        issues.push({ name, category, reason: 'sink-collision', message: `sanitizer "${name}" shadows a sink/builtin name and can never be trusted` });
        continue;
      }
      if (trustedExternal.has(name)) continue;
      const pats = definitionPatterns(name);
      if (masked.some((t) => pats.some((re) => re.test(t)))) continue;
      issues.push({
        name,
        category,
        reason: 'undefined',
        message: `sanitizer "${name}" is not defined (function/const/method) or imported anywhere in the scanned repo; list it in trustedExternalSanitizers only if it is a trusted external helper`,
      });
    }
  }
  return issues;
}