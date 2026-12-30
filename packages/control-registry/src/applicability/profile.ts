/**
 * S4-APPLICABILITY — strict `arx.compliance.yaml` client profile: parse, validate, render.
 * renderComplianceProfileYaml emits canonical deterministic YAML so `packages/cli`
 * needs zero `yaml` dependency. I-3 wording scan runs over every nested string value.
 */
import path from 'node:path';
import { z } from 'zod';
import { parseDocument, stringify } from 'yaml';
import { Sha256HexSchema, SlugSchema, SignedWaiverSchema, SourceTypeSchema } from '@arx-sec/ir';
import { SigningKeyEntrySchema, computeKeyId } from './waiver.js';

export const PROFILE_SIZE_LIMIT_BYTES = 1_048_576;

export const FORBIDDEN_WORDING_PATTERNS: readonly RegExp[] = [
  /\bcertif/i,
  /\bcompliant\b/i,
  /audit[- ]ready/i,
  /\bguarante(?:e|ed|es)\b/i,
  /\blegally\b/i,
  /\bhipaa[\s-]*cert/i,
  /\bsoc[\s-]*2[\s-]*cert/i,
];

export const ComplianceProfileSchema = z
  .object({
    version: z.literal(1),
    profileId: SlugSchema,
    tenant: SlugSchema,
    frameworks: z.array(z.string().min(1)).min(1),
    declarations: z
      .object({
        environments: z.array(z.string().min(1)).min(1),
        jurisdictions: z.array(z.string().min(1)).min(1),
        dataClasses: z.array(z.string().min(1)).min(1),
        assetRoles: z.array(z.string().min(1)).optional(),
      })
      .strict(),
    // Include-only selectors: an inline `exclude` key is schema-invalid everywhere.
    assetSelectors: z
      .array(
        z
          .object({
            id: SlugSchema,
            sourceType: SourceTypeSchema,
            sourceAccount: SlugSchema.optional(),
            includePrefixes: z.array(z.string().min(1)).min(1),
            labels: z.record(z.string(), z.string()).optional(),
          })
          .strict(),
      )
      .min(1),
    ruleTables: z
      .array(
        z
          .object({
            tableId: z.string().min(1),
            path: z.string().min(1),
            sha256: Sha256HexSchema,
          })
          .strict(),
      )
      .min(1),
    trust: z
      .object({
        signingKeys: z.array(SigningKeyEntrySchema).min(1),
      })
      .strict(),
    waivers: z.array(SignedWaiverSchema).default([]),
    limitations: z.array(z.string().min(1)).min(1),
  })
  .strict();

export type ComplianceProfile = z.infer<typeof ComplianceProfileSchema>;

export type ComplianceProfileErrorCode =
  | 'SIZE_LIMIT'
  | 'YAML_SYNTAX'
  | 'SCHEMA_INVALID'
  | 'FORBIDDEN_WORDING'
  | 'PATH_TRAVERSAL'
  | 'KEY_ID_MISMATCH';

export class ComplianceProfileError extends Error {
  readonly code: ComplianceProfileErrorCode;
  constructor(code: ComplianceProfileErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'ComplianceProfileError';
    this.code = code;
  }
}

/** Repo-relative POSIX path: no absolute, drive-letter, backslash, or `..` segments. */
function isSafeRelativePath(value: string): boolean {
  if (value.length === 0) return false;
  if (value.includes('\\')) return false;
  if (value.startsWith('/')) return false;
  if (/^[a-zA-Z]:/.test(value)) return false;
  return !value.split('/').includes('..');
}

function scanWording(value: unknown, at: string): void {
  if (typeof value === 'string') {
    for (const pattern of FORBIDDEN_WORDING_PATTERNS) {
      if (pattern.test(value)) {
        throw new ComplianceProfileError('FORBIDDEN_WORDING', `${at}: "${value}" matches forbidden wording ${pattern}`);
      }
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => scanWording(item, `${at}[${i}]`));
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      scanWording(child, at === '$' ? key : `${at}.${key}`);
    }
  }
}

export function parseComplianceProfile(yamlText: string, opts: { repoRoot?: string } = {}): ComplianceProfile {
  if (Buffer.byteLength(yamlText, 'utf8') > PROFILE_SIZE_LIMIT_BYTES) {
    throw new ComplianceProfileError('SIZE_LIMIT', `profile exceeds ${PROFILE_SIZE_LIMIT_BYTES} bytes`);
  }
  const normalized = yamlText.replace(/\r\n?/g, '\n'); // L-001: CRLF and LF parse identically
  let doc;
  try {
    doc = parseDocument(normalized, { schema: 'core', uniqueKeys: true });
  } catch (err) {
    throw new ComplianceProfileError('YAML_SYNTAX', err instanceof Error ? err.message : String(err));
  }
  if (doc.errors.length > 0) {
    throw new ComplianceProfileError('YAML_SYNTAX', doc.errors.map((e) => e.message).join('; '));
  }
  let value: unknown;
  try {
    value = doc.toJS({ maxAliasCount: 0 });
  } catch (err) {
    throw new ComplianceProfileError('YAML_SYNTAX', err instanceof Error ? err.message : String(err));
  }
  const parsed = ComplianceProfileSchema.safeParse(value);
  if (!parsed.success) {
    throw new ComplianceProfileError(
      'SCHEMA_INVALID',
      parsed.error.issues.map((i) => `${i.path.join('.') || '$'}: ${i.message}`).join('; '),
    );
  }
  const profile = parsed.data;

  for (const [i, entry] of profile.ruleTables.entries()) {
    if (!isSafeRelativePath(entry.path)) {
      throw new ComplianceProfileError('PATH_TRAVERSAL', `ruleTables[${i}].path "${entry.path}" must be repo-relative (no absolute, drive, backslash or .. segments)`);
    }
    if (opts.repoRoot !== undefined) {
      const root = path.resolve(opts.repoRoot);
      const resolved = path.resolve(root, entry.path);
      if (resolved !== root && !resolved.startsWith(root + path.sep)) {
        throw new ComplianceProfileError('PATH_TRAVERSAL', `ruleTables[${i}].path "${entry.path}" escapes repo root`);
      }
    }
  }

  for (const entry of profile.trust.signingKeys) {
    let derived: string;
    try {
      derived = computeKeyId(entry.publicKeyPem);
    } catch (err) {
      throw new ComplianceProfileError('KEY_ID_MISMATCH', `signing key ${entry.keyId}: unreadable public key (${err instanceof Error ? err.message : String(err)})`);
    }
    if (derived !== entry.keyId) {
      throw new ComplianceProfileError('KEY_ID_MISMATCH', `signing key ${entry.keyId} does not match sha256 of its SPKI DER`);
    }
  }

  scanWording(profile, '$');
  return profile;
}

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const child = (value as Record<string, unknown>)[key];
      if (child !== undefined) out[key] = sortKeysDeep(child);
    }
    return out;
  }
  return value;
}

export function renderComplianceProfileYaml(profile: ComplianceProfile): string {
  const parsed = ComplianceProfileSchema.parse(profile);
  const yamlText = stringify(sortKeysDeep(parsed), { schema: 'core', lineWidth: 0 });
  parseComplianceProfile(yamlText); // round-trip gate before emitting
  return yamlText;
}
