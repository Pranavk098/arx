/**
 * Authoritative SPDX license classifier (ADR-004, I-4, Gate 2 edge cases).
 *
 * The repository SPDX id is authoritative for the distribution tier; a frontmatter
 * `license:` key is recorded but never upgrades the tier. Everything that is not a
 * recognised permissive or copyleft id fails closed to `attest-only`, and the raw
 * string is always preserved (`NOASSERTION` and `CC-BY-4.0` must not collapse to null).
 */
import type { LicenseInfo, LicenseTier } from './contracts/capability-ir.js';

/** ADR-004 `redistribute-hardened` allowlist. */
export const PERMISSIVE_SPDX: readonly string[] = [
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  '0BSD',
  'CC0-1.0',
];

const COPYLEFT_RE = /^(A?GPL|LGPL|MPL)-/i;

/** Raw values that mean "no usable license assertion" (GitHub reports `NOASSERTION` / `other`). */
const NO_ASSERTION = new Set(['', 'NOASSERTION', 'NONE', 'OTHER', 'UNLICENSED']);

const TIER_RANK: Record<LicenseTier, number> = {
  'attest-only': 0,
  'attest+patch': 1,
  'redistribute-hardened': 2,
};

const permissiveByUpper = new Map(PERMISSIVE_SPDX.map((id) => [id.toUpperCase(), id]));

/** Canonical-case SPDX id, or null when the value carries no license assertion. */
export function normalizeSpdx(raw: string | null | undefined): string | null {
  if (raw === null || raw === undefined) return null;
  const t = raw.trim();
  if (NO_ASSERTION.has(t.toUpperCase())) return null;
  return permissiveByUpper.get(t.toUpperCase()) ?? t;
}

function tierOfId(id: string): LicenseTier {
  const base = id.replace(/\s+WITH\s+.+$/i, '').trim();
  if (permissiveByUpper.has(base.toUpperCase())) return 'redistribute-hardened';
  if (COPYLEFT_RE.test(base)) return 'attest+patch';
  return 'attest-only';
}

/**
 * Tier for a normalized SPDX id or simple expression. `A OR B` takes the most
 * permissive operand (licensee's choice); `A AND B` the most restrictive.
 * Parenthesised expressions fail closed to `attest-only`.
 */
export function tierForSpdx(spdx: string | null): LicenseTier {
  if (spdx === null) return 'attest-only';
  if (/[()]/.test(spdx)) return 'attest-only';
  const min = (tiers: LicenseTier[]) => tiers.reduce((a, b) => (TIER_RANK[b] < TIER_RANK[a] ? b : a));
  const max = (tiers: LicenseTier[]) => tiers.reduce((a, b) => (TIER_RANK[b] > TIER_RANK[a] ? b : a));
  const alternatives = spdx.split(/\s+OR\s+/i).map((alt) => min(alt.split(/\s+AND\s+/i).map(tierOfId)));
  return max(alternatives);
}

export interface ClassifyLicenseOptions {
  /** Value of a `license:` key in SKILL.md frontmatter (recorded only). */
  frontmatterLicense?: string | null;
  /** Reference to an explicit, recorded maintainer redistribution grant. */
  grantRef?: string;
}

export function classifyLicense(spdxRaw: string | null | undefined, opts: ClassifyLicenseOptions = {}): LicenseInfo {
  const spdxNormalized = normalizeSpdx(spdxRaw);
  const tier: LicenseTier = opts.grantRef ? 'redistribute-hardened' : tierForSpdx(spdxNormalized);
  const info: LicenseInfo = { spdxRaw: spdxRaw ?? null, spdxNormalized, tier };
  if (opts.frontmatterLicense !== undefined) info.frontmatterLicense = opts.frontmatterLicense;
  if (opts.grantRef) info.grantRef = opts.grantRef;
  return info;
}
