import { createHash } from 'node:crypto';
import { canonicalJson } from '@skillforge/ir';

export const SKILLFORGE_TOOL = { vendor: 'SkillForge', name: 'skillforge', version: '0.1.0' } as const;

/** Canonical (sorted-key, compact) JSON document terminated by a single LF. */
export function canonicalDocument(value: unknown): string {
  return `${canonicalJson(value)}\n`;
}

export function sha256(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/** sha256 of the canonical JSON encoding (no trailing LF): the digest of a JSON value. */
export function jsonDigest(value: unknown): string {
  return sha256(canonicalJson(value));
}

/** Deterministic RFC 9562 UUIDv8 (custom) derived from a sha256 of `seed`. */
export function deterministicUuid(seed: string): string {
  const b = Buffer.from(sha256(seed).slice(0, 32), 'hex');
  b[6] = (b[6]! & 0x0f) | 0x80;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
