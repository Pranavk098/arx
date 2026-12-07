/**
 * Canonical JSON + content addressing (ADR-001 "disciplined canonicalJson").
 *
 * - Object keys are sorted recursively by UTF-16 code unit (JS default sort, as in RFC 8785).
 * - `undefined` object members are dropped (same as JSON.stringify); `undefined` in arrays,
 *   non-finite numbers, bigints, functions and symbols throw instead of being silently coerced.
 * - `CapabilityIR.id = sha256(canonicalJson(ir without id/provenance))`.
 */
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { CapabilityIRSchema, type CapabilityIR } from './contracts/capability-ir.js';
import { decodeBlob, sha256Hex } from './text.js';
import { listFiles } from './walk.js';

export { sha256Hex } from './text.js';

export function canonicalJson(value: unknown): string {
  return serialize(value, '$');
}

function serialize(value: unknown, at: string): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'string':
    case 'boolean':
      return JSON.stringify(value);
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError(`canonicalJson: non-finite number at ${at}`);
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) {
        return `[${value
          .map((v, i) => {
            if (v === undefined) throw new TypeError(`canonicalJson: undefined array element at ${at}[${i}]`);
            return serialize(v, `${at}[${i}]`);
          })
          .join(',')}]`;
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new TypeError(`canonicalJson: non-plain object at ${at}`);
      }
      const rec = value as Record<string, unknown>;
      const parts: string[] = [];
      for (const key of Object.keys(rec).sort()) {
        if (rec[key] === undefined) continue;
        parts.push(`${JSON.stringify(key)}:${serialize(rec[key], `${at}.${key}`)}`);
      }
      return `{${parts.join(',')}}`;
    }
    default:
      throw new TypeError(`canonicalJson: unsupported ${typeof value} at ${at}`);
  }
}

/** Fields excluded from the content address: the address itself and volatile provenance. */
export const IR_ID_EXCLUDED_FIELDS = ['id', 'provenance'] as const;

export function computeIrId(ir: Omit<CapabilityIR, 'id' | 'provenance'> & Partial<Pick<CapabilityIR, 'id' | 'provenance'>>): string {
  const { id: _id, provenance: _provenance, ...hashed } = ir;
  return sha256Hex(canonicalJson(hashed));
}

export interface IntegrityReport {
  ok: boolean;
  errors: string[];
}

/**
 * Verifies a CapabilityIR: schema validity, `id === sha256(canonical)`, and — when
 * `dirPath` is given — that the entrypoint and every artifact digest/size still match
 * the files on disk and that no files were added or removed.
 */
export async function verifyIrIntegrity(ir: unknown, opts: { dirPath?: string } = {}): Promise<IntegrityReport> {
  const errors: string[] = [];
  const parsed = CapabilityIRSchema.safeParse(ir);
  if (!parsed.success) {
    return { ok: false, errors: parsed.error.issues.map((i) => `schema: ${i.path.join('.')}: ${i.message}`) };
  }
  const value = parsed.data;
  const expectedId = computeIrId(value);
  if (expectedId !== value.id) errors.push(`id mismatch: recorded ${value.id}, canonical ${expectedId}`);

  if (opts.dirPath !== undefined) {
    const onDisk = await listFiles(opts.dirPath);
    const expected = [value.source.entrypoint, ...value.artifacts];
    const expectedPaths = new Set(expected.map((a) => a.path));
    for (const rel of onDisk) if (!expectedPaths.has(rel)) errors.push(`unexpected file on disk: ${rel}`);
    for (const a of expected) {
      let buf: Buffer;
      try {
        buf = await readFile(path.join(opts.dirPath, ...a.path.split('/')));
      } catch {
        errors.push(`missing file: ${a.path}`);
        continue;
      }
      const d = digestBlob(buf, a.path);
      if (d.sha256 !== a.sha256) errors.push(`digest mismatch: ${a.path}`);
      if (d.bytes !== a.bytes) errors.push(`size mismatch: ${a.path}`);
    }
  }
  return { ok: errors.length === 0, errors };
}

/**
 * Digest of a blob as recorded in the IR: sha256 / byte length of the normalized UTF-8 text
 * for text files (line-ending and BOM invariant), of the raw bytes for binary files.
 */
export function digestBlob(buf: Uint8Array, filePath: string): { sha256: string; bytes: number } {
  const decoded = decodeBlob(buf, filePath);
  if (decoded.binary) return { sha256: sha256Hex(buf), bytes: buf.length };
  const utf8 = Buffer.from(decoded.text, 'utf8');
  return { sha256: sha256Hex(utf8), bytes: utf8.length };
}
