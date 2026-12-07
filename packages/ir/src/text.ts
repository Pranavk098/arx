/**
 * Byte-level text handling shared by the ingestor and integrity verifier.
 *
 * Everything here is deterministic and checkout-invariant: text artifacts are
 * normalized (BOM stripped, UTF-16 → UTF-8, CRLF/CR → LF) before hashing or
 * tokenizing, so a Windows `core.autocrlf` checkout and a Linux CI checkout of
 * the same commit produce the same digests and the same `CapabilityIR.id`.
 */
import { createHash } from 'node:crypto';
import path from 'node:path';

export type TextEncodingTag = 'utf8' | 'utf8-bom' | 'utf16le-bom' | 'utf16be-bom';
export type ArtifactEncoding = TextEncodingTag | 'binary';

/** How many leading bytes the NUL-byte binary heuristic inspects (git uses the same window). */
export const BINARY_SNIFF_BYTES = 8192;

/** Extensions that are always binary, even when the first 8 KB happen to contain no NUL byte. */
export const BINARY_EXTENSIONS: ReadonlySet<string> = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.tif', '.tiff', '.avif', '.heic',
  '.pdf', '.zip', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.tar', '.jar', '.war', '.whl',
  '.woff', '.woff2', '.ttf', '.otf', '.eot',
  '.mp3', '.mp4', '.wav', '.ogg', '.flac', '.mov', '.webm', '.avi', '.mkv',
  '.wasm', '.exe', '.dll', '.so', '.dylib', '.class', '.pyc', '.o', '.a', '.bin',
  '.sqlite', '.sqlite3', '.db', '.docx', '.xlsx', '.pptx', '.odt', '.psd',
]);

export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

export function detectBom(buf: Uint8Array): TextEncodingTag {
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) return 'utf8-bom';
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return 'utf16le-bom';
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return 'utf16be-bom';
  return 'utf8';
}

function hasNulByte(buf: Uint8Array): boolean {
  const end = Math.min(buf.length, BINARY_SNIFF_BYTES);
  for (let i = 0; i < end; i++) if (buf[i] === 0) return true;
  return false;
}

const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

function swapUtf16Bytes(buf: Uint8Array): Buffer {
  const out = Buffer.alloc(buf.length - (buf.length % 2));
  for (let i = 0; i + 1 < buf.length; i += 2) {
    out[i] = buf[i + 1]!;
    out[i + 1] = buf[i]!;
  }
  return out;
}

export type DecodedBlob =
  | { binary: true; encoding: 'binary' }
  | { binary: false; encoding: TextEncodingTag; text: string };

/**
 * Deterministic text-vs-binary classifier + decoder.
 *
 * Order matters: (1) binary extension, (2) BOM — a UTF-16 file legitimately
 * contains NUL bytes, so the BOM check must run before (3) the NUL-byte scan of
 * the first 8 KB, then (4) strict UTF-8 validation. Bytes that are not valid
 * UTF-8 are treated as binary so they are never tokenized as garbage text.
 */
export function decodeBlob(buf: Uint8Array, filePath: string): DecodedBlob {
  if (BINARY_EXTENSIONS.has(path.extname(filePath).toLowerCase())) return { binary: true, encoding: 'binary' };
  const bom = detectBom(buf);
  let text: string;
  if (bom === 'utf16le-bom') text = Buffer.from(buf.subarray(2)).toString('utf16le');
  else if (bom === 'utf16be-bom') text = swapUtf16Bytes(buf.subarray(2)).toString('utf16le');
  else {
    if (hasNulByte(buf)) return { binary: true, encoding: 'binary' };
    try {
      text = strictUtf8.decode(bom === 'utf8-bom' ? buf.subarray(3) : buf);
    } catch {
      return { binary: true, encoding: 'binary' };
    }
  }
  return { binary: false, encoding: bom, text: normalizeNewlines(text) };
}

export function normalizeNewlines(text: string): string {
  return text.replace(/\r\n?/g, '\n');
}

/**
 * Tokenizer-free estimate, byte-identical to the Gate 2 / Sprint −1 spike
 * (`spike/corpus-audit.mjs`): `max(round(chars/4), word-pieces)`.
 */
export function estimateTokens(text: string): number {
  const pieces = (text.match(/[A-Za-z]+|\d+|[^\sA-Za-z\d]/g) ?? []).reduce(
    (n, p) => n + (/[A-Za-z]/.test(p) ? Math.max(1, Math.ceil(p.length / 6)) : 1),
    0,
  );
  return Math.max(Math.round(text.length / 4), pieces);
}
