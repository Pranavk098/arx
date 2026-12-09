/**
 * Byte-Span Grounding Verifier (defeats A2 hallucinated findings and A3 hallucinated citations
 * by construction). Re-opens every artifact a FindingProof points at, recomputes its digest,
 * re-slices the quoted lines and re-resolves every control citation. Any mismatch drops it.
 */
import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs';
import path from 'node:path';
import { decodeBlob, sha256Hex } from '@arx-sec/ir';
import { FindingProofSchema, type ControlCitation, type FindingProof } from './schemas.js';

/** Read-only citation surface. Directly satisfied by `@arx-sec/control-registry`. */
export interface ControlLookup {
  getControl(controlId: string): ControlCitation | null;
}

export interface GroundingOptions {
  /** Repository root every `artifact.path` is resolved against (and confined to). */
  repoRoot: string;
  controlLookup: ControlLookup;
}

export interface GroundingResult {
  grounded: boolean;
  errors: string[];
  verifiedSha256?: string;
}

/** LF-normalized text: CRLF/CR → LF (decodeBlob also strips a BOM and decodes UTF-16). */
export function normalizeLf(text: string): string {
  return text.replace(/\r\n?/g, '\n');
}

function isInside(root: string, target: string): boolean {
  const rel = path.relative(root, target);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

export function verifyFindingGrounding(proof: unknown, opts: GroundingOptions): GroundingResult {
  const parsed = FindingProofSchema.safeParse(proof);
  if (!parsed.success) {
    return { grounded: false, errors: parsed.error.issues.map((i) => `schema: ${i.path.join('.')}: ${i.message}`) };
  }
  const p = parsed.data;
  const errors: string[] = [];
  let verifiedSha256: string | undefined;

  // 1. Path confinement + digest.
  const root = path.resolve(opts.repoRoot);
  const rawPath = p.artifact.path;
  const target = path.resolve(root, rawPath);
  if (path.isAbsolute(rawPath) || /^[a-zA-Z]:/.test(rawPath) || !isInside(root, target)) {
    errors.push(`path: "${rawPath}" escapes repoRoot`);
  } else if (!existsSync(target) || !statSync(target).isFile()) {
    errors.push(`path: "${rawPath}" does not exist`);
  } else if (!isInside(realpathSync(root), realpathSync(target))) {
    errors.push(`path: "${rawPath}" resolves (via symlink) outside repoRoot`);
  } else {
    const decoded = decodeBlob(readFileSync(target), rawPath);
    if (decoded.binary) {
      errors.push(`path: "${rawPath}" is binary; byte-span grounding needs text`);
    } else {
      const text = normalizeLf(decoded.text);
      const actual = sha256Hex(Buffer.from(text, 'utf8'));
      if (actual !== p.artifact.sha256) {
        errors.push(`sha256: expected ${p.artifact.sha256}, actual ${actual}`);
      } else {
        verifiedSha256 = actual;
      }

      // 2. Exact line slice.
      const lines = text.split('\n');
      const { startLine, endLine, verbatimExcerpt, byteOffset } = p.artifact;
      if (endLine > lines.length) {
        errors.push(`lines: endLine ${endLine} exceeds file length ${lines.length}`);
      } else {
        const slice = lines.slice(startLine - 1, endLine).join('\n');
        if (slice !== verbatimExcerpt) errors.push(`excerpt: lines ${startLine}-${endLine} do not match verbatimExcerpt byte-for-byte`);
        if (byteOffset !== undefined) {
          const spanStart = lines.slice(0, startLine - 1).reduce((n, l) => n + l.length + 1, 0);
          if (byteOffset < spanStart || byteOffset > spanStart + slice.length) {
            errors.push(`byteOffset: ${byteOffset} is outside lines ${startLine}-${endLine}`);
          }
        }
      }
    }
  }

  // 3. Every citation must resolve in the registry and match its canonical fields.
  for (const c of p.controlCitations) {
    const canonical = opts.controlLookup.getControl(c.controlId);
    if (!canonical) {
      errors.push(`citation: unknown controlId "${c.controlId}"`);
      continue;
    }
    for (const field of ['framework', 'agency', 'clauseRef'] as const) {
      if (canonical[field] !== c[field]) {
        errors.push(`citation: ${c.controlId}.${field} "${c[field]}" does not match registry "${canonical[field]}"`);
      }
    }
  }

  const grounded = errors.length === 0;
  return grounded ? { grounded, errors, verifiedSha256: verifiedSha256! } : { grounded, errors };
}

export interface FindingBatchResult {
  grounded: { finding: FindingProof; verifiedSha256: string }[];
  dropped: { finding: unknown; errors: string[] }[];
}

/** Grounds every finding independently; ungrounded findings are dropped, never repaired. */
export function verifyFindingBatch(findings: readonly unknown[], opts: GroundingOptions): FindingBatchResult {
  const out: FindingBatchResult = { grounded: [], dropped: [] };
  for (const f of findings) {
    const r = verifyFindingGrounding(f, opts);
    if (r.grounded) out.grounded.push({ finding: FindingProofSchema.parse(f), verifiedSha256: r.verifiedSha256! });
    else out.dropped.push({ finding: f, errors: r.errors });
  }
  return out;
}
