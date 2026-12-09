/**
 * Anti-TOCTOU verified patch applier.
 *
 * Refuses (fail-closed) unless the result is VERIFIED and the Kernel's Gate 4 attestation was
 * self-verified. Before any byte is written it re-hashes every target file on disk and compares
 * against the verified before-state (LF-normalized SHA-256); any drift throws. Writes are limited
 * to `result.declaredScope.allowedFiles`. Never pushes or merges.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { decodeBlob, sha256Hex } from '@arx-sec/ir';
import { normalizeLf, normalizeRelPath } from '@arx-sec/verifier-kernel';
import { UnverifiedPatchError } from './pr-generator.js';
import type { RemediationHarnessResult } from './proposer.js';

export class DriftBeforeApplyError extends Error {
  constructor(readonly paths: string[]) {
    super(`target file(s) changed on disk since verification (TOCTOU): ${paths.join(', ')}`);
    this.name = 'DriftBeforeApplyError';
  }
}

export interface AppliedDigest {
  path: string;
  /** null when the file did not exist before (a newly-added file). */
  beforeSha256: string | null;
  afterSha256: string;
}

export interface ApplyVerifiedPatchResult {
  appliedFiles: string[];
  digests: AppliedDigest[];
}

export interface ApplyVerifiedPatchOptions {
  dryRun?: boolean;
}

const lfSha256 = (text: string): string => sha256Hex(Buffer.from(normalizeLf(text), 'utf8'));

function changedFiles(result: RemediationHarnessResult): string[] {
  const after = result.afterFiles ?? {};
  return Object.keys(after)
    .filter((p) => result.beforeFiles[p] !== after[p])
    .sort();
}

/** LF-normalized SHA-256 of the file currently on disk, or null when absent. */
function diskSha256(repoRoot: string, rel: string): string | null {
  const full = path.resolve(repoRoot, ...normalizeRelPath(rel).split('/'));
  if (!existsSync(full)) return null;
  const d = decodeBlob(readFileSync(full), rel);
  if (d.binary) return null;
  return lfSha256(d.text);
}

export function applyVerifiedPatch(result: RemediationHarnessResult, repoRoot: string, opts: ApplyVerifiedPatchOptions = {}): ApplyVerifiedPatchResult {
  if (result.verdict !== 'VERIFIED' || result.proof?.gate4_attestation.selfVerified !== true) {
    throw new UnverifiedPatchError([...(result.proof?.rejectionReasons ?? []), ...result.harnessRejectionReasons]);
  }

  const after = result.afterFiles ?? {};
  const allowed = new Set((result.declaredScope?.allowedFiles ?? []).map(normalizeRelPath));
  const files = changedFiles(result).filter((p) => allowed.has(normalizeRelPath(p)));

  // Anti-TOCTOU: the on-disk before-state must still match what the Kernel verified.
  const drifted: string[] = [];
  for (const rel of files) {
    const before = result.beforeFiles[rel];
    const onDisk = diskSha256(repoRoot, rel);
    if (before === undefined) {
      if (onDisk !== null) drifted.push(rel); // newly-added file already exists on disk
    } else if (onDisk !== lfSha256(before)) {
      drifted.push(rel);
    }
  }
  if (drifted.length > 0) throw new DriftBeforeApplyError(drifted);

  const digests: AppliedDigest[] = files.map((rel) => ({
    path: rel,
    beforeSha256: result.beforeFiles[rel] === undefined ? null : lfSha256(result.beforeFiles[rel]!),
    afterSha256: lfSha256(after[rel]!),
  }));

  if (!opts.dryRun) {
    for (const rel of files) {
      const full = path.resolve(repoRoot, ...normalizeRelPath(rel).split('/'));
      writeFileSync(full, after[rel]!, 'utf8');
    }
  }
  return { appliedFiles: files, digests };
}
