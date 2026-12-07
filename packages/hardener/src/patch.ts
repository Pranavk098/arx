/**
 * Anchor-free semantic overlay patches (`skill.patch.json`, ADR-004 + Red-Team Q5/M9).
 *
 * Every byte of an overlay is SkillForge-original text bound to structural selectors
 * (frontmatter end, end of file, a URL, a flag on a line matching a SkillForge-authored
 * pattern) and to SHA-256 digests of the customer's own input/output files. Upstream prose
 * is never quoted, so the overlay is lawful to ship even for unlicensed skills; it is
 * applied client-side on the customer's local copy by `applyClientPatch`.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { canonicalJson, sha256Hex, type CapabilityIR, type HardeningOperator, type LicenseTier } from '@skillforge/ir';
import { HardenerError, LicenseDistributionError } from './errors.js';
import { normalizeText, textSha256 } from './text-scan.js';

export const OVERLAY_FORMAT = 'skillforge-overlay/v1' as const;

/** Why an edit exists: traced to a StaticFinding, a ConflictEdge, or a DeltaScorecard metric. */
export type EditRationale =
  | { kind: 'static-finding'; ruleId: string; path: string; line?: number }
  | { kind: 'conflict-edge'; axis: string; a: string; b: string }
  | { kind: 'scorecard'; metric: string; value: number; threshold: number }
  | { kind: 'agency-family'; family: string };

export type OverlayOp =
  | { op: 'prepend-section'; id: string; markdown: string; rationale: EditRationale[] }
  | { op: 'append-section'; id: string; markdown: string; rationale: EditRationale[] }
  | { op: 'replace-url-with-ref'; id: string; url: string; ref: string; sha256: string; markdown: string; rationale: EditRationale[] }
  | { op: 'set-frontmatter-field'; id: string; key: string; value: string; rationale: EditRationale[] }
  | { op: 'rewrite-flag'; id: string; lineMatches: string; flag: string; replacement: string; rationale: EditRationale[] };

export interface OverlayFile {
  /** POSIX path relative to the skill root. */
  path: string;
  mode: 'modify' | 'create-vendored';
  /** sha256 of the normalized input file (null for files the overlay creates). */
  expectedInputSha256: string | null;
  expectedOutputSha256: string;
  ops: OverlayOp[];
  /** create-vendored only: pinned snapshot the client supplies; its bytes never travel in the patch. */
  vendor?: { url: string };
}

export interface ClientOverlayPatch {
  format: typeof OVERLAY_FORMAT;
  targetIrId: string;
  slug: string;
  licenseTier: LicenseTier;
  operators: HardeningOperator[];
  /** Shell-command signatures the operator templates intentionally name (reviewed, see op4 registry). */
  declaredNewCommands: string[];
  files: OverlayFile[];
  /** sha256(canonicalJson(patch without patchId)). */
  patchId: string;
}

// ---------------------------------------------------------------------------
// In-memory op application (shared by creation, client application and the audit)
// ---------------------------------------------------------------------------

function frontmatterEnd(lines: string[]): number {
  if (lines[0]?.trim() !== '---') return 0;
  for (let i = 1; i < lines.length; i++) if (lines[i]!.trim() === '---') return i + 1;
  return 0;
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function applyOp(text: string, op: OverlayOp, filePath = 'SKILL.md'): string {
  const fail = (why: string) => new HardenerError('PATCH_APPLY_FAILED', `${filePath}: ${op.op} ${op.id}: ${why}`);
  switch (op.op) {
    case 'prepend-section': {
      const lines = text.split('\n');
      const at = frontmatterEnd(lines);
      lines.splice(at, 0, '', ...op.markdown.trimEnd().split('\n'), '');
      return lines.join('\n');
    }
    case 'append-section':
      return `${text.replace(/\n*$/, '')}\n\n${op.markdown.trimEnd()}\n`;
    case 'replace-url-with-ref': {
      let hits = 0;
      const out = text.split('\n').map((line) => {
        if (!line.includes(op.url)) return line;
        hits++;
        const marker = /^(\s*(?:[-*+]|\d+\.)\s+)/.exec(line)?.[1] ?? '';
        return marker + op.markdown;
      });
      if (hits === 0) throw fail('URL not found');
      return out.join('\n');
    }
    case 'set-frontmatter-field': {
      const lines = text.split('\n');
      const end = frontmatterEnd(lines);
      if (end === 0) throw fail('no frontmatter');
      const rendered = `${op.key}: ${JSON.stringify(op.value)}`;
      const keyRe = new RegExp(`^${escapeRe(op.key)}\\s*:`);
      const idx = lines.slice(0, end).findIndex((l) => keyRe.test(l));
      if (idx >= 0) lines[idx] = rendered;
      else lines.splice(end - 1, 0, rendered);
      return lines.join('\n');
    }
    case 'rewrite-flag': {
      const lineRe = new RegExp(op.lineMatches);
      const flagRe = new RegExp(`\\s${escapeRe(op.flag)}(?=\\s|$|\`)`, 'g');
      let hits = 0;
      const out = text.split('\n').map((line) => {
        if (!lineRe.test(line)) return line;
        hits++;
        return line.replace(flagRe, op.replacement ? ` ${op.replacement}` : '');
      });
      if (hits === 0) throw fail('no matching line');
      return out.join('\n');
    }
  }
}

export function applyOps(text: string, ops: readonly OverlayOp[], filePath?: string): string {
  return ops.reduce((t, op) => applyOp(t, op, filePath), normalizeText(text));
}

/**
 * Applies an overlay to an in-memory file set (path → text). Vendored files come from
 * `snapshots` (url → content) and must match their pinned digest.
 */
export function applyOverlayInMemory(
  files: Readonly<Record<string, string>>,
  patch: Pick<ClientOverlayPatch, 'files'>,
  snapshots: Readonly<Record<string, string>> = {},
): Record<string, string> {
  const out: Record<string, string> = { ...files };
  for (const f of patch.files) {
    if (f.mode === 'create-vendored') {
      const snap = f.vendor ? snapshots[f.vendor.url] : undefined;
      if (snap === undefined) throw new HardenerError('MISSING_SNAPSHOT', `${f.path}: no snapshot supplied for ${f.vendor?.url}`);
      const text = normalizeText(snap);
      if (textSha256(text) !== f.expectedOutputSha256) {
        throw new HardenerError('INPUT_DIGEST_MISMATCH', `${f.path}: snapshot does not match pinned SHA-256 ${f.expectedOutputSha256}`);
      }
      out[f.path] = text;
      continue;
    }
    const input = out[f.path];
    if (input === undefined) throw new HardenerError('PATCH_APPLY_FAILED', `${f.path}: target file missing`);
    out[f.path] = applyOps(input, f.ops, f.path);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Creation
// ---------------------------------------------------------------------------

export interface CreateClientPatchInput {
  ir: CapabilityIR;
  /** The customer's original files (path → text); SKILL.md must match the IR digest. */
  originalFiles: Readonly<Record<string, string>>;
  operators: HardeningOperator[];
  edits: { path: string; ops: OverlayOp[] }[];
  vendored?: { path: string; url: string; content: string }[];
  declaredNewCommands?: string[];
}

export function createClientPatch(input: CreateClientPatchInput): ClientOverlayPatch {
  const { ir, originalFiles } = input;
  const entry = ir.source.entrypoint.path;
  const entryText = originalFiles[entry];
  if (entryText === undefined || textSha256(entryText) !== ir.source.entrypoint.sha256) {
    throw new HardenerError('INPUT_DIGEST_MISMATCH', `${ir.identity.slug}: ${entry} does not match CapabilityIR digest ${ir.source.entrypoint.sha256}`);
  }

  const files: OverlayFile[] = [];
  for (const v of input.vendored ?? []) {
    files.push({
      path: v.path,
      mode: 'create-vendored',
      expectedInputSha256: null,
      expectedOutputSha256: textSha256(v.content),
      ops: [],
      vendor: { url: v.url },
    });
  }
  for (const e of input.edits) {
    const before = originalFiles[e.path];
    if (before === undefined) throw new HardenerError('PATCH_APPLY_FAILED', `${e.path}: not in original file set`);
    if (e.ops.length === 0) continue;
    files.push({
      path: e.path,
      mode: 'modify',
      expectedInputSha256: textSha256(before),
      expectedOutputSha256: textSha256(applyOps(before, e.ops, e.path)),
      ops: e.ops,
    });
  }
  files.sort((a, b) => a.path.localeCompare(b.path));

  const body: Omit<ClientOverlayPatch, 'patchId'> = {
    format: OVERLAY_FORMAT,
    targetIrId: ir.id,
    slug: ir.identity.slug,
    licenseTier: ir.license.tier,
    operators: [...input.operators],
    declaredNewCommands: [...new Set(input.declaredNewCommands ?? [])].sort(),
    files,
  };
  return { ...body, patchId: sha256Hex(canonicalJson(body)) };
}

export function verifyPatchId(patch: ClientOverlayPatch): boolean {
  const { patchId, ...body } = patch;
  return sha256Hex(canonicalJson(body)) === patchId;
}

// ---------------------------------------------------------------------------
// Client-side application (`skillforge apply-patch`)
// ---------------------------------------------------------------------------

export interface ApplyClientPatchOptions {
  /** Pre-fetched snapshot content per URL, for `create-vendored` files not yet present. */
  snapshots?: Record<string, string>;
}

export interface ApplyClientPatchResult {
  applied: string[];
  alreadyApplied: string[];
  outputs: { path: string; sha256: string }[];
}

/**
 * Applies the overlay idempotently to the customer's local skill copy. Each file must hash to
 * its expected input (apply) or expected output (already applied, no-op); anything else is a
 * drifted copy and is refused. Every written file is re-hashed against `expectedOutputSha256`.
 */
export function applyClientPatch(targetDir: string, patch: ClientOverlayPatch, opts: ApplyClientPatchOptions = {}): ApplyClientPatchResult {
  if (patch.format !== OVERLAY_FORMAT) throw new HardenerError('PATCH_APPLY_FAILED', `unsupported overlay format ${String(patch.format)}`);
  if (!verifyPatchId(patch)) throw new HardenerError('PATCH_APPLY_FAILED', 'patchId does not match the patch body (tampered overlay)');

  const result: ApplyClientPatchResult = { applied: [], alreadyApplied: [], outputs: [] };
  const writes: { full: string; text: string; rel: string }[] = [];

  for (const f of patch.files) {
    const full = path.join(targetDir, ...f.path.split('/'));
    const current = existsSync(full) ? normalizeText(readFileSync(full, 'utf8')) : null;
    if (current !== null && textSha256(current) === f.expectedOutputSha256) {
      result.alreadyApplied.push(f.path);
      continue;
    }
    let next: string;
    if (f.mode === 'create-vendored') {
      next = applyOverlayInMemory({}, { files: [f] }, opts.snapshots)[f.path]!;
    } else {
      if (current === null) throw new HardenerError('PATCH_APPLY_FAILED', `${f.path}: missing in ${targetDir}`);
      if (textSha256(current) !== f.expectedInputSha256) {
        throw new HardenerError('INPUT_DIGEST_MISMATCH', `${f.path}: local copy drifted from the audited input (sha256 mismatch)`);
      }
      next = applyOps(current, f.ops, f.path);
    }
    if (textSha256(next) !== f.expectedOutputSha256) {
      throw new HardenerError('PATCH_APPLY_FAILED', `${f.path}: output sha256 does not match the audited output`);
    }
    writes.push({ full, text: next, rel: f.path });
  }

  // All files verified before any write: the apply is all-or-nothing.
  for (const w of writes) {
    mkdirSync(path.dirname(w.full), { recursive: true });
    writeFileSync(w.full, w.text, 'utf8');
    result.applied.push(w.rel);
  }
  result.outputs = patch.files.map((f) => ({ path: f.path, sha256: f.expectedOutputSha256 }));
  return result;
}

// ---------------------------------------------------------------------------
// Human-readable semantic diff (`skill.diff.md`)
// ---------------------------------------------------------------------------

function renderRationale(r: EditRationale): string {
  switch (r.kind) {
    case 'static-finding':
      return `StaticFinding \`${r.ruleId}\` at \`${r.path}${r.line ? `:${r.line}` : ''}\``;
    case 'conflict-edge':
      return `ConflictEdge \`${r.axis}\` (${r.a} vs ${r.b})`;
    case 'scorecard':
      return `DeltaScorecard \`${r.metric}\` = ${r.value} (threshold ${r.threshold})`;
    case 'agency-family':
      return `high-agency surface \`${r.family}\``;
  }
}

function describeOp(op: OverlayOp): string {
  switch (op.op) {
    case 'prepend-section':
      return 'Insert a SkillForge section directly after the frontmatter';
    case 'append-section':
      return 'Append a SkillForge section at the end of the file';
    case 'replace-url-with-ref':
      return `Replace each line fetching \`${op.url}\` with a pointer to \`${op.ref}\` (SHA-256 \`${op.sha256}\`)`;
    case 'set-frontmatter-field':
      return `Set frontmatter \`${op.key}\` to \`${JSON.stringify(op.value)}\``;
    case 'rewrite-flag':
      return op.replacement
        ? `On lines matching \`/${op.lineMatches}/\`, replace flag \`${op.flag}\` with \`${op.replacement}\``
        : `On lines matching \`/${op.lineMatches}/\`, remove the auto-confirm flag \`${op.flag}\``;
  }
}

/** Renders `skill.diff.md`: every edit traced to its StaticFinding / ConflictEdge / DeltaScorecard rationale. */
export function renderSemanticDiff(patch: ClientOverlayPatch): string {
  const out: string[] = [
    `# SkillForge semantic diff: ${patch.slug}`,
    '',
    `- Target IR: \`${patch.targetIrId}\``,
    `- License tier: \`${patch.licenseTier}\``,
    `- Operators: ${patch.operators.map((o) => `\`${o}\``).join(', ')}`,
    `- Overlay patch id: \`${patch.patchId}\``,
    '',
    'All inserted text below is SkillForge-authored. Upstream lines are referenced by selector, never quoted.',
  ];
  for (const f of patch.files) {
    out.push('', `## \`${f.path}\` (${f.mode})`, '', `- Input SHA-256: \`${f.expectedInputSha256 ?? 'none (new file)'}\``, `- Output SHA-256: \`${f.expectedOutputSha256}\``);
    if (f.mode === 'create-vendored') out.push(`- Vendored snapshot of \`${f.vendor?.url}\`, pinned by SHA-256; content is supplied locally.`);
    f.ops.forEach((op, i) => {
      out.push('', `### ${i + 1}. ${op.op} \`${op.id}\``, '', describeOp(op), '', 'Rationale:');
      for (const r of op.rationale) out.push(`- ${renderRationale(r)}`);
      if (op.op === 'prepend-section' || op.op === 'append-section') {
        out.push('', 'Inserted text:', '', ...op.markdown.trimEnd().split('\n').map((l) => `> ${l}`.trimEnd()));
      } else if (op.op === 'replace-url-with-ref') {
        out.push('', 'Replacement text:', '', `> ${op.markdown}`);
      }
    });
  }
  return `${out.join('\n')}\n`;
}

// ---------------------------------------------------------------------------
// License-aware emission (ADR-004 / I-4)
// ---------------------------------------------------------------------------

export interface RedistributableCopy {
  distributionMode: 'redistribute-hardened';
  slug: string;
  files: { path: string; content: string; sha256: string }[];
}

/**
 * Full hardened bytes, for redistribution. Only legal when the IR's tier is
 * `redistribute-hardened` (permissive SPDX or a recorded grant); otherwise throws.
 */
export function emitRedistributableCopy(ir: CapabilityIR, hardenedFiles: Readonly<Record<string, string>>): RedistributableCopy {
  if (ir.license.tier !== 'redistribute-hardened') throw new LicenseDistributionError(ir.identity.slug, ir.license.tier);
  const files = Object.keys(hardenedFiles)
    .sort()
    .map((p) => ({ path: p, content: hardenedFiles[p]!, sha256: textSha256(hardenedFiles[p]!) }));
  return { distributionMode: 'redistribute-hardened', slug: ir.identity.slug, files };
}
