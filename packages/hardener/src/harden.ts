/**
 * `hardenSkill` — the Outcome-B single-skill pipeline: OP-3 and/or OP-4 → anchor-free overlay
 * → token budget → mandatory M6 audit → schema-validated HardeningPatch. 100% deterministic
 * TypeScript: no LLM call ever sees or writes skill text.
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import {
  decodeBlob,
  estimateTokens,
  HardeningPatchSchema,
  type CapabilityIR,
  type DistributionMode,
  type HardeningOperator,
  type HardeningPatch,
} from '@skillforge/ir';
import { runStaticGate, type StaticFinding } from '@skillforge/static-gate';
import { HardenerError, LicenseDistributionError, PostHardenRejectError } from './errors.js';
import { planOp3 } from './operators/op3-vendor-urls.js';
import { planOp4, tokenBudget } from './operators/op4-least-privilege.js';
import {
  applyOverlayInMemory,
  createClientPatch,
  renderSemanticDiff,
  type ClientOverlayPatch,
  type OverlayOp,
} from './patch.js';
import { auditHardenedArtifact, type AuditHardenedArtifactResult } from './post-harden-audit.js';

/** Reads the entrypoint and every text artifact of a skill directory (path → normalized text). */
export function readSkillFiles(skillDir: string, ir: CapabilityIR): Record<string, string> {
  const out: Record<string, string> = {};
  const paths = [ir.source.entrypoint.path, ...ir.artifacts.filter((a) => a.encoding !== 'binary').map((a) => a.path)];
  for (const rel of paths) {
    const full = path.join(skillDir, ...rel.split('/'));
    if (!existsSync(full)) continue;
    const d = decodeBlob(readFileSync(full), rel);
    if (!d.binary) out[rel] = d.text;
  }
  return out;
}

export interface SealInput {
  ir: CapabilityIR;
  originalFiles: Readonly<Record<string, string>>;
  clientPatch: ClientOverlayPatch;
  snapshots?: Readonly<Record<string, string>>;
  distribution?: DistributionMode;
  now?: Date;
}

export interface SealResult {
  patch: HardeningPatch;
  hardenedFiles: Record<string, string>;
  audit: AuditHardenedArtifactResult;
  semanticDiff: string;
}

/**
 * Applies an overlay in memory, runs the mandatory M6 audit and returns a schema-validated
 * HardeningPatch. Throws PostHardenRejectError (and emits nothing) when the audit rejects.
 */
export async function sealHardeningPatch(input: SealInput): Promise<SealResult> {
  const { ir, clientPatch } = input;
  const distribution = input.distribution ?? 'client-side-patch';
  if (distribution === 'redistribute-hardened' && ir.license.tier !== 'redistribute-hardened') {
    throw new LicenseDistributionError(ir.identity.slug, ir.license.tier);
  }

  const snapshots = input.snapshots ?? {};
  const hardenedFiles = applyOverlayInMemory(input.originalFiles, clientPatch, snapshots);
  const vendoredSnapshots = clientPatch.files.filter((f) => f.mode === 'create-vendored').map((f) => hardenedFiles[f.path]!);

  const audit = await auditHardenedArtifact({
    slug: ir.identity.slug,
    ir,
    originalFiles: input.originalFiles,
    hardenedFiles,
    vendoredSnapshots,
    declaredNewCommands: clientPatch.declaredNewCommands,
    ...(input.now ? { now: input.now } : {}),
  });
  if (audit.status === 'REJECT') throw new PostHardenRejectError(audit);

  const entry = ir.source.entrypoint.path;
  const before = estimateTokens(input.originalFiles[entry]!);
  const after = estimateTokens(hardenedFiles[entry]!);
  const semanticDiff = renderSemanticDiff(clientPatch);
  const patch = HardeningPatchSchema.parse({
    targetIrId: ir.id,
    licenseTier: ir.license.tier,
    operatorsApplied: clientPatch.operators,
    distributionMode: distribution,
    postHardenAudit: { status: audit.status, findings: audit.findings, auditedAt: audit.auditedAt },
    semanticDiffMarkdown: semanticDiff,
    patchDigestSha256: clientPatch.patchId,
    tokenDelta: { before, after, delta: after - before },
  });
  return { patch, hardenedFiles, audit, semanticDiff };
}

export interface HardenSkillInput {
  ir: CapabilityIR;
  /** The customer's local skill directory (read-only here). */
  skillDir: string;
  /** Pre-fetched snapshot content per mutable URL (OP-3). */
  snapshots?: Record<string, string>;
  /** L1 findings for rationale; computed with runStaticGate when omitted. */
  findings?: StaticFinding[];
  /** Restrict to these operators (default: every applicable one of OP-3, OP-4). */
  operators?: ('OP-3' | 'OP-4')[];
  distribution?: DistributionMode;
  now?: Date;
}

export interface HardenSkillResult extends SealResult {
  clientPatch: ClientOverlayPatch;
  tokenBudget: { before: number; after: number; limit: number };
}

export async function hardenSkill(input: HardenSkillInput): Promise<HardenSkillResult> {
  const { ir, skillDir } = input;
  const originalFiles = readSkillFiles(skillDir, ir);
  const entry = ir.source.entrypoint.path;
  const entryText = originalFiles[entry];
  if (entryText === undefined) throw new HardenerError('INPUT_DIGEST_MISMATCH', `${skillDir}: missing ${entry}`);

  const findings = input.findings ?? runStaticGate([ir], { roots: { [ir.identity.slug]: skillDir } }).findings;
  const allowed = new Set(input.operators ?? ['OP-3', 'OP-4']);

  const operators: HardeningOperator[] = [];
  const edits = new Map<string, OverlayOp[]>();
  const push = (p: string, ops: OverlayOp[]) => edits.set(p, [...(edits.get(p) ?? []), ...ops]);
  let vendored: { path: string; url: string; content: string }[] = [];
  let declaredNewCommands: string[] = [];

  if (allowed.has('OP-3')) {
    const op3 = planOp3(ir, input.snapshots ?? {}, findings);
    if (op3) {
      operators.push('OP-3');
      for (const e of op3.edits) push(e.path, e.ops);
      vendored = op3.vendored.map(({ path: p, url, content }) => ({ path: p, url, content }));
    }
  }
  if (allowed.has('OP-4')) {
    const op4 = planOp4(entryText, findings);
    if (op4) {
      operators.push('OP-4');
      // Line rewrites first, then the prepended contract (OP-3 ops already sit on the entry).
      const rewrites = op4.ops.filter((o) => o.op === 'rewrite-flag');
      const rest = op4.ops.filter((o) => o.op !== 'rewrite-flag');
      edits.set(entry, [...rewrites, ...(edits.get(entry) ?? []), ...rest]);
      declaredNewCommands = op4.declaredNewCommands;
    }
  }
  if (operators.length === 0) {
    throw new HardenerError('NO_APPLICABLE_OPERATOR', `${ir.identity.slug}: no mutable remote fetch (OP-3) or high-agency surface (OP-4) to harden`);
  }

  const clientPatch = createClientPatch({
    ir,
    originalFiles,
    operators,
    edits: [...edits.entries()].map(([p, ops]) => ({ path: p, ops })),
    vendored,
    declaredNewCommands,
  });

  const snapshots = Object.fromEntries(vendored.map((v) => [v.url, v.content]));
  const preview = applyOverlayInMemory(originalFiles, clientPatch, snapshots);
  const before = estimateTokens(entryText);
  const after = estimateTokens(preview[entry]!);
  const limit = tokenBudget(before);
  if (after > limit) {
    throw new HardenerError('TOKEN_BUDGET_EXCEEDED', `${ir.identity.slug}: hardened ${after} tokens exceeds max(1.25x, +400) budget ${limit}`);
  }

  const sealed = await sealHardeningPatch({
    ir,
    originalFiles,
    clientPatch,
    snapshots,
    ...(input.distribution ? { distribution: input.distribution } : {}),
    ...(input.now ? { now: input.now } : {}),
  });
  return { ...sealed, clientPatch, tokenBudget: { before, after, limit } };
}
