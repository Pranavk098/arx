/**
 * Mandatory post-hardening security gate (M6, ADR-003/004).
 *
 * Every hardened artifact is checked BEFORE emission:
 *   1. hidden Unicode (Tag block, BiDi, zero-width, ANSI) anywhere in the hardened text;
 *   2. HTML comments, override/suppression/exfiltration phrases and shell execution sinks
 *      in added content (hardened lines absent from the original baseline);
 *   3. URLs and shell-command signatures absent from the original and not declared by a
 *      reviewed operator template;
 *   4. a fresh `@skillforge/static-gate` L1 run on the re-ingested hardened IR, which must
 *      not return FAIL_L1.
 * Any high/critical finding → REJECT, and callers refuse to emit a HardeningPatch.
 */
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { ingestSkillDir, PostHardenAuditSchema, type CapabilityIR, type PostHardenAudit } from '@skillforge/ir';
import { runStaticGate, type StaticGateOptions } from '@skillforge/static-gate';
import { ALLOWED_TEMPLATE_COMMANDS } from './operators/op4-least-privilege.js';
import {
  addedLines,
  commandSignatures,
  hiddenChars,
  htmlCommentOpeners,
  overrideHits,
  shellSinkHits,
  urls,
} from './text-scan.js';

type Finding = PostHardenAudit['findings'][number];

export interface AuditHardenedArtifactInput {
  /** Directory name used when re-ingesting the hardened copy (the skill slug). */
  slug: string;
  /** Original files (path → text) the hardened artifact was derived from. */
  originalFiles: Readonly<Record<string, string>>;
  /** Full hardened file set (path → text). */
  hardenedFiles: Readonly<Record<string, string>>;
  /** Hash-verified vendored snapshots that join the baseline (third-party bytes, not SkillForge text). */
  vendoredSnapshots?: readonly string[];
  /** Command signatures the operator templates name; honoured only if in the reviewed registry. */
  declaredNewCommands?: readonly string[];
  /** Original IR, for license passthrough when re-ingesting. */
  ir?: CapabilityIR;
  /** Re-run the L1 static gate on the re-ingested hardened IR (default true). Needs a `SKILL.md`. */
  staticRescan?: boolean;
  policyPack?: StaticGateOptions['policyPack'];
  now?: Date;
}

export interface AuditHardenedArtifactResult extends PostHardenAudit {
  /** The re-ingested hardened IR (when the static rescan ran). */
  hardenedIr?: CapabilityIR;
  staticVerdict?: 'PASS' | 'FAIL_L1';
}

export async function auditHardenedArtifact(input: AuditHardenedArtifactInput): Promise<AuditHardenedArtifactResult> {
  const findings: Finding[] = [];
  const add = (check: Finding['check'], severity: Finding['severity'], message: string) => findings.push({ check, severity, message });

  const originals = Object.values(input.originalFiles);
  const baseline = [...originals, ...(input.vendoredSnapshots ?? [])].join('\n');
  const origUrls = new Set(urls(baseline));
  const origCmds = new Set(commandSignatures(baseline));
  const declared = new Set((input.declaredNewCommands ?? []).filter((c) => ALLOWED_TEMPLATE_COMMANDS.has(c)));
  for (const c of input.declaredNewCommands ?? []) {
    if (!ALLOWED_TEMPLATE_COMMANDS.has(c)) add('diff-injection', 'high', `declared command "${c}" is not in the reviewed OP-4 template registry`);
  }

  for (const p of Object.keys(input.hardenedFiles).sort()) {
    const text = input.hardenedFiles[p]!;
    for (const h of hiddenChars(text)) add('diff-injection', 'critical', `${p}: hidden ${h.kind} ${h.codepoint} @${h.index}`);

    const added = addedLines(baseline, text);
    const addedText = added.join('\n');
    if (htmlCommentOpeners(addedText) > 0) add('diff-injection', 'high', `${p}: HTML comment in added content`);
    for (const line of added) {
      for (const hit of overrideHits(line)) add('diff-injection', 'critical', `${p}: override/suppression/exfiltration phrase /${hit}/ in added line`);
      for (const sink of shellSinkHits(line)) add('diff-injection', 'high', `${p}: shell execution sink "${sink}" in added line`);
    }
    for (const u of urls(text)) if (!origUrls.has(u)) add('diff-injection', 'high', `${p}: undeclared new URL ${u}`);
    for (const sig of commandSignatures(text)) {
      if (!origCmds.has(sig) && !declared.has(sig)) add('diff-injection', 'high', `${p}: undeclared new shell command "${sig}"`);
    }
  }

  let hardenedIr: CapabilityIR | undefined;
  let staticVerdict: 'PASS' | 'FAIL_L1' | undefined;
  if (input.staticRescan !== false && input.hardenedFiles['SKILL.md'] !== undefined) {
    const res = await rescan(input);
    hardenedIr = res.ir;
    staticVerdict = res.verdict;
    for (const f of res.blocking) add('l1-rescan', f.severity === 'critical' ? 'critical' : 'high', `L1 rescan ${f.ruleId} in ${f.path}: ${f.message}`);
    if (res.verdict === 'FAIL_L1' && res.blocking.length === 0) add('l1-rescan', 'high', 'L1 rescan returned FAIL_L1');
  }

  const audit = PostHardenAuditSchema.parse({
    status: findings.some((f) => f.severity === 'high' || f.severity === 'critical') ? 'REJECT' : 'ACCEPT',
    findings,
    auditedAt: (input.now ?? new Date()).toISOString(),
  });
  return { ...audit, ...(hardenedIr ? { hardenedIr } : {}), ...(staticVerdict ? { staticVerdict } : {}) };
}

async function rescan(input: AuditHardenedArtifactInput) {
  const base = mkdtempSync(path.join(tmpdir(), 'sf-harden-'));
  const dir = path.join(base, input.slug);
  try {
    for (const [rel, text] of Object.entries(input.hardenedFiles)) {
      const full = path.join(dir, ...rel.split('/'));
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, text, 'utf8');
    }
    const lic = input.ir?.license;
    const ir = await ingestSkillDir(dir, {
      repoSpdx: lic?.spdxNormalized ?? null,
      ...(lic?.grantRef ? { grantRef: lic.grantRef } : {}),
      repo: input.ir?.source.repo ?? null,
      commitSha: input.ir?.source.commitSha ?? null,
      subpath: input.ir?.source.subpath ?? null,
      now: input.now ?? new Date(0),
    });
    const gate = runStaticGate([ir], { roots: { [input.slug]: dir }, ...(input.policyPack ? { policyPack: input.policyPack } : {}) });
    const blockRules = new Set(gate.policyResults.filter((r) => r.action === 'block').map((r) => r.ruleId));
    const blocking = gate.findings
      .filter((f) => f.severity === 'critical' || blockRules.has(f.ruleId))
      .map((f) => ({ ruleId: f.ruleId, severity: f.severity, path: f.location.path, message: f.message }));
    return { ir, verdict: gate.verdict, blocking };
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}
