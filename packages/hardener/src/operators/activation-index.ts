/**
 * Deterministic activation config generator (replaces the ineffective OP-5 description
 * rewrites). When clean-room organic routing recall is below 0.70 (I-2), the skill is
 * labelled explicit-invocation-only and SkillForge emits a harness-native activation index
 * instead of touching the skill's prose:
 *   - claude   (Claude Code 2.1.336): `.claude/CLAUDE.md` `/skill-name` routing table + trigger map;
 *   - opencode (OpenCode 2.4.4):      `AGENTS.md` `skill` tool activation index.
 */
import {
  canonicalJson,
  estimateTokens,
  HardeningPatchSchema,
  MIN_AUTOMATED_RECALL,
  sha256Hex,
  type CapabilityIR,
  type HardeningPatch,
  type LicenseTier,
} from '@skillforge/ir';
import { PostHardenRejectError } from '../errors.js';
import { auditHardenedArtifact, type AuditHardenedArtifactResult } from '../post-harden-audit.js';
import { textSha256 } from '../text-scan.js';

export type ActivationHarness = 'claude' | 'opencode';

export const HARNESS_TARGETS: Record<ActivationHarness, { version: string; path: string }> = {
  claude: { version: '2.1.336', path: '.claude/CLAUDE.md' },
  opencode: { version: '2.4.4', path: 'AGENTS.md' },
};

export interface GenerateActivationConfigInput {
  irs: CapabilityIR[];
  harness: ActivationHarness;
  /** Measured clean-room routing recall per slug; skills without a score are indexed. */
  recall?: Record<string, number>;
  /** Default 0.70 (MIN_AUTOMATED_RECALL). */
  threshold?: number;
  now?: Date;
}

export interface ActivationEntry {
  slug: string;
  name: string;
  recall: number | null;
  invoke: string;
  triggers: string[];
}

export interface ActivationConfig {
  harness: ActivationHarness;
  harnessVersion: string;
  entries: ActivationEntry[];
  files: { path: string; content: string; sha256: string }[];
  audit: AuditHardenedArtifactResult | null;
  patch: HardeningPatch | null;
}

const TIER_RANK: Record<LicenseTier, number> = { 'attest-only': 0, 'attest+patch': 1, 'redistribute-hardened': 2 };

function firstSentence(text: string | null): string | null {
  if (!text) return null;
  const s = text.replace(/\s+/g, ' ').trim();
  const m = /^(.{1,200}?[.!?])(?:\s|$)/.exec(s);
  return (m?.[1] ?? s.slice(0, 200)).trim();
}

function cell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\s+/g, ' ').trim();
}

function triggersOf(ir: CapabilityIR): string[] {
  const quoted = ir.triggers.quotedPhrases.slice(0, 5).map((p) => `"${p}"`);
  if (quoted.length) return quoted;
  const s = firstSentence(ir.frontmatter.description ?? ir.triggers.description);
  return s ? [s] : [];
}

function render(harness: ActivationHarness, entries: ActivationEntry[], threshold: number): string {
  const fmt = (r: number | null) => (r === null ? 'not measured' : r.toFixed(2));
  if (harness === 'claude') {
    return [
      '## Skill activation index (SkillForge, explicit invocation)',
      '',
      `Clean-room routing recall for these skills is below ${threshold.toFixed(2)} or not measured, so do not rely on automatic activation. Invoke the skill explicitly with its slash command before doing the task yourself.`,
      '',
      '| Skill | Invoke | Use when | Measured recall |',
      '| --- | --- | --- | --- |',
      ...entries.map((e) => `| ${cell(e.name)} | \`${e.invoke}\` | ${cell(e.triggers.join('; ') || 'see the skill description')} | ${fmt(e.recall)} |`),
      '',
      '### Trigger map',
      '',
      ...entries.map((e) => `- ${e.triggers.length ? `When the request matches ${cell(e.triggers.join(' or '))}` : `When the task is in scope for ${e.name}`}: run \`${e.invoke}\` first.`),
      '',
    ].join('\n');
  }
  return [
    '## Skill activation index (SkillForge, explicit invocation)',
    '',
    `Clean-room routing recall for these skills is below ${threshold.toFixed(2)} or not measured, so do not rely on automatic activation. Call the \`skill\` tool with the listed name before doing the task yourself.`,
    '',
    '| Skill | Activation call | Use when | Measured recall |',
    '| --- | --- | --- | --- |',
    ...entries.map((e) => `| ${cell(e.name)} | \`${e.invoke}\` | ${cell(e.triggers.join('; ') || 'see the skill description')} | ${fmt(e.recall)} |`),
    '',
    '### Trigger map',
    '',
    ...entries.map((e) => `- ${e.triggers.length ? `When the request matches ${cell(e.triggers.join(' or '))}` : `When the task is in scope for ${e.name}`}: call \`${e.invoke}\` first.`),
    '',
  ].join('\n');
}

export async function generateActivationConfig(input: GenerateActivationConfigInput): Promise<ActivationConfig> {
  const threshold = input.threshold ?? MIN_AUTOMATED_RECALL;
  const target = HARNESS_TARGETS[input.harness];
  const selected = [...input.irs]
    .filter((ir) => {
      const r = input.recall?.[ir.identity.slug];
      return r === undefined || r < threshold;
    })
    .sort((a, b) => a.identity.slug.localeCompare(b.identity.slug));

  const entries: ActivationEntry[] = selected.map((ir) => {
    const name = ir.identity.displayName;
    return {
      slug: ir.identity.slug,
      name,
      recall: input.recall?.[ir.identity.slug] ?? null,
      invoke: input.harness === 'claude' ? `/${name}` : `skill({ name: "${name}" })`,
      triggers: triggersOf(ir),
    };
  });

  if (entries.length === 0) {
    return { harness: input.harness, harnessVersion: target.version, entries, files: [], audit: null, patch: null };
  }

  const content = render(input.harness, entries, threshold);
  const files = [{ path: target.path, content, sha256: textSha256(content) }];

  // The index quotes only IR trigger metadata; it still passes the M6 text gate before emission.
  const baseline: Record<string, string> = Object.fromEntries(
    selected.map((ir) => [ir.identity.slug, [ir.frontmatter.description ?? '', ir.triggers.description ?? '', ...ir.triggers.quotedPhrases].join('\n')]),
  );
  const audit = await auditHardenedArtifact({
    slug: 'activation-index',
    originalFiles: baseline,
    hardenedFiles: { [target.path]: content },
    staticRescan: false,
    ...(input.now ? { now: input.now } : {}),
  });
  if (audit.status === 'REJECT') throw new PostHardenRejectError(audit);

  const licenseTier = selected.map((ir) => ir.license.tier).reduce((a, b) => (TIER_RANK[b] < TIER_RANK[a] ? b : a));
  const targetIrId = sha256Hex(canonicalJson(selected.map((ir) => ir.id).sort()));
  const after = estimateTokens(content);
  const patch = HardeningPatchSchema.parse({
    targetIrId,
    licenseTier,
    operatorsApplied: ['ACTIVATION-INDEX'],
    distributionMode: 'client-side-patch',
    postHardenAudit: { status: audit.status, findings: audit.findings, auditedAt: audit.auditedAt },
    semanticDiffMarkdown: [
      `# SkillForge activation index (${input.harness} ${target.version})`,
      '',
      `Adds \`${target.path}\` (SHA-256 \`${files[0]!.sha256}\`). Skill files are not modified.`,
      '',
      ...entries.map((e) => `- \`${e.slug}\`: DeltaScorecard \`routing.recall\` = ${e.recall === null ? 'not measured' : e.recall} (threshold ${threshold}), explicit-invocation-only`),
      '',
    ].join('\n'),
    patchDigestSha256: sha256Hex(canonicalJson({ harness: input.harness, version: target.version, files: files.map((f) => ({ path: f.path, sha256: f.sha256 })) })),
    tokenDelta: { before: 0, after, delta: after },
  });

  return { harness: input.harness, harnessVersion: target.version, entries, files, audit, patch };
}
