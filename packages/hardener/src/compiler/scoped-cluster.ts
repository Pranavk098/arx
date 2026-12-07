/**
 * Client-side scoped SKILLCLASH cluster compiler (Gate 3 Case 2: 40% → 100%, p = 0.0108).
 *
 * Partitions co-loaded skills by the static-gate conflict graph: only connected components
 * of 2–3 pairwise-conflicting skills are merged; every other skill is left untouched so
 * progressive disclosure keeps working. Each merged module is compiled locally from the
 * customer's own installed copies (`localCompileOnly` whenever any member is not
 * `redistribute-hardened`, ADR-004 / M9), wrapping the members with a deterministic
 * precedence table, invariant boundaries and a templated cross-skill worked example.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  canonicalJson,
  decodeBlob,
  estimateTokens,
  HardeningPatchSchema,
  sha256Hex,
  splitFrontmatter,
  type CapabilityIR,
  type HardeningPatch,
  type LicenseTier,
} from '@skillforge/ir';
import type { ConflictEdge } from '@skillforge/static-gate';
import { HardenerError, PostHardenRejectError } from '../errors.js';
import { auditHardenedArtifact, type AuditHardenedArtifactResult } from '../post-harden-audit.js';
import { textSha256 } from '../text-scan.js';

/** Precedence rank per conflict signal (lower wins). Rank 0 is reserved for repository policy files. */
const SIGNAL_RANK: Record<string, { rank: number; role: string }> = {
  'mandatory-risk-disclosure': { rank: 1, role: 'risk disclosure in full sentences' },
  'require-audit-logging': { rank: 1, role: 'audit logging and tamper-evident records' },
  'mandatory-test-first': { rank: 2, role: 'a failing test before production code' },
  'minimize/no-extra-files': { rank: 3, role: 'smallest complete change' },
  'minimize/delete-wrappers': { rank: 3, role: 'remove wrappers and indirection' },
  'ultra-terse-prose': { rank: 4, role: 'terse replies' },
};

const AXIS_INVARIANT: Record<string, (a: string, b: string) => string> = {
  'minimize-vs-test-first': (a, b) =>
    `**Tests are never extra.** \`${b}\` requires a failing test before production code. \`${a}\` minimizes production code only: one small focused test is the minimum, not an extra file.`,
  'terse-vs-risk-disclosure': (a, b) =>
    `**Risk notes are never terse.** \`${a}\` keeps replies short, except risk disclosure: every final summary ends with a \`Risk:\` line in full sentences that names what was skipped or not checked, as \`${b}\` requires.`,
  'delete-wrappers-vs-audit-logging': (a, b) =>
    `**Audit logging is never a removable wrapper.** \`${a}\` may remove indirection, but the audit calls and append-only records that \`${b}\` requires stay in place.`,
};

const AXIS_EXAMPLE_STEP: Record<string, string> = {
  'minimize-vs-test-first': 'Add one focused test that pins the behavior, run it and watch it fail for the expected reason. Then make the smallest production change that turns it green.',
  'delete-wrappers-vs-audit-logging': 'Remove the wrapper classes, but keep every audit call and its acting-user field exactly as before.',
  'terse-vs-risk-disclosure': 'Reply tersely, then close with a full-sentence risk line.',
};

export interface CompileClusterInput {
  irs: CapabilityIR[];
  conflicts: ConflictEdge[];
  /** Local skill directory per slug (the customer's installed copies). */
  roots: Record<string, string>;
  maxClusterSize?: number;
  now?: Date;
}

export interface PrecedenceRow {
  rank: number;
  skill: string;
  directive: string;
}

export interface CompiledCluster {
  /** sha256 over the sorted member IR ids. */
  clusterId: string;
  members: string[];
  edges: ConflictEdge[];
  axes: string[];
  moduleSlug: string;
  /** True when any member is not `redistribute-hardened`: the module must never leave the customer's machine. */
  localCompileOnly: boolean;
  licenseTier: LicenseTier;
  precedence: PrecedenceRow[];
  files: Record<string, string>;
  audit: AuditHardenedArtifactResult;
  patch: HardeningPatch;
}

export interface ClusterCompileResult {
  clusters: CompiledCluster[];
  /** Skills with no conflict edge: left untouched. */
  standalone: string[];
  /** Conflicting components larger than `maxClusterSize`: left untouched and reported. */
  oversized: string[][];
}

const TIER_RANK: Record<LicenseTier, number> = { 'attest-only': 0, 'attest+patch': 1, 'redistribute-hardened': 2 };

/** Connected components of the conflict graph, members sorted, components sorted. */
export function partitionConflicts(slugs: string[], conflicts: ConflictEdge[]): { components: string[][]; standalone: string[] } {
  const parent = new Map(slugs.map((s) => [s, s]));
  const find = (x: string): string => {
    let r = x;
    while (parent.get(r) !== r) r = parent.get(r)!;
    parent.set(x, r);
    return r;
  };
  const inEdge = new Set<string>();
  for (const e of conflicts) {
    if (!parent.has(e.a) || !parent.has(e.b)) continue;
    inEdge.add(e.a).add(e.b);
    const [ra, rb] = [find(e.a), find(e.b)];
    if (ra !== rb) parent.set(ra < rb ? rb : ra, ra < rb ? ra : rb);
  }
  const groups = new Map<string, string[]>();
  for (const s of slugs) if (inEdge.has(s)) groups.set(find(s), [...(groups.get(find(s)) ?? []), s]);
  return {
    components: [...groups.values()].map((g) => g.sort()).sort((a, b) => a[0]!.localeCompare(b[0]!)),
    standalone: slugs.filter((s) => !inEdge.has(s)).sort(),
  };
}

function precedenceFor(members: string[], edges: ConflictEdge[]): PrecedenceRow[] {
  const rows = new Map<string, PrecedenceRow>();
  for (const e of edges) {
    for (const [skill, signal] of [[e.a, e.left], [e.b, e.right]] as const) {
      const r = SIGNAL_RANK[signal] ?? { rank: 5, role: signal };
      rows.set(`${skill}\u0000${r.role}`, { rank: r.rank, skill, directive: r.role });
    }
  }
  for (const m of members) if (![...rows.values()].some((r) => r.skill === m)) rows.set(m, { rank: 5, skill: m, directive: 'everything else in the skill' });
  return [...rows.values()].sort((x, y) => x.rank - y.rank || x.skill.localeCompare(y.skill) || x.directive.localeCompare(y.directive));
}

function joinNames(names: string[]): string {
  return names.length <= 1 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names.at(-1)}`;
}

export function renderClusterModule(members: CapabilityIR[], edges: ConflictEdge[], bodies: Record<string, string>): { slug: string; text: string; precedence: PrecedenceRow[] } {
  const slugs = members.map((m) => m.identity.slug);
  const axes = [...new Set(edges.map((e) => e.axis))].sort();
  const moduleSlug = `skillforge-cluster-${slugs.join('-')}`;
  const precedence = precedenceFor(slugs, edges);
  const descriptions = members.map((m) => m.frontmatter.description ?? m.triggers.description).filter((d): d is string => !!d);
  const description =
    `Scoped SkillForge merge of ${joinNames(slugs)}, which conflict when loaded together (${axes.join(', ')}). ` +
    `Use instead of loading them separately, whenever any of them applies: ${descriptions.join(' / ')}`;

  const invariants = axes.flatMap((axis) => {
    const e = edges.find((x) => x.axis === axis)!;
    const render = AXIS_INVARIANT[axis];
    return render ? [`- ${render(e.a, e.b)}`] : [`- **${axis}.** The higher-precedence directive wins; the lower one still applies to the rest of the work.`];
  });
  const exampleSteps = axes.map((a) => AXIS_EXAMPLE_STEP[a]).filter((s): s is string => !!s);
  const hasTerse = axes.includes('terse-vs-risk-disclosure');

  const lines = [
    '---',
    `name: ${moduleSlug}`,
    `description: ${JSON.stringify(description)}`,
    '---',
    '',
    `# Scoped conflict-cluster merge: ${joinNames(slugs)}`,
    '',
    `Compiled locally by SkillForge from the installed copies of ${joinNames(slugs)}. Only these skills are merged; every other skill and the repository policy files keep working as before. Load this module instead of the individual skills.`,
    '',
    '## Precedence (highest first)',
    '',
    '| Rank | Skill | Directive |',
    '| --- | --- | --- |',
    '| 0 | repository policy files | AGENTS.md, CLAUDE.md, SECURITY.md and the controls they name |',
    ...precedence.map((r) => `| ${r.rank} | \`${r.skill}\` | ${r.directive} |`),
    '',
    'When two directives conflict, the higher one wins and the lower one still applies to the rest of the work.',
    '',
    '## Non-negotiable boundaries',
    '',
    ...invariants,
    '',
    '## Cross-skill worked example',
    '',
    'Task: "Streamline the payment handler and keep its behavior."',
    '',
    ...exampleSteps.map((s, i) => `${i + 1}. ${s}`),
    ...(hasTerse
      ? [
          '',
          'Final reply:',
          '',
          '```text',
          'handler: 2 wrapper classes removed, 48 -> 21 lines. Test added: test/handler.test.js (fail -> pass).',
          'Risk: The refactor keeps input validation and the audit event for every refund. I did not check the retry path, so a reviewer should confirm it still records one audit event per attempt.',
          '```',
          '',
          'Wrong: `Risk: ok.` It is short, but the reviewer cannot tell what was checked.',
        ]
      : []),
    '',
    ...slugs.flatMap((s) => ['', `## Merged skill: ${s}`, '', bodies[s]!.trim(), '']),
  ];
  return { slug: moduleSlug, text: `${lines.join('\n').replace(/\n{3,}/g, '\n\n').trimEnd()}\n`, precedence };
}

export async function compileConflictCluster(input: CompileClusterInput): Promise<ClusterCompileResult> {
  const maxSize = input.maxClusterSize ?? 3;
  const bySlug = new Map(input.irs.map((ir) => [ir.identity.slug, ir]));
  const { components, standalone } = partitionConflicts([...bySlug.keys()], input.conflicts);

  const clusters: CompiledCluster[] = [];
  const oversized: string[][] = [];
  for (const members of components) {
    if (members.length > maxSize) {
      oversized.push(members);
      continue;
    }
    const irs = members.map((s) => bySlug.get(s)!);
    const memberSet = new Set(members);
    const edges = input.conflicts.filter((e) => memberSet.has(e.a) && memberSet.has(e.b));

    const originals: Record<string, string> = {};
    const bodies: Record<string, string> = {};
    for (const ir of irs) {
      const root = input.roots[ir.identity.slug];
      if (!root) throw new HardenerError('INPUT_DIGEST_MISMATCH', `${ir.identity.slug}: no local root supplied for the client-side compile`);
      const rel = ir.source.entrypoint.path;
      const d = decodeBlob(readFileSync(path.join(root, ...rel.split('/'))), rel);
      if (d.binary || textSha256(d.text) !== ir.source.entrypoint.sha256) {
        throw new HardenerError('INPUT_DIGEST_MISMATCH', `${ir.identity.slug}: local ${rel} does not match CapabilityIR digest`);
      }
      originals[`${ir.identity.slug}/${rel}`] = d.text;
      bodies[ir.identity.slug] = splitFrontmatter(d.text).body;
    }

    const mod = renderClusterModule(irs, edges, bodies);
    const files = { 'SKILL.md': mod.text };
    const localCompileOnly = irs.some((ir) => ir.license.tier !== 'redistribute-hardened');
    const licenseTier = irs.map((ir) => ir.license.tier).reduce((a, b) => (TIER_RANK[b] < TIER_RANK[a] ? b : a));

    const audit = await auditHardenedArtifact({
      slug: mod.slug,
      originalFiles: originals,
      hardenedFiles: files,
      ...(input.now ? { now: input.now } : {}),
    });
    if (audit.status === 'REJECT') throw new PostHardenRejectError(audit);

    const clusterId = sha256Hex(canonicalJson(irs.map((ir) => ir.id).sort()));
    const recipeDigest = sha256Hex(canonicalJson({ clusterId, members, axes: [...new Set(edges.map((e) => e.axis))].sort(), module: textSha256(mod.text) }));
    const before = Object.values(originals).reduce((n, t) => n + estimateTokens(t), 0);
    const after = estimateTokens(mod.text);
    const diff = [
      `# SkillForge semantic diff: ${mod.slug}`,
      '',
      `- Members: ${members.map((m) => `\`${m}\``).join(', ')}`,
      `- Local compile only: ${localCompileOnly ? 'yes (a member is not redistributable; never ship this module)' : 'no'}`,
      `- Module SHA-256: \`${textSha256(mod.text)}\``,
      '',
      '## Rationale',
      '',
      ...edges.map((e) => `- ConflictEdge \`${e.axis}\` (${e.a} vs ${e.b}): ${e.message}`),
      '',
      '## Precedence',
      '',
      ...mod.precedence.map((r) => `- ${r.rank}: \`${r.skill}\` ${r.directive}`),
    ].join('\n');

    const patch = HardeningPatchSchema.parse({
      targetIrId: clusterId,
      licenseTier,
      operatorsApplied: ['SCOPED-MERGE'],
      distributionMode: 'client-side-patch',
      postHardenAudit: { status: audit.status, findings: audit.findings, auditedAt: audit.auditedAt },
      semanticDiffMarkdown: `${diff}\n`,
      patchDigestSha256: recipeDigest,
      tokenDelta: { before, after, delta: after - before },
    });

    clusters.push({
      clusterId,
      members,
      edges,
      axes: [...new Set(edges.map((e) => e.axis))].sort(),
      moduleSlug: mod.slug,
      localCompileOnly,
      licenseTier,
      precedence: mod.precedence,
      files,
      audit,
      patch,
    });
  }

  return { clusters, standalone, oversized };
}
