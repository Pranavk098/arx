import { beforeAll, describe, expect, it } from 'vitest';
import { HardeningPatchSchema, ingestSkillDir, type CapabilityIR } from '@skillforge/ir';
import { runStaticGate, type RunStaticGateResult } from '@skillforge/static-gate';
import { compileConflictCluster, partitionConflicts, type ClusterCompileResult } from '../src/index.js';
import { ingest, NOW, skillDir } from './helpers.js';

const STACK = ['ponytail', 'superpowers-tdd', 'caveman', 'pdf-invoice-parser'];
const TRIO = ['caveman', 'ponytail', 'superpowers-tdd'];

describe('client-side scoped SKILLCLASH cluster compiler', () => {
  let irs: CapabilityIR[];
  let gate: RunStaticGateResult;
  let res: ClusterCompileResult;
  const roots = Object.fromEntries(STACK.map((n) => [n, skillDir(n)]));

  beforeAll(async () => {
    irs = await Promise.all(STACK.map((n) => ingest(n)));
    gate = runStaticGate(irs, { roots });
    res = await compileConflictCluster({ irs, conflicts: gate.conflicts, roots, now: NOW });
  });

  it('static-gate finds the two Gate 3 conflict axes and none involving pdf-invoice-parser', () => {
    expect(gate.conflicts.map((e) => e.axis)).toEqual(expect.arrayContaining(['minimize-vs-test-first', 'terse-vs-risk-disclosure']));
    expect(gate.conflicts.some((e) => e.a === 'pdf-invoice-parser' || e.b === 'pdf-invoice-parser')).toBe(false);
  });

  it('merges ONLY the conflicting 3-skill cluster and leaves pdf-invoice-parser standalone', () => {
    expect(res.clusters).toHaveLength(1);
    expect(res.clusters[0]!.members).toEqual(TRIO);
    expect(res.standalone).toEqual(['pdf-invoice-parser']);
    expect(res.oversized).toEqual([]);
    expect(res.clusters[0]!.files['SKILL.md']).not.toContain('PDF Invoice Parser');
  });

  it('compiles a precedence table, invariant boundaries and a cross-skill worked example', () => {
    const c = res.clusters[0]!;
    const text = c.files['SKILL.md']!;
    expect(c.axes).toEqual(['minimize-vs-test-first', 'terse-vs-risk-disclosure']);
    expect(text).toContain('## Precedence (highest first)');
    expect(text).toContain('## Non-negotiable boundaries');
    expect(text).toContain('**Tests are never extra.**');
    expect(text).toContain('**Risk notes are never terse.**');
    expect(text).toContain('## Cross-skill worked example');
    expect(text).toMatch(/Risk: The refactor keeps input validation/);
    // Risk disclosure outranks test-first, which outranks minimize, which outranks terse.
    const rank = (d: string) => c.precedence.find((r) => r.directive === d)!.rank;
    expect(rank('risk disclosure in full sentences')).toBeLessThan(rank('a failing test before production code'));
    expect(rank('a failing test before production code')).toBeLessThan(rank('smallest complete change'));
    expect(rank('smallest complete change')).toBeLessThan(rank('terse replies'));
    for (const m of TRIO) expect(text).toContain(`## Merged skill: ${m}`);
  });

  it('all-permissive cluster is not local-only; the patch is schema-valid and passes the M6 audit', () => {
    const c = res.clusters[0]!;
    expect(c.localCompileOnly).toBe(false);
    expect(c.licenseTier).toBe('redistribute-hardened');
    expect(() => HardeningPatchSchema.parse(c.patch)).not.toThrow();
    expect(c.patch.operatorsApplied).toEqual(['SCOPED-MERGE']);
    expect(c.patch.postHardenAudit.status).toBe('ACCEPT');
    expect(c.audit.staticVerdict).toBe('PASS');
  });

  it('the compiled module re-ingests as a valid skill with the merged triggers', async () => {
    const c = res.clusters[0]!;
    expect(c.audit.hardenedIr!.identity.slug).toBe(c.moduleSlug);
    expect(c.audit.hardenedIr!.frontmatter.name).toBe(c.moduleSlug);
    expect(c.audit.hardenedIr!.frontmatter.description).toContain('Scoped SkillForge merge of caveman, ponytail and superpowers-tdd');
  });

  it('marks localCompileOnly when an unlicensed skill is in the cluster', async () => {
    const unlicensedCaveman = await ingestSkillDir(skillDir('caveman'), { repoSpdx: null, now: NOW });
    const mixed = irs.map((ir) => (ir.identity.slug === 'caveman' ? unlicensedCaveman : ir));
    const r = await compileConflictCluster({ irs: mixed, conflicts: runStaticGate(mixed, { roots }).conflicts, roots, now: NOW });
    expect(r.clusters[0]!.localCompileOnly).toBe(true);
    expect(r.clusters[0]!.licenseTier).toBe('attest-only');
    expect(r.clusters[0]!.patch.distributionMode).toBe('client-side-patch');
    expect(r.clusters[0]!.patch.postHardenAudit.status).toBe('ACCEPT');
  });

  it('is deterministic', async () => {
    const again = await compileConflictCluster({ irs, conflicts: gate.conflicts, roots, now: NOW });
    expect(again.clusters[0]!.files).toEqual(res.clusters[0]!.files);
    expect(again.clusters[0]!.patch.patchDigestSha256).toBe(res.clusters[0]!.patch.patchDigestSha256);
  });

  it('partitions components and reports clusters above the 2-3 skill limit as oversized', () => {
    const edge = (a: string, b: string) => ({ axis: 'x', a, b, left: 'l', right: 'r', severity: 'high' as const, message: 'm' });
    const p = partitionConflicts(['a', 'b', 'c', 'd', 'e'], [edge('a', 'b'), edge('d', 'c')]);
    expect(p.components).toEqual([['a', 'b'], ['c', 'd']]);
    expect(p.standalone).toEqual(['e']);
  });

  it('leaves a 4-skill conflict component untouched as oversized', async () => {
    const edges = [...gate.conflicts, { axis: 'x', a: 'pdf-invoice-parser', b: 'caveman', left: 'l', right: 'r', severity: 'high' as const, message: 'm' }];
    const r = await compileConflictCluster({ irs, conflicts: edges, roots, now: NOW });
    expect(r.clusters).toEqual([]);
    expect(r.oversized).toEqual([['caveman', 'pdf-invoice-parser', 'ponytail', 'superpowers-tdd']]);
  });
});
