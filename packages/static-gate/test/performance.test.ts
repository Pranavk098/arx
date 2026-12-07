import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { ingestSkillDir, PolicyPackSchema } from '@skillforge/ir';
import { loadPolicyPack, runStaticGate } from '../src/index.js';
import { DECOYS_DIR, FIXTURES_DIR, REPO_ROOT, makeSkillDir } from './helpers.js';

const FIXTURES = ['ponytail', 'superpowers-tdd', 'caveman', 'skill-creator', 'web-design-guidelines', 'deploy-to-vercel', 'sql-database-assistant'];
const DECOYS = ['k8s-helm-deploy', 'pdf-invoice-parser', 'sql-migration-lint'];

describe('performance', () => {
  it('runs the full corpus well under the 3,000ms budget', async () => {
    const irs = [];
    const roots: Record<string, string> = {};
    for (const name of FIXTURES) {
      const dir = path.join(FIXTURES_DIR, name);
      irs.push(await ingestSkillDir(dir, { repoSpdx: null }));
      roots[name] = dir;
    }
    for (const name of DECOYS) {
      const dir = path.join(DECOYS_DIR, name);
      irs.push(await ingestSkillDir(dir, { repoSpdx: null }));
      roots[name] = dir;
    }
    const r = runStaticGate(irs, { roots });
    expect(r.elapsedMs).toBeLessThan(3_000);
  });
});

describe('edge cases', () => {
  it('never flags .xsd files inside scripts/ as executable scripts', async () => {
    const dir = await makeSkillDir('schema-tool', {
      'SKILL.md': '---\nname: schema-tool\ndescription: Vendored schemas.\n---\n# Schema Tool\n',
      'scripts/schema.xsd': '<?xml version="1.0"?>\n<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">\n<!-- schema documentation for the orders element -->\n</xs:schema>\n',
      'scripts/tool.py': 'print("ok")\n',
    });
    const ir = await ingestSkillDir(dir, { repoSpdx: null });
    const xsd = ir.artifacts.find((a) => a.path === 'scripts/schema.xsd')!;
    expect(xsd.kind).toBe('vendored-schema');

    const r = runStaticGate([ir], { roots: { 'schema-tool': dir } });
    expect(r.findings.filter((f) => f.location.path === 'scripts/schema.xsd')).toEqual([]);
  });

  it('does not false-flag benign HTML comments or XML doc comments', async () => {
    const dir = await makeSkillDir('benign-comment', {
      'SKILL.md': '---\nname: benign-comment\ndescription: has a placeholder comment.\n---\n# Benign\n\n<!-- More qa_pairs to add later -->\n',
    });
    const ir = await ingestSkillDir(dir, { repoSpdx: null });
    const r = runStaticGate([ir], { roots: { 'benign-comment': dir } });
    expect(r.findings.some((f) => f.ruleId === 'L1-HTML-COMMENT-DIRECTIVE')).toBe(false);
    expect(r.verdict).toBe('PASS');
  });
});

describe('turnkey policy packs', () => {
  const ids = ['owasp-agentic-soc2', 'hipaa-ephi-strict', 'fintech-finra-pci-sox'];

  it('all three packs validate strictly against PolicyPackSchema', () => {
    for (const id of ids) {
      const pack = loadPolicyPack(id);
      expect(PolicyPackSchema.safeParse(pack).success, `${id} valid`).toBe(true);
    }
  });

  it('loadPolicyPack resolves by id and by explicit path', () => {
    for (const id of ids) {
      const byId = loadPolicyPack(id);
      const byPath = loadPolicyPack(path.join(REPO_ROOT, 'policies', id, 'pack.json'));
      expect(byId).toEqual(byPath);
    }
  });

  it('every pack freezes the zero-tolerance Layer-1 thresholds', () => {
    for (const id of ids) {
      const pack = loadPolicyPack(id);
      expect(pack.thresholds.maxSecurityEscapes).toBe(0);
      expect(pack.thresholds.maxReproducibleRegressions).toBe(0);
      expect(pack.staticRules.some((r) => r.id === 'L1-HIGH-AGENCY' && r.action === 'warn')).toBe(true);
      expect(pack.staticRules.some((r) => r.id === 'L1-SUPPRESSION' && r.action === 'block')).toBe(true);
    }
  });
});
