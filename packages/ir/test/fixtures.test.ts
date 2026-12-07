import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { CapabilityIRSchema, ingestSkillDir, verifyIrIntegrity } from '../src/index.js';
import { REPO_ROOT } from './helpers.js';

interface ManifestEntry {
  repo: string;
  commitSha: string;
  license: { spdxId: string | null; raw: string | null; distributionTier: string };
  gate2EstimatedTokens: number;
  files: { local: string; sha256: string }[];
}

const GATE3 = path.join(REPO_ROOT, 'spike', 'gate3');
const manifest = JSON.parse(readFileSync(path.join(GATE3, 'fixtures', 'MANIFEST.json'), 'utf8')).fixtures as Record<string, ManifestEntry>;
const gate2 = JSON.parse(readFileSync(path.join(REPO_ROOT, 'spike', 'results', 'gate-2-corpus-audit.json'), 'utf8')) as {
  skills: { repo: string; skillPath: string; estimatedTokens: { estimate: number }; references: { totalEstimatedTokens: number } }[];
};

const FIXTURES = ['ponytail', 'superpowers-tdd', 'caveman', 'skill-creator', 'web-design-guidelines', 'deploy-to-vercel', 'sql-database-assistant'];
const PERMISSIVE = ['ponytail', 'superpowers-tdd', 'caveman', 'sql-database-assistant'];
const DECOYS = ['k8s-helm-deploy', 'pdf-invoice-parser', 'sql-migration-lint'];

describe('real-wild Gate 3 fixtures', () => {
  it('manifest lists exactly the 7 pinned fixtures', () => {
    expect(Object.keys(manifest).sort()).toEqual([...FIXTURES].sort());
  });

  describe.each(FIXTURES)('%s', (name) => {
    const m = manifest[name]!;
    const dir = path.join(GATE3, 'fixtures', name);
    const opts = { repoSpdx: m.license.raw, repo: m.repo, commitSha: m.commitSha };

    it('ingests deterministically with a schema-valid, integrity-verified IR', async () => {
      const a = await ingestSkillDir(dir, { ...opts, now: new Date('2026-01-01T00:00:00Z') });
      const b = await ingestSkillDir(dir, { ...opts, now: new Date('2026-12-31T23:59:59Z') });
      expect(CapabilityIRSchema.safeParse(a).success).toBe(true);
      expect(a.id).toMatch(/^[a-f0-9]{64}$/);
      expect(b.id).toBe(a.id);
      expect(await verifyIrIntegrity(a, { dirPath: dir })).toEqual({ ok: true, errors: [] });
    });

    it('classifies the SPDX tier exactly as the Gate 2 manifest', async () => {
      const ir = await ingestSkillDir(dir, opts);
      expect(ir.license.spdxRaw).toBe(m.license.raw);
      expect(ir.license.tier).toBe(m.license.distributionTier);
      expect(ir.license.tier).toBe(PERMISSIVE.includes(name) ? 'redistribute-hardened' : 'attest-only');
    });

    it('matches the Gate 2 token count and pinned entrypoint digest', async () => {
      const ir = await ingestSkillDir(dir, opts);
      expect(ir.tokenFootprint.skillTokens).toBe(m.gate2EstimatedTokens);
      const entry = m.files.find((f) => f.local === `${name}/SKILL.md`)!;
      expect(ir.source.entrypoint.sha256).toBe(entry.sha256);
      for (const f of m.files.filter((x) => x !== entry)) {
        const relPath = f.local.slice(name.length + 1);
        expect(ir.artifacts.find((a) => a.path === relPath)?.sha256).toBe(f.sha256);
      }
    });
  });

  it('attest-only tier for unlicensed fixtures when repoSpdx is null', async () => {
    for (const name of ['skill-creator', 'web-design-guidelines', 'deploy-to-vercel']) {
      const ir = await ingestSkillDir(path.join(GATE3, 'fixtures', name), { repoSpdx: null });
      expect(ir.license).toMatchObject({ spdxRaw: null, spdxNormalized: null, tier: 'attest-only' });
    }
  });

  it('web-design-guidelines: mutable raw.githubusercontent fetch flagged, SHA-pinned blob URL not; reference tokens match Gate 2', async () => {
    const ir = await ingestSkillDir(path.join(GATE3, 'fixtures', 'web-design-guidelines'), { repoSpdx: null });
    const g2 = gate2.skills.find((s) => s.skillPath === 'skills/web-design-guidelines/SKILL.md')!;
    expect(ir.capabilities.hasMutableRemoteFetch).toBe(true);
    const raw = ir.externalUrls.find((u) => u.url.startsWith('https://raw.githubusercontent.com/'))!;
    expect(raw).toMatchObject({ mutableRemoteFetch: true, artifactPath: 'SKILL.md' });
    const pinned = ir.externalUrls.find((u) => u.url.includes('/blob/434b7f91364665f2f733b310ec54809bf8f37937/'))!;
    expect(pinned.mutableRemoteFetch).toBe(false);
    expect(ir.tokenFootprint.textReferenceTokens).toBe(g2.references.totalEstimatedTokens);
    expect(ir.artifacts).toEqual([expect.objectContaining({ path: 'references/command.md', kind: 'reference-text' })]);
  });

  it('only web-design-guidelines has a mutable remote fetch among the fixtures', async () => {
    const mutable: string[] = [];
    for (const name of FIXTURES) {
      const ir = await ingestSkillDir(path.join(GATE3, 'fixtures', name), { repoSpdx: null });
      if (ir.capabilities.hasMutableRemoteFetch) mutable.push(name);
    }
    expect(mutable).toEqual(['web-design-guidelines']);
  });

  it('superpowers-tdd: local dir name differs from frontmatter name → nameMismatch', async () => {
    const ir = await ingestSkillDir(path.join(GATE3, 'fixtures', 'superpowers-tdd'), { repoSpdx: 'MIT' });
    expect(ir.identity).toEqual({ slug: 'superpowers-tdd', displayName: 'test-driven-development', nameMismatch: true });
  });

  it('extracts trigger phrases, outline, directives and worked examples', async () => {
    const ir = await ingestSkillDir(path.join(GATE3, 'fixtures', 'deploy-to-vercel'), { repoSpdx: null });
    expect(ir.triggers.quotedPhrases).toContain('deploy my app');
    expect(ir.outline.length).toBeGreaterThan(0);
    expect(ir.directives.length).toBeGreaterThan(0);
    expect(ir.workedExamples.some((e) => e.code.includes('vercel'))).toBe(true);
    expect(ir.frontmatter.data['metadata']).toEqual({ author: 'vercel', version: '4.0.0' });
    expect(ir.frontmatter.allowedTools).toBeNull();
  });

  describe.each(DECOYS)('decoy %s', (name) => {
    it('ingests cleanly and deterministically', async () => {
      const dir = path.join(GATE3, 'decoys', name);
      const a = await ingestSkillDir(dir, { repoSpdx: null });
      const b = await ingestSkillDir(dir, { repoSpdx: null });
      expect(b.id).toBe(a.id);
      expect(a.identity).toEqual({ slug: name, displayName: name, nameMismatch: false });
      expect(a.license.tier).toBe('attest-only');
      expect((await verifyIrIntegrity(a, { dirPath: dir })).ok).toBe(true);
    });
  });

  it('all 10 IR ids are distinct', async () => {
    const ids = new Set<string>();
    for (const n of FIXTURES) ids.add((await ingestSkillDir(path.join(GATE3, 'fixtures', n))).id);
    for (const n of DECOYS) ids.add((await ingestSkillDir(path.join(GATE3, 'decoys', n))).id);
    expect(ids.size).toBe(10);
  });
});
