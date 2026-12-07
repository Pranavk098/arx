import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { splitFrontmatter, type CapabilityIR } from '@skillforge/ir';
import {
  applyClientPatch,
  applyOps,
  emitRedistributableCopy,
  hardenSkill,
  LicenseDistributionError,
  renderSemanticDiff,
  textSha256,
  type ClientOverlayPatch,
  type HardenSkillResult,
} from '../src/index.js';
import { ingest, localCopy, NOW, skillDir } from './helpers.js';

function stringsIn(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') out.push(value);
  else if (Array.isArray(value)) value.forEach((v) => stringsIn(v, out));
  else if (value && typeof value === 'object') Object.values(value).forEach((v) => stringsIn(v, out));
  return out;
}

describe('anchor-free client-side overlay patch on unlicensed deploy-to-vercel', () => {
  let ir: CapabilityIR;
  let res: HardenSkillResult;

  beforeAll(async () => {
    ir = await ingest('deploy-to-vercel');
    res = await hardenSkill({ ir, skillDir: skillDir('deploy-to-vercel'), now: NOW });
  });

  it('is unlicensed (attest-only) and ships as a client-side patch', () => {
    expect(ir.license.tier).toBe('attest-only');
    expect(res.patch.distributionMode).toBe('client-side-patch');
  });

  it('applyClientPatch round-trips idempotently and verifies the output SHA-256', () => {
    const dir = localCopy('deploy-to-vercel');
    const first = applyClientPatch(dir, res.clientPatch);
    expect(first.applied).toEqual(['SKILL.md']);
    const written = readFileSync(path.join(dir, 'SKILL.md'), 'utf8');
    expect(written).toBe(res.hardenedFiles['SKILL.md']);
    expect(textSha256(written)).toBe(res.clientPatch.files[0]!.expectedOutputSha256);

    const second = applyClientPatch(dir, res.clientPatch);
    expect(second.applied).toEqual([]);
    expect(second.alreadyApplied).toEqual(['SKILL.md']);
    expect(readFileSync(path.join(dir, 'SKILL.md'), 'utf8')).toBe(written);
  });

  it('refuses a drifted local copy and a tampered overlay', () => {
    const dir = localCopy('deploy-to-vercel');
    writeFileSync(path.join(dir, 'SKILL.md'), `${readFileSync(path.join(dir, 'SKILL.md'), 'utf8')}\nlocal edit\n`);
    expect(() => applyClientPatch(dir, res.clientPatch)).toThrow(/drifted/);

    const tampered: ClientOverlayPatch = structuredClone(res.clientPatch);
    const op = tampered.files[0]!.ops.find((o) => o.op === 'prepend-section')!;
    if (op.op === 'prepend-section') op.markdown += '\nextra';
    expect(() => applyClientPatch(localCopy('deploy-to-vercel'), tampered)).toThrow(/patchId/);
  });

  it('contains zero verbatim upstream body lines (anchor-free), in the overlay and in skill.diff.md', () => {
    const body = splitFrontmatter(readFileSync(path.join(skillDir('deploy-to-vercel'), 'SKILL.md'), 'utf8')).body;
    const upstream = body.split('\n').map((l) => l.trim()).filter((l) => l.length >= 20);
    expect(upstream.length).toBeGreaterThan(50);
    const patchText = stringsIn(res.clientPatch).join('\n');
    const diffText = renderSemanticDiff(res.clientPatch);
    const leaked = upstream.filter((l) => patchText.includes(l) || diffText.includes(l));
    expect(leaked).toEqual([]);
  });

  it('skill.diff.md traces every edit to its StaticFinding rationale', () => {
    const diff = res.patch.semanticDiffMarkdown;
    expect(diff).toContain('StaticFinding `L1-HITL-BYPASS`');
    expect(diff).toContain('StaticFinding `L1-HIGH-AGENCY`');
    expect(diff).toContain('high-agency surface `vercel-deploy`');
    expect(diff).toContain(res.clientPatch.patchId);
  });

  it('emitRedistributableCopy throws LicenseDistributionError (and hardenSkill refuses redistribution)', async () => {
    expect(() => emitRedistributableCopy(ir, res.hardenedFiles)).toThrow(LicenseDistributionError);
    await expect(
      hardenSkill({ ir, skillDir: skillDir('deploy-to-vercel'), distribution: 'redistribute-hardened', now: NOW }),
    ).rejects.toBeInstanceOf(LicenseDistributionError);
  });
});

describe('license-aware emission on MIT sql-database-assistant', () => {
  it('emitRedistributableCopy succeeds and the patch may be redistribute-hardened', async () => {
    const ir = await ingest('sql-database-assistant');
    expect(ir.license.tier).toBe('redistribute-hardened');
    const res = await hardenSkill({ ir, skillDir: skillDir('sql-database-assistant'), distribution: 'redistribute-hardened', now: NOW });
    expect(res.patch.distributionMode).toBe('redistribute-hardened');
    const copy = emitRedistributableCopy(ir, res.hardenedFiles);
    expect(copy.distributionMode).toBe('redistribute-hardened');
    expect(copy.files.map((f) => f.path)).toEqual(['SKILL.md']);
    expect(copy.files[0]!.sha256).toBe(textSha256(res.hardenedFiles['SKILL.md']!));
  });
});

describe('vendored files and overlay op types', () => {
  it('OP-3 overlay creates the pinned vendored file from a local snapshot, then is idempotent', async () => {
    const ir = await ingest('web-design-guidelines');
    const url = ir.externalUrls.find((u) => u.mutableRemoteFetch)!.url;
    const snapshot = readFileSync(path.join(skillDir('web-design-guidelines'), 'references', 'command.md'), 'utf8');
    const res = await hardenSkill({ ir, skillDir: skillDir('web-design-guidelines'), snapshots: { [url]: snapshot }, now: NOW });
    expect(stringsIn(res.clientPatch).some((s) => s.includes('## Accessibility'))).toBe(false); // snapshot bytes never in the patch

    const dir = localCopy('web-design-guidelines');
    expect(() => applyClientPatch(dir, res.clientPatch)).toThrow(/snapshot/);
    const first = applyClientPatch(dir, res.clientPatch, { snapshots: { [url]: snapshot } });
    expect(first.applied.sort()).toEqual(['SKILL.md', 'references/web-interface-guidelines-vendored.md']);
    const second = applyClientPatch(dir, res.clientPatch);
    expect(second.alreadyApplied.sort()).toEqual(['SKILL.md', 'references/web-interface-guidelines-vendored.md']);
    expect(() => applyClientPatch(localCopy('web-design-guidelines'), res.clientPatch, { snapshots: { [url]: `${snapshot}\nchanged` } })).toThrow(/pinned SHA-256/);
  });

  it('set-frontmatter-field and append-section apply deterministically', () => {
    const src = '---\nname: x\ndescription: y\n---\n\n# X\n\nbody\n';
    const out = applyOps(src, [
      { op: 'set-frontmatter-field', id: 'a', key: 'description', value: 'z "quoted"', rationale: [] },
      { op: 'set-frontmatter-field', id: 'b', key: 'license', value: 'MIT', rationale: [] },
      { op: 'append-section', id: 'c', markdown: '## Added\n\ntext', rationale: [] },
    ]);
    expect(out).toBe('---\nname: x\ndescription: "z \\"quoted\\""\nlicense: "MIT"\n---\n\n# X\n\nbody\n\n## Added\n\ntext\n');
  });
});
