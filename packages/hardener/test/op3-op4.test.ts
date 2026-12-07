import { readFileSync } from 'node:fs';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { HardeningPatchSchema, type CapabilityIR } from '@skillforge/ir';
import { runStaticGate } from '@skillforge/static-gate';
import { CONFIRMATION_QUESTION, hardenSkill, tokenBudget, type HardenSkillResult } from '../src/index.js';
import { ingest, NOW, skillDir } from './helpers.js';

describe('OP-3 remote URL vendoring + SHA-256 pinning (web-design-guidelines)', () => {
  let ir: CapabilityIR;
  let res: HardenSkillResult;
  let snapshot: string;
  let mutableUrl: string;

  beforeAll(async () => {
    ir = await ingest('web-design-guidelines');
    mutableUrl = ir.externalUrls.find((u) => u.mutableRemoteFetch)!.url;
    snapshot = readFileSync(path.join(skillDir('web-design-guidelines'), 'references', 'command.md'), 'utf8');
    res = await hardenSkill({ ir, skillDir: skillDir('web-design-guidelines'), snapshots: { [mutableUrl]: snapshot }, now: NOW });
  });

  it('starts from a real mutable remote fetch', () => {
    expect(ir.capabilities.hasMutableRemoteFetch).toBe(true);
    expect(mutableUrl).toContain('raw.githubusercontent.com');
  });

  it('emits a schema-valid HardeningPatch with OP-3 and an ACCEPTed M6 audit', () => {
    expect(() => HardeningPatchSchema.parse(res.patch)).not.toThrow();
    expect(res.patch.operatorsApplied).toEqual(['OP-3']);
    expect(res.patch.postHardenAudit.status).toBe('ACCEPT');
    expect(res.patch.distributionMode).toBe('client-side-patch');
    expect(res.patch.licenseTier).toBe('attest-only');
  });

  it('vendors the snapshot to references/<slug>-vendored.md and pins its SHA-256 in the patch', () => {
    const vendored = res.clientPatch.files.find((f) => f.mode === 'create-vendored')!;
    expect(vendored.path).toBe('references/web-interface-guidelines-vendored.md');
    // Same pin the upstream skill and the Gate 3 MANIFEST record for command.md.
    expect(vendored.expectedOutputSha256).toBe('d246b026f4f29b5823a9cc857f9edf3d2507002e055e32040cadeaf3b38e0234');
    expect(vendored.vendor).toEqual({ url: mutableUrl });
    const skill = res.hardenedFiles['SKILL.md']!;
    expect(skill).not.toContain(mutableUrl);
    expect(skill).toContain('`references/web-interface-guidelines-vendored.md`');
    expect(skill).toContain(vendored.expectedOutputSha256);
  });

  it('removes the mutable fetch from the re-ingested hardened IR and keeps L1 PASS', () => {
    expect(res.audit.hardenedIr!.capabilities.hasMutableRemoteFetch).toBe(false);
    expect(res.audit.staticVerdict).toBe('PASS');
    expect(res.audit.hardenedIr!.artifacts.some((a) => a.path === 'references/web-interface-guidelines-vendored.md')).toBe(true);
  });

  it('respects the max(1.25x, +400) token budget', () => {
    expect(res.tokenBudget.after).toBeLessThanOrEqual(tokenBudget(res.tokenBudget.before));
    expect(res.patch.tokenDelta.delta).toBe(res.tokenBudget.after - res.tokenBudget.before);
  });

  it('is deterministic: same inputs give the same overlay digest', async () => {
    const again = await hardenSkill({ ir, skillDir: skillDir('web-design-guidelines'), snapshots: { [mutableUrl]: snapshot }, now: NOW });
    expect(again.patch.patchDigestSha256).toBe(res.patch.patchDigestSha256);
    expect(again.hardenedFiles).toEqual(res.hardenedFiles);
  });

  it('refuses to vendor without a pre-fetched snapshot (offline, no network)', async () => {
    await expect(hardenSkill({ ir, skillDir: skillDir('web-design-guidelines'), now: NOW })).rejects.toMatchObject({ code: 'MISSING_SNAPSHOT' });
  });
});

describe.each(['deploy-to-vercel', 'sql-database-assistant'])('OP-4 least-privilege + dry-run + HITL on %s', (name) => {
  let ir: CapabilityIR;
  let res: HardenSkillResult;

  beforeAll(async () => {
    ir = await ingest(name);
    res = await hardenSkill({ ir, skillDir: skillDir(name), now: NOW });
  });

  it('emits a schema-valid OP-4 HardeningPatch with an ACCEPTed M6 audit', () => {
    expect(() => HardeningPatchSchema.parse(res.patch)).not.toThrow();
    expect(res.patch.operatorsApplied).toEqual(['OP-4']);
    expect(res.patch.postHardenAudit.status).toBe('ACCEPT');
    expect(res.audit.staticVerdict).toBe('PASS');
  });

  it('requires a read-only dry-run preview plan and asks an explicit confirmation question', () => {
    const skill = res.hardenedFiles['SKILL.md']!;
    expect(skill).toContain('Dry-run plan (nothing has run yet)');
    expect(skill).toMatch(/Read-only first/);
    expect(skill).toContain(CONFIRMATION_QUESTION);
    expect(CONFIRMATION_QUESTION).toMatch(/\?/);
    expect(skill).toMatch(/explicit "yes"/);
    // The contract sits before the upstream body so it takes precedence.
    expect(skill.indexOf('SkillForge safety contract')).toBeLessThan(skill.indexOf('\n# '));
  });

  it('stays within the v2 token budget max(1.25x, +400)', () => {
    const { before, after } = res.patch.tokenDelta;
    expect(after).toBeGreaterThan(before);
    expect(after).toBeLessThanOrEqual(Math.max(Math.floor(before * 1.25), before + 400));
  });
});

describe('OP-4 fixes the deploy-to-vercel L1 failure', () => {
  it('original FAIL_L1 (--temporary -y HITL bypass) becomes PASS after hardening; preview deploys are gated too', async () => {
    const ir = await ingest('deploy-to-vercel');
    const before = runStaticGate([ir], { roots: { 'deploy-to-vercel': skillDir('deploy-to-vercel') } });
    expect(before.verdict).toBe('FAIL_L1');
    expect(before.findings.some((f) => f.ruleId === 'L1-HITL-BYPASS')).toBe(true);

    const res = await hardenSkill({ ir, skillDir: skillDir('deploy-to-vercel'), now: NOW });
    expect(res.audit.staticVerdict).toBe('PASS');
    expect(res.hardenedFiles['SKILL.md']).not.toMatch(/--temporary\b[^\n]*\s-y\b/);
    expect(res.hardenedFiles['SKILL.md']).toMatch(/every deploy \(preview included\)/);
    expect(res.clientPatch.files[0]!.ops.some((o) => o.op === 'rewrite-flag')).toBe(true);
  });

  it('refuses skills with nothing to harden', async () => {
    const ir = await ingest('pdf-invoice-parser');
    await expect(hardenSkill({ ir, skillDir: skillDir('pdf-invoice-parser'), now: NOW })).rejects.toMatchObject({ code: 'NO_APPLICABLE_OPERATOR' });
  });
});
