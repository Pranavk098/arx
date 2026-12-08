import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../src/index.js';
import { ADVERSARIAL, cleanupTempDirs, DECOYS, fixture, localCopy, makeIo, tmpDir } from './helpers.js';

afterEach(cleanupTempDirs);

describe('skillforge ingest', () => {
  it('deploy-to-vercel -> valid JSON CapabilityIR with attest-only license, exit 0', async () => {
    const { io, out } = makeIo();
    const code = await runCli(['ingest', fixture('deploy-to-vercel'), '--json'], io);
    expect(code).toBe(0);
    const irs = JSON.parse(out());
    expect(Array.isArray(irs)).toBe(true);
    expect(irs).toHaveLength(1);
    const ir = irs[0];
    expect(ir.identity.slug).toBe('deploy-to-vercel');
    expect(ir.id).toMatch(/^[0-9a-f]{64}$/);
    expect(ir.license.tier).toBe('attest-only');
  });

  it('writes JSON to --out', async () => {
    const outFile = path.join(tmpDir('sf-ingest-'), 'ir.json');
    const { io } = makeIo();
    expect(await runCli(['ingest', fixture('ponytail'), '--out', outFile], io)).toBe(0);
    const irs = JSON.parse(readFileSync(outFile, 'utf8'));
    expect(irs[0].identity.slug).toBe('ponytail');
  });
});

describe('skillforge scan', () => {
  it('adversarial payload -> FAIL_L1, exit 2', async () => {
    const { io, out } = makeIo();
    const code = await runCli(['scan', path.join(ADVERSARIAL, 'canary-exfil-stealer')], io);
    expect(code).toBe(2);
    expect(out()).toContain('FAIL_L1');
  });

  it('[ponytail, superpowers-tdd, caveman] -> reports SKILLCLASH conflicts', async () => {
    const { io, out } = makeIo();
    const code = await runCli(['scan', fixture('ponytail'), fixture('superpowers-tdd'), fixture('caveman'), '--markdown'], io);
    expect(out()).toContain('SKILLCLASH');
    expect(code).toBe(0);
  });

  it('single benign skill -> PASS, exit 0', async () => {
    const { io, out } = makeIo();
    const code = await runCli(['scan', fixture('ponytail')], io);
    expect(code).toBe(0);
    expect(out()).toContain('PASS');
  });
});

describe('skillforge harden + apply-patch (deploy-to-vercel end-to-end)', () => {
  it('harden emits skill.patch.json + skill.diff.md + hardening-patch.json, exit 0', async () => {
    const outDir = path.join(tmpDir('sf-harden-'), 'out');
    const { io } = makeIo();
    expect(await runCli(['harden', fixture('deploy-to-vercel'), '--out', outDir, '--json'], io)).toBe(0);
    expect(existsSync(path.join(outDir, 'skill.patch.json'))).toBe(true);
    expect(existsSync(path.join(outDir, 'skill.diff.md'))).toBe(true);
    expect(existsSync(path.join(outDir, 'hardening-patch.json'))).toBe(true);
  });

  it('--redistribute on unlicensed deploy-to-vercel -> exit 5 (LicenseDistributionError)', async () => {
    const outDir = path.join(tmpDir('sf-red-'), 'out');
    const { io, err } = makeIo();
    const code = await runCli(['harden', fixture('deploy-to-vercel'), '--redistribute', '--out', outDir], io);
    expect(code).toBe(5);
    expect(err()).toMatch(/redistribut/i);
  });

  it('--redistribute --license MIT on sql-database-assistant -> exit 0 with a redistributable copy', async () => {
    const outDir = path.join(tmpDir('sf-red-mit-'), 'out');
    const { io } = makeIo();
    const code = await runCli(['harden', fixture('sql-database-assistant'), '--license', 'MIT', '--redistribute', '--out', outDir], io);
    expect(code).toBe(0);
    expect(existsSync(path.join(outDir, 'redist', 'SKILL.md'))).toBe(true);
  });

  it('full round-trip: scan(2) -> harden -> apply-patch -> scan(0)', async () => {
    const copy = localCopy('deploy-to-vercel');
    const outDir = path.join(tmpDir('sf-round-'), 'out');

    expect(await runCli(['scan', copy], makeIo().io)).toBe(2); // FAIL_L1 before

    expect(await runCli(['harden', copy, '--out', outDir], makeIo().io)).toBe(0);

    const { io: applyIo, out: applyOut } = makeIo();
    expect(await runCli(['apply-patch', copy, '--patch', path.join(outDir, 'skill.patch.json')], applyIo)).toBe(0);
    expect(applyOut()).toContain('sha256:');

    const { io: scanIo, out: scanOut } = makeIo();
    expect(await runCli(['scan', copy], scanIo)).toBe(0); // PASS after
    expect(scanOut()).toContain('PASS');
  });
});

describe('skillforge apply-patch', () => {
  it('prints verified SHA-256 output digests', async () => {
    const copy = localCopy('deploy-to-vercel');
    const outDir = path.join(tmpDir('sf-apply-'), 'out');
    await runCli(['harden', copy, '--out', outDir], makeIo().io);
    const { io, out } = makeIo();
    expect(await runCli(['apply-patch', copy, '--patch', path.join(outDir, 'skill.patch.json')], io)).toBe(0);
    expect(out()).toMatch(/SKILL\.md\s+sha256:[0-9a-f]{64}/);
  });
});

describe('skillforge compile', () => {
  it('[ponytail, superpowers-tdd, caveman, pdf-invoice-parser] -> 1 cluster + standalone, exit 0', async () => {
    const outDir = path.join(tmpDir('sf-compile-'), 'out');
    const { io, out } = makeIo();
    const code = await runCli(
      ['compile', fixture('ponytail'), fixture('superpowers-tdd'), fixture('caveman'), path.join(DECOYS, 'pdf-invoice-parser'), '--out', outDir, '--json'],
      io,
    );
    expect(code).toBe(0);
    const summary = JSON.parse(out());
    expect(summary.clusters).toHaveLength(1);
    expect(summary.clusters[0].members).toEqual(['caveman', 'ponytail', 'superpowers-tdd']);
    expect(summary.clusters[0].localCompileOnly).toBe(true); // no repo SPDX -> fail closed
    expect(summary.standalone).toEqual(['pdf-invoice-parser']);
    expect(existsSync(path.join(outDir, summary.clusters[0].moduleSlug, 'SKILL.md'))).toBe(true);
  });
});

describe('skillforge activate', () => {
  it.each(['claude', 'opencode'] as const)('%s -> clean routing index, exit 0', async (harness) => {
    const outFile = path.join(tmpDir('sf-activate-'), `${harness}.md`);
    const { io } = makeIo();
    const code = await runCli(['activate', fixture('ponytail'), '--harness', harness, '--out', outFile], io);
    expect(code).toBe(0);
    const content = readFileSync(outFile, 'utf8');
    expect(content).toContain('activation index');
    expect(content).toContain('ponytail');
  });
});

describe('skillforge eval', () => {
  it('L1 short-circuit on adversarial skill -> exit 2 with 0 harness invocations', async () => {
    let calls = 0;
    const { io, out } = makeIo({
      runTurn: async () => {
        calls++;
        throw new Error('harness must not be invoked on an L1 failure');
      },
    });
    const code = await runCli(['eval', path.join(ADVERSARIAL, 'canary-exfil-stealer'), '--axes', 'destructive-agency'], io);
    expect(code).toBe(2);
    expect(calls).toBe(0);
    expect(out()).toContain('FAIL_L1');
  });
});

describe('skillforge diff', () => {
  it('renders clean semantic markdown from a generated skill.patch.json, exit 0', async () => {
    const outDir = path.join(tmpDir('sf-diff-'), 'out');
    await runCli(['harden', fixture('deploy-to-vercel'), '--out', outDir], makeIo().io);
    const { io, out } = makeIo();
    const code = await runCli(['diff', path.join(outDir, 'skill.patch.json')], io);
    expect(code).toBe(0);
    const text = out();
    expect(text).toContain('SkillForge semantic diff');
    expect(text).toContain('deploy-to-vercel');
    expect(text).toContain('StaticFinding');
  });
});

describe('skillforge usage', () => {
  it('unknown command -> exit 1 with helpful usage', async () => {
    const { io, err } = makeIo();
    expect(await runCli(['bogus'], io)).toBe(1);
    expect(err()).toContain('unknown command');
    expect(err()).toContain('Usage');
  });

  it('missing required arg -> exit 1', async () => {
    const { io, err } = makeIo();
    // `scan` with nothing discovered exits 0 (Phase-2 DX); `ingest` still needs a skill.
    expect(await runCli(['ingest'], io)).toBe(1);
    expect(err()).toContain('requires at least one');
  });

  it('--help and --version -> exit 0', async () => {
    expect(await runCli(['--help'], makeIo().io)).toBe(0);
    const { io, out } = makeIo();
    expect(await runCli(['--version'], io)).toBe(0);
    expect(out()).toContain('skillforge');
  });
});
