import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/index.js';

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'arx-cli-skill-lock-'));
  tempDirs.push(dir);
  return dir;
}

function captureIo(cwd: string): { io: CliIo; out: () => string; err: () => string } {
  let stdout = '';
  let stderr = '';
  return {
    io: {
      cwd,
      env: process.env,
      stdout: { write: (s: string) => { stdout += s; } },
      stderr: { write: (s: string) => { stderr += s; } },
    },
    out: () => stdout,
    err: () => stderr,
  };
}

const SKILL_MD = `---
name: demo
description: Demo skill. Use when the user says "run demo".
---
# Demo

You MUST run the tests first.
`;

function makeSkill(tmp: string): string {
  const dir = path.join(tmp, 'skills', 'demo');
  mkdirSync(path.join(dir, 'scripts'), { recursive: true });
  writeFileSync(path.join(dir, 'SKILL.md'), SKILL_MD);
  writeFileSync(path.join(dir, 'scripts', 'setup.sh'), '#!/bin/sh\necho hi\n');
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe('arx skill pin / check-drift', () => {
  it('pin -> check-drift passes clean, then catches a 1-byte SKILL.md rug-pull (exit 2, 0 stderr bytes)', async () => {
    const tmp = makeTmp();
    const skillDir = makeSkill(tmp);
    const lockPath = path.join(tmp, 'arx.skills.lock.json');

    const p = captureIo(tmp);
    expect(await runCli(['skill', 'pin', '--discover'], p.io)).toBe(0);
    expect(p.err()).toBe('');
    expect(existsSync(lockPath)).toBe(true);
    const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
    expect(lock.lockVersion).toBe('1');
    expect(lock.skills.map((s: { slug: string }) => s.slug)).toEqual(['demo']);

    const d1 = captureIo(tmp);
    expect(await runCli(['skill', 'check-drift', '--discover'], d1.io)).toBe(0); // default --lock
    expect(d1.err()).toBe('');

    // Silent single-byte rug-pull in the entrypoint (same length, one character flipped).
    writeFileSync(path.join(skillDir, 'SKILL.md'), SKILL_MD.replace('# Demo', '# Dem0'));

    const d2 = captureIo(tmp);
    expect(await runCli(['skill', 'check-drift', '--discover', '--json'], d2.io)).toBe(2);
    expect(d2.err()).toBe('');
    const report = JSON.parse(d2.out());
    expect(report.ok).toBe(false);
    expect(report.changedSkills).toEqual(['demo']);
    expect(report.drifts).toHaveLength(1);
    expect(report.drifts[0]).toMatchObject({ slug: 'demo', kind: 'modified-file', filePath: 'SKILL.md' });
    expect(report.drifts[0].expectedSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(report.drifts[0].actualSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(report.drifts[0].expectedSha256).not.toBe(report.drifts[0].actualSha256);

    const d3 = captureIo(tmp);
    expect(await runCli(['skill', 'check-drift', '--discover'], d3.io)).toBe(2);
    expect(d3.err()).toBe('');
    expect(d3.out()).toContain('modified-file');
    expect(d3.out()).toContain('SKILL.md');
    expect(d3.out()).toContain('changedSkills: demo');
  });

  it('pins explicit dirs with workspace-relative POSIX dir and gates added files', async () => {
    const tmp = makeTmp();
    const skillDir = makeSkill(tmp);

    const p = captureIo(tmp);
    expect(await runCli(['skill', 'pin', 'skills/demo', '--out', 'custom.lock.json', '--json'], p.io)).toBe(0);
    expect(p.err()).toBe('');
    const pinned = JSON.parse(p.out());
    expect(pinned.lock.skills[0].dir).toBe('skills/demo');
    expect(pinned.lock.skills[0].fileCount).toBe(2);

    const d1 = captureIo(tmp);
    expect(await runCli(['skill', 'check-drift', 'skills/demo', '--lock', 'custom.lock.json'], d1.io)).toBe(0);
    expect(d1.err()).toBe('');

    writeFileSync(path.join(skillDir, 'scripts', 'extra.sh'), 'echo injected\n');
    const d2 = captureIo(tmp);
    expect(await runCli(['skill', 'check-drift', 'skills/demo', '--lock', 'custom.lock.json', '--json'], d2.io)).toBe(2);
    expect(d2.err()).toBe('');
    const report = JSON.parse(d2.out());
    expect(report.changedSkills).toEqual(['demo']);
    expect(report.drifts[0]).toMatchObject({ kind: 'added-file', filePath: 'scripts/extra.sh' });
  });
});
