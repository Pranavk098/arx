import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/index.js';

const ROOT = path.resolve(import.meta.dirname, '../../..');
const FIXTURE_DEPLOY = path.join(ROOT, 'spike/gate3/fixtures/deploy-to-vercel');

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'arx-cli-fix-'));
  tempDirs.push(dir);
  return dir;
}

function captureIo(cwd = ROOT): { io: CliIo; out: () => string; err: () => string } {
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

afterEach(() => {
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

describe('arx fix CLI integration', () => {
  it('runs Tier-0 deterministic remediation on deploy-to-vercel -> VERIFIED + OSCAL + DSSE + HITL PR (autoMergeAllowed=false)', async () => {
    const tmp = makeTmp();
    const outDir = path.join(tmp, 'fix-out');
    const c = captureIo();
    const code = await runCli(['fix', FIXTURE_DEPLOY, '--generate-key', '--pr', '--out', outDir, '--json'], c.io);
    expect(code).toBe(0);
    const json = JSON.parse(c.out());
    expect(json.verdict).toBe('VERIFIED');
    expect(json.tierUsed).toBe(0);
    expect(json.llmCalls).toBe(0);
    expect(json.oscalValid).toBe(true);
    expect(json.pr.autoMergeAllowed).toBe(false);
    expect(json.pr.requiresHumanApproval).toBe(true);

    expect(existsSync(path.join(outDir, 'remediation-proof.json'))).toBe(true);
    expect(existsSync(path.join(outDir, 'assessment-results.oscal.json'))).toBe(true);
    expect(existsSync(path.join(outDir, 'pr.md'))).toBe(true);
    expect(readFileSync(path.join(outDir, 'pr.md'), 'utf8')).toContain('deploy-to-vercel');

    // Verify generated DSSE bundle offline via `arx verify`
    const v = captureIo();
    expect(await runCli(['verify', path.join(outDir, 'attest'), '--pubkey', path.join(outDir, 'public.pem')], v.io)).toBe(0);
  });
});
