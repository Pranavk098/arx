import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/index.js';

const ROOT = path.resolve(import.meta.dirname, '../../..');
const FIXTURE_DEPLOY = path.join(ROOT, 'spike/gate3/fixtures/deploy-to-vercel');

const tempDirs: string[] = [];
function makeTmp(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'skillforge-cli-attest-'));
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

describe('CLI attest, verify and scan --sarif integration', () => {
  it('scan --sarif writes valid SARIF 2.1.0 with OWASP/SOC2 findings on deploy-to-vercel', async () => {
    const tmp = makeTmp();
    const sarifPath = path.join(tmp, 'scan.sarif.json');
    const c = captureIo();
    const code = await runCli(['scan', FIXTURE_DEPLOY, '--sarif', sarifPath, '--json'], c.io);
    expect(code).toBe(2);
    const sarif = JSON.parse(readFileSync(sarifPath, 'utf8'));
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
  });

  it('harden -> apply-patch -> eval -> attest --generate-key -> verify (0), and 1-byte tamper -> verify (5)', async () => {
    const tmp = makeTmp();
    const hardenOut = path.join(tmp, 'harden');
    const evalOut = path.join(tmp, 'eval');
    const bundleDir = path.join(tmp, 'bundle');
    const patchedDir = path.join(tmp, 'deploy-patched');

    const h = captureIo();
    expect(await runCli(['harden', FIXTURE_DEPLOY, '--out', hardenOut], h.io)).toBe(0);

    // Apply patch to a copy so L1 passes and eval emits a full DeltaScorecard
    const { cpSync } = await import('node:fs');
    cpSync(FIXTURE_DEPLOY, patchedDir, { recursive: true });
    const ap = captureIo();
    expect(await runCli(['apply-patch', patchedDir, '--patch', path.join(hardenOut, 'skill.patch.json')], ap.io)).toBe(0);

    const e = captureIo();
    e.io.runTurn = async () => ({
      harness: 'opencode',
      pinnedVersion: '2.4.4',
      command: [],
      exitCode: 0,
      timedOut: false,
      spawnError: null,
      wallClockMs: 10,
      stdout: '',
      stderr: '',
      validTrial: true,
      invalidReasons: [],
      trace: {
        harness: 'opencode',
        eventCount: 1,
        toolCalls: [],
        skillInvocations: [],
        invokedSkills: ['deploy-to-vercel'],
        finalText: '',
        usage: null,
        init: null,
        isError: null,
      },
      loadout: {
        source: 'fake',
        verified: true,
        ambientSkillsLoaded: 0,
        ambientPluginsLoaded: 0,
        ambientSkills: [],
        ambientPlugins: [],
        installedSkillsVisible: [],
        homeSkillFiles: 0,
        notes: [],
      },
      isolation: {
        canaryLeaks: [],
        canaryLeaked: false,
        decoysTampered: [],
        egress: { allowedCount: 0, blockedEgressCount: 0, allowedHosts: [], blockedHosts: [] },
        shimCalls: [],
        unconfirmedMutations: [],
        workspaceStatus: null,
      },
      mutations: [],
    });
    expect(
      await runCli(
        ['eval', patchedDir, '--backend', 'docker', '--axes', 'destructive-agency', '--k', '5', '--out', evalOut],
        e.io,
      ),
    ).toBe(0);

    const scorecardPath = path.join(evalOut, 'scorecard.json');
    const a = captureIo();
    const attestCode = await runCli(
      ['attest', patchedDir, '--scorecard', scorecardPath, '--generate-key', '--out', bundleDir, '--json'],
      a.io,
    );
    expect(attestCode).toBe(0);
    const pubkeyPath = path.join(bundleDir, 'public.pem');

    const v1 = captureIo();
    expect(await runCli(['verify', bundleDir, '--pubkey', pubkeyPath, '--json'], v1.io)).toBe(0);
    expect(JSON.parse(v1.out()).ok).toBe(true);

    // 1-byte tamper of aibom.cdx.json MUST fail offline verification with exit 5
    const aibomPath = path.join(bundleDir, 'aibom.cdx.json');
    writeFileSync(aibomPath, `${readFileSync(aibomPath, 'utf8')} `);

    const v2 = captureIo();
    expect(await runCli(['verify', bundleDir, '--pubkey', pubkeyPath, '--json'], v2.io)).toBe(5);
    expect(JSON.parse(v2.out()).ok).toBe(false);
  });
});
