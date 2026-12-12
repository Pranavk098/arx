import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { ExecResult, OsSandboxExecFn, OsSandboxPlan } from '@arx-sec/sandbox';
import { runCli } from '../src/index.js';
import type { RunIo } from '../src/commands/run.js';
import { cleanupTempDirs, makeIo, tmpDir } from './helpers.js';

afterEach(cleanupTempDirs);

const ENV = { PATH: '/usr/bin', HOME: '/home/alice', USERPROFILE: '/home/alice', GITHUB_TOKEN: 'ghp_secret' };

function setup(extra: Partial<RunIo> = {}) {
  const cwd = tmpDir('arx-run-');
  writeFileSync(path.join(cwd, '.env'), 'SECRET=1\n');
  mkdirSync(path.join(cwd, '.claude'));
  const calls: { cmd: string; args: readonly string[] }[] = [];
  const exec: OsSandboxExecFn = async (cmd, args) => {
    calls.push({ cmd, args });
    const r: ExecResult = { exitCode: 0, timedOut: false, spawnError: null, stdout: 'child-out\n', stderr: '', wallClockMs: 1 };
    return r;
  };
  const io = makeIo({ cwd, env: ENV, ...({ osSandboxExec: exec, ...extra } as Partial<RunIo>) });
  return { cwd, calls, ...io };
}

describe('arx run --os-sandbox', () => {
  it('requires --os-sandbox (no bare-host mode)', async () => {
    const { io, err, calls } = setup({ osSandboxWhich: () => '/x' });
    expect(await runCli(['run', '--', 'node', '-v'], io)).toBe(1);
    expect(err()).toMatch(/requires --os-sandbox/);
    expect(calls).toHaveLength(0);
  });

  it('--print-profile --json prints the linux bwrap plan without executing', async () => {
    const { io, out, calls, cwd } = setup();
    const code = await runCli(['run', '--os-sandbox', '--platform', 'linux', '--print-profile', '--json', '--', 'node', 'x.js'], io);
    expect(code).toBe(0);
    expect(calls).toHaveLength(0);
    const plan = JSON.parse(out()) as OsSandboxPlan;
    expect(plan.backend).toBe('bwrap');
    expect(plan.argv).toContain('--unshare-net');
    expect(plan.landlockPolicy?.minKernel).toBe('5.13');
    const envMask = plan.deniedPaths.find((d) => d.spec === '.env');
    expect(envMask?.kind).toBe('file');
    expect(plan.argv.join(' ')).toContain(`/dev/null ${envMask!.path}`);
    expect(envMask!.path.endsWith('/.env')).toBe(true);
    expect(cwd).toBeTruthy();
    expect(plan.env).not.toHaveProperty('GITHUB_TOKEN');
  });

  it('--print-profile renders the Seatbelt profile as text', async () => {
    const { io, out } = setup();
    const code = await runCli(['run', '--os-sandbox', '--platform', 'darwin', '--print-profile', '--deny-path', '~/.vault-token'], io);
    expect(code).toBe(0);
    expect(out()).toContain('backend sandbox-exec');
    expect(out()).toContain('(version 1)');
    expect(out()).toContain('(deny file-read* file-write* (subpath "/home/alice/.ssh"))');
    expect(out()).toContain('(subpath "/home/alice/.vault-token")');
    expect(out()).toContain('(deny network-outbound)');
  });

  it('--allow-network drops the egress block', async () => {
    const { io, out } = setup();
    await runCli(['run', '--os-sandbox', '--platform', 'darwin', '--print-profile', '--allow-network'], io);
    expect(out()).not.toContain('network-outbound');
  });

  it('--print-profile renders the Windows AppContainer + Job profile', async () => {
    const { io, out } = setup();
    expect(await runCli(['run', '--os-sandbox', '--platform', 'win32', '--print-profile', '--json', '--', 'node'], io)).toBe(0);
    const plan = JSON.parse(out()) as OsSandboxPlan;
    expect(plan.windowsProfile?.appContainer.capabilities).toEqual([]);
    expect(plan.windowsProfile?.job.limitFlags).toContain('JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE');
    expect(plan.windowsProfile?.aclDeny.map((d) => d.spec)).toContain('%USERPROFILE%\\.ssh');
  });

  it('fails closed (exit 1, nothing executed) when no OS primitive is available', async () => {
    const { io, err, calls } = setup({ osSandboxWhich: () => null });
    expect(await runCli(['run', '--os-sandbox', '--platform', 'linux', '--', 'node', '-v'], io)).toBe(1);
    expect(calls).toHaveLength(0);
    expect(err()).toMatch(/os-sandbox-unavailable/);
    expect(err()).toMatch(/NOT executed \(exit 125\)/);
  });

  it('--json reports the fail-closed result', async () => {
    const { io, out } = setup({ osSandboxWhich: () => null });
    expect(await runCli(['run', '--os-sandbox', '--platform', 'darwin', '--json', '--', 'ls'], io)).toBe(1);
    expect(JSON.parse(out())).toMatchObject({ ok: false, exitCode: 125, reason: 'os-sandbox-unavailable', backend: null });
  });

  it('executes through the sandbox wrapper and relays output', async () => {
    const { io, out, calls } = setup({ osSandboxWhich: () => '/usr/bin/bwrap' });
    expect(await runCli(['run', '--os-sandbox', '--platform', 'linux', '--', 'node', '-e', 'console.log(1)'], io)).toBe(0);
    expect(calls[0]!.cmd).toBe('bwrap');
    expect(calls[0]!.args.slice(-4)).toEqual(['--', 'node', '-e', 'console.log(1)']);
    expect(out()).toBe('child-out\n');
  });

  it('returns 1 when the confined command fails', async () => {
    const fail: OsSandboxExecFn = async () => ({ exitCode: 7, timedOut: false, spawnError: null, stdout: '', stderr: 'boom\n', wallClockMs: 1 });
    const { io, err } = setup({ osSandboxWhich: () => '/x', osSandboxExec: fail });
    expect(await runCli(['run', '--os-sandbox', '--platform', 'linux', '--', 'false'], io)).toBe(1);
    expect(err()).toContain('boom');
  });

  it('rejects a missing command, positionals before "--" and unknown platforms', async () => {
    const { io, err } = setup();
    expect(await runCli(['run', '--os-sandbox'], io)).toBe(1);
    expect(await runCli(['run', '--os-sandbox', 'node'], io)).toBe(1);
    expect(await runCli(['run', '--os-sandbox', '--platform', 'freebsd', '--print-profile'], io)).toBe(1);
    expect(err()).toMatch(/command after "--"/);
    expect(err()).toMatch(/unsupported --platform/);
  });
});
