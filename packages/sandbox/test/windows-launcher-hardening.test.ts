// Issue #25: HANDLE_LIST stdio-only inheritance, absolute PowerShell path + System32 spawn cwd, AppContainer profile
// teardown and the BatBadBut (.bat/.cmd) guard. Every test here except the LIVE one runs on Linux and Windows alike.
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import {
  buildWindowsJobHarnessBase64,
  buildWindowsLauncherPayload,
  isBatchScriptCommand,
  probeWindowsLauncherCapabilities,
  runWindowsConfined,
  splitHarnessDiagnostics,
  WINDOWS_LAUNCHER_DIAG_MARKER,
  windowsLauncherSpawnCwd,
  windowsPowerShellPath,
  type ExecResult,
  type WindowsLauncherExecFn,
} from '../src/index.js';

const decodeHarness = () => {
  const ps = Buffer.from(buildWindowsJobHarnessBase64(), 'base64').toString('utf16le');
  const b64 = ps.match(/FromBase64String\('([A-Za-z0-9+/=]+)'\)/)![1]!;
  return { ps, cs: inflateRawSync(Buffer.from(b64, 'base64')).toString('utf8') };
};

const okDiag = (extra: Record<string, unknown> = {}) =>
  `\n${WINDOWS_LAUNCHER_DIAG_MARKER}${JSON.stringify({ ok: true, stage: 'done', win32Error: null, confinement: 'appcontainer', appContainerSid: 'S-1-15-2-1', cwdGrant: 'ok', profileCleanup: 'ok', timedOut: false, message: null, ...extra })}\n`;

const fakeExec = (r: Partial<ExecResult> = {}) => {
  const calls: { cmd: string; args: readonly string[]; stdin: string; cwd: string }[] = [];
  const fn: WindowsLauncherExecFn = async (cmd, args, opts) => {
    calls.push({ cmd, args, stdin: opts.stdin, cwd: opts.cwd });
    return { exitCode: 0, timedOut: false, spawnError: null, stdout: '', stderr: okDiag(), wallClockMs: 1, ...r };
  };
  return { calls, fn };
};

const winOpts = { command: 'node.exe', args: ['x.js'], cwd: 'C:\\work\\proj', env: { Path: 'C:\\Windows', SystemRoot: 'C:\\Windows' } };
// A PATH lookup that would resolve a planted binary: it may only gate availability, never pick the executable.
const plantedWhich = (n: string) => (n === 'powershell' ? 'C:\\work\\proj\\powershell.exe' : null);

describe('#25 absolute PowerShell path + System32 spawn cwd', () => {
  it('resolves %SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe and %SystemRoot%\\System32', () => {
    expect(windowsPowerShellPath('D:\\OS')).toBe('D:\\OS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
    expect(windowsPowerShellPath('D:\\OS\\')).toBe('D:\\OS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
    expect(windowsLauncherSpawnCwd('D:\\OS')).toBe('D:\\OS\\System32');
    // Relative / quoted / NUL values are never trusted: fall back to the host env or C:\Windows (always absolute).
    for (const bad of ['Windows', '.\\evil', 'C:\\Win"dows', 'C:\\Win\0dows']) {
      const p = windowsPowerShellPath(bad);
      expect(p, bad).toMatch(/^([A-Za-z]:\\|\\\\)/);
      expect(p, bad).toMatch(/\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe$/);
      expect(p, bad).not.toContain('evil');
    }
  });

  it('probe: the executable is the absolute SystemRoot path, never the PATH hit; PATH miss still fails closed', () => {
    const caps = probeWindowsLauncherCapabilities({ hostPlatform: 'win32', whichFn: plantedWhich, systemRoot: 'C:\\Windows' });
    expect(caps).toMatchObject({ available: true, powershell: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' });
    expect(probeWindowsLauncherCapabilities({ hostPlatform: 'win32', whichFn: () => null, systemRoot: 'C:\\Windows' })).toMatchObject({ available: false, powershell: null });
    // A bare name from PATH is never used either.
    expect(probeWindowsLauncherCapabilities({ hostPlatform: 'win32', whichFn: () => 'powershell.exe', systemRoot: 'D:\\OS' }).powershell).toBe(
      'D:\\OS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    );
    expect(caps.primitives).toEqual(expect.arrayContaining(['PROC_THREAD_ATTRIBUTE_HANDLE_LIST', 'DeleteAppContainerProfile']));
  });

  it('runWindowsConfined spawns the absolute PowerShell from System32; the target cwd travels only in the stdin payload', async () => {
    const { calls, fn } = fakeExec();
    const r = await runWindowsConfined({ ...winOpts, whichFn: plantedWhich, systemRoot: 'C:\\Windows' }, fn);
    expect(r).toMatchObject({ ok: true, exitCode: 0 });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.cmd).toBe('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
    expect(calls[0]!.cwd).toBe('C:\\Windows\\System32');
    expect(calls[0]!.cwd).not.toBe(winOpts.cwd);
    expect(calls[0]!.args.join(' ')).not.toContain('proj');
    expect(JSON.parse(calls[0]!.stdin).cwd).toBe('C:\\work\\proj');
  });

  it('without an explicit systemRoot the spawn cwd is still an absolute ...\\System32', async () => {
    const { calls, fn } = fakeExec();
    await runWindowsConfined({ ...winOpts, whichFn: plantedWhich }, fn);
    expect(calls[0]!.cwd).toMatch(/^([A-Za-z]:\\|\\\\).*\\System32$/);
    expect(calls[0]!.cmd).toBe(path.win32.join(calls[0]!.cwd, 'WindowsPowerShell', 'v1.0', 'powershell.exe'));
  });
});

describe('#25 PROC_THREAD_ATTRIBUTE_HANDLE_LIST (stdio-only inheritance)', () => {
  it('the C# harness passes exactly the three stdio handles in a HANDLE_LIST to every CreateProcess call', () => {
    const { cs } = decodeHarness();
    expect(cs).toContain('new IntPtr(0x00020002)'); // PROC_THREAD_ATTRIBUTE_HANDLE_LIST
    expect(cs).toContain('new IntPtr(0x00020009)'); // PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES (unchanged)
    expect(cs).toContain('new IntPtr[]{si.Si.hStdInput,si.Si.hStdOutput,si.Si.hStdError}');
    expect(cs).toContain('SetHandleInformation(h,1,1)'); // HANDLE_FLAG_INHERIT on the listed handles only
    // Both attributes share one list sized for two entries.
    expect(cs).toContain('int n=(scp!=IntPtr.Zero?1:0)+(hs.Length>0?1:0)');
    // AppContainer launch: EXTENDED_STARTUPINFO_PRESENT + inherit only when the HANDLE_LIST is populated.
    expect(cs).toMatch(/AttrList\(scp,Marshal\.SizeOf\(typeof\(SecCaps\)\),hs\);ProcInfo pi;\nCheck\(CreateProcessW\(null,new StringBuilder\(cmd\),IntPtr\.Zero,IntPtr\.Zero,hs\.Length>0,0x4\|0x400\|0x80000,/);
    // Restricted-token fallback is limited to the same handle list.
    expect(cs).toMatch(/var hs=StdHandles\(si\);si\.AttributeList=AttrList\(IntPtr\.Zero,0,hs\)/);
    expect(cs).toMatch(/CreateProcessAsUserW\(rt,null,new StringBuilder\(cmd\),IntPtr\.Zero,IntPtr\.Zero,hs\.Length>0,fl,/);
    // No CreateProcess call inherits handles unconditionally any more.
    expect(cs).not.toMatch(/CreateProcess(AsUser)?W\([^;]*IntPtr\.Zero,IntPtr\.Zero,true,/);
  });
});

describe('#25 AppContainer profile teardown', () => {
  it('DeleteAppContainerProfile runs in the finally block, after the run and the ACL cleanup', () => {
    const { ps, cs } = decodeHarness();
    expect(cs).toContain('static extern int DeleteAppContainerProfile(string n)');
    expect(cs).toContain('public static int DeleteProfile(string name){return DeleteAppContainerProfile(name);}');
    const run = ps.indexOf('[WinJobHarness]::Run(');
    const fin = ps.indexOf('finally{');
    const del = ps.indexOf('[WinJobHarness]::DeleteProfile([string]$p.appContainerName)');
    expect(run).toBeGreaterThan(0);
    expect(fin).toBeGreaterThan(run);
    expect(del).toBeGreaterThan(fin);
    expect(del).toBeGreaterThan(ps.indexOf('$d.aclCleanup=$c'));
    expect(del).toBeLessThan(ps.indexOf('@@WINJOB-DIAG@@'));
    expect(ps).toContain("profileCleanup='skipped'");
    expect(ps).toContain("catch{$d.profileCleanup='failed'}");
  });

  it('profileCleanup is parsed from diagnostics and a failed deletion is warned about', async () => {
    expect(splitHarnessDiagnostics(okDiag({ profileCleanup: 'failed' })).diag).toMatchObject({ profileCleanup: 'failed' });
    expect(splitHarnessDiagnostics(okDiag({ profileCleanup: 'bogus' })).diag).toMatchObject({ profileCleanup: null });
    const ok = await runWindowsConfined({ ...winOpts, whichFn: plantedWhich }, fakeExec().fn);
    expect(ok.diagnostics.profileCleanup).toBe('ok');
    expect(ok.stderr).not.toMatch(/AppContainer profile/);
    const leaked = await runWindowsConfined({ ...winOpts, whichFn: plantedWhich }, fakeExec({ stderr: okDiag({ profileCleanup: 'failed' }) }).fn);
    expect(leaked.stderr).toMatch(/could not delete the AppContainer profile sandbox\./);
  });
});

describe('#25 BatBadBut guard (CVE-2024-24576)', () => {
  const rejected = [
    'script.bat', 'script.cmd', 'SCRIPT.BAT', 'Script.Cmd', 'script.cmd ', 'script.cmd.', 'script.bat. . ', '"script.cmd"',
    '"C:\\tools\\build.bat"', 'C:\\Program Files\\x\\run.CMD', '"script.cmd "', 'script.bat::$DATA', 'script.cmd::$data.',
    ' script.bat', '\\\\srv\\share\\x.bat',
  ];
  const allowed = ['node.exe', 'node', 'C:\\Program Files\\nodejs\\node.exe', 'cmd.exe', 'git', 'batch.exe', 'x.bat.exe', 'my.cmdline', 'tool.batx'];

  it.each(rejected)('isBatchScriptCommand(%j) === true', (c) => {
    expect(isBatchScriptCommand(c)).toBe(true);
  });

  it.each(allowed)('isBatchScriptCommand(%j) === false', (c) => {
    expect(isBatchScriptCommand(c)).toBe(false);
  });

  it('the payload builder refuses .bat/.cmd programs (including quoted ones) and accepts normal executables', () => {
    for (const c of rejected) expect(() => buildWindowsLauncherPayload({ ...winOpts, command: c }), c).toThrow(/BatBadBut/);
    for (const c of ['node.exe', 'node', 'cmd.exe']) expect(JSON.parse(buildWindowsLauncherPayload({ ...winOpts, command: c })).argv[0]).toBe(c);
    // A .bat in an argument is not the program and stays allowed (cmd.exe /c is an explicit caller choice).
    expect(() => buildWindowsLauncherPayload({ ...winOpts, command: 'node.exe', args: ['x.bat'] })).not.toThrow();
  });

  it('runWindowsConfined FAILS CLOSED on a .bat/.cmd program without ever spawning PowerShell', async () => {
    for (const c of ['evil.bat', 'EVIL.CMD', 'evil.cmd ', 'evil.cmd.']) {
      const ex = fakeExec();
      const r = await runWindowsConfined({ ...winOpts, command: c, args: ['&calc'], whichFn: plantedWhich }, ex.fn);
      expect(r, c).toMatchObject({ ok: false, exitCode: 125, reason: 'os-sandbox-unavailable' });
      expect(r.stderr, c).toMatch(/BatBadBut/);
      expect(ex.calls, c).toHaveLength(0);
    }
    const ok = fakeExec();
    expect(await runWindowsConfined({ ...winOpts, whichFn: plantedWhich }, ok.fn)).toMatchObject({ ok: true, exitCode: 0 });
    expect(ok.calls).toHaveLength(1);
  });
});

describe('#25 LIVE (Windows only)', () => {
  const dirs: string[] = [];
  afterAll(() => {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  });

  it.runIf(process.platform === 'win32' && process.env.SANDBOX_LIVE_WINDOWS === '1')(
    'LIVE: HANDLE_LIST launch works, stdio is relayed and the ephemeral profile is deleted',
    async () => {
      const cwd = mkdtempSync(path.join(os.tmpdir(), 'sf-h25-'));
      dirs.push(cwd);
      writeFileSync(path.join(cwd, 'evil.cmd'), '@echo PWNED\r\n');
      const env = Object.fromEntries(['Path', 'PATHEXT', 'SystemRoot', 'TEMP', 'TMP', 'USERPROFILE'].map((k) => [k, process.env[k] ?? '']));
      const r = await runWindowsConfined({ command: 'cmd.exe', args: ['/c', 'echo', 'HANDLE_LIST_OK'], cwd, env, timeoutMs: 30_000 });
      expect(r.diagnostics).toMatchObject({ ok: true, confinement: 'appcontainer', profileCleanup: 'ok' });
      expect(r.stdout).toContain('HANDLE_LIST_OK');
      const bat = await runWindowsConfined({ command: path.join(cwd, 'evil.cmd'), cwd, env, timeoutMs: 30_000 });
      expect(bat).toMatchObject({ exitCode: 125, reason: 'os-sandbox-unavailable' });
      expect(bat.stdout).not.toContain('PWNED');
    },
    60_000,
  );
});
