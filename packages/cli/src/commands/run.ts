/**
 * `arx run --os-sandbox [--platform <auto|linux|darwin|win32>] [--cwd <dir>] [--deny-path <p>]...
 *          [--allow-network] [--memory-mb <n>] [--cpu-percent <1-100>] [--print-profile] [--json] -- <cmd> [args...]`
 *
 * Confines `<cmd>` and its whole process tree with an OS-level sandbox (bwrap / Seatbelt /
 * AppContainer+Job, hardened Docker as fallback). `--print-profile` prints the generated plan and
 * exits 0 without executing. Execution fails closed: with no confinement primitive available the
 * command is never run on the bare host (exit 1; the library result carries exit 125).
 * `--memory-mb` / `--cpu-percent` are enforced by the Windows Job Object and the docker fallback only.
 */
import { homedir } from 'node:os';
import { parseArgs } from 'node:util';
import { buildOsSandboxPlan, runInOsSandbox, type OsSandboxExecFn, type OsSandboxPlan, type OsSandboxPlatform, type PathKind, type WhichFn } from '@arx-sec/sandbox';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

/** Test seams layered on the CLI io (not part of the frozen `CliIo` contract). */
export interface RunIo extends CliIo {
  osSandboxWhich?: WhichFn;
  osSandboxExec?: OsSandboxExecFn;
  osSandboxPathKind?: (p: string) => PathKind;
  osSandboxRealpath?: (p: string) => string;
}

const PLATFORMS: readonly OsSandboxPlatform[] = ['linux', 'darwin', 'win32'];

function renderPlan(plan: OsSandboxPlan): string {
  const lines = [
    `arx run: OS sandbox plan (platform ${plan.platform}, backend ${plan.backend})`,
    `network: ${plan.network}`,
    `cwd: ${plan.cwd}`,
    'denied paths:',
    ...plan.deniedPaths.map((d) => `  - ${d.path} (${d.kind})`),
    `command: ${plan.executable} ${plan.argv.map((a) => (/^[\w\-./:=@,%+]+$/.test(a) ? a : JSON.stringify(a))).join(' ')}`,
  ];
  if (plan.seatbeltProfile) lines.push('seatbelt profile:', plan.seatbeltProfile.trimEnd());
  if (plan.landlockPolicy) lines.push('landlock/seccomp policy:', JSON.stringify(plan.landlockPolicy, null, 2));
  if (plan.windowsProfile) lines.push('windows confinement profile:', JSON.stringify(plan.windowsProfile, null, 2));
  return `${lines.join('\n')}\n`;
}

export async function runCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const rio = io as RunIo;
  const sep = args.indexOf('--');
  const optionArgs = sep === -1 ? args : args.slice(0, sep);
  const cmd = sep === -1 ? [] : args.slice(sep + 1);
  const { values, positionals } = parseArgs({
    args: optionArgs,
    options: {
      'os-sandbox': { type: 'boolean' },
      platform: { type: 'string' },
      cwd: { type: 'string' },
      'deny-path': { type: 'string', multiple: true },
      'allow-network': { type: 'boolean' },
      'memory-mb': { type: 'string' },
      'cpu-percent': { type: 'string' },
      'print-profile': { type: 'boolean' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  if (positionals.length > 0) return fail(io, `run: put the command after "--" (got ${JSON.stringify(positionals[0])})`);
  if (!values['os-sandbox']) return fail(io, 'run requires --os-sandbox (bare-host execution is not supported)');

  const requested = values.platform ?? 'auto';
  const platform = (requested === 'auto' ? process.platform : requested) as OsSandboxPlatform;
  if (!PLATFORMS.includes(platform)) return fail(io, `run: unsupported --platform "${requested}" (expected auto, linux, darwin or win32)`);
  if (!values['print-profile'] && cmd.length === 0) return fail(io, 'run requires a command after "--"');
  const intFlag = (raw: string | undefined, max: number): number | null | undefined => {
    if (raw === undefined) return undefined;
    const n = /^\d+$/.test(raw) ? Number(raw) : NaN;
    return Number.isSafeInteger(n) && n >= 1 && n <= max ? n : null;
  };
  const memoryMb = intFlag(values['memory-mb'], 1024 * 1024);
  if (memoryMb === null) return fail(io, `run: --memory-mb must be a positive integer (got ${JSON.stringify(values['memory-mb'])})`);
  const cpuPercent = intFlag(values['cpu-percent'], 100);
  if (cpuPercent === null) return fail(io, `run: --cpu-percent must be an integer from 1 to 100 (got ${JSON.stringify(values['cpu-percent'])})`);

  const env = io.env ?? process.env;
  const opts = {
    platform,
    cwd: resolvePath(io.cwd, values.cwd ?? '.'),
    ...(cmd.length > 0 ? { command: cmd[0]!, args: cmd.slice(1) } : {}),
    denyPaths: values['deny-path'] ?? [],
    allowNetwork: values['allow-network'] === true,
    ...(memoryMb !== undefined ? { memoryMb } : {}),
    ...(cpuPercent !== undefined ? { cpuPercent } : {}),
    homeDir: (process.platform === 'win32' ? env.USERPROFILE : env.HOME) ?? homedir(),
    env,
    ...(rio.osSandboxPathKind ? { pathKind: rio.osSandboxPathKind } : {}),
    ...(rio.osSandboxRealpath ? { realpath: rio.osSandboxRealpath } : {}),
  };

  if (values['print-profile']) {
    const plan = buildOsSandboxPlan(opts);
    io.stdout.write(values.json ? `${JSON.stringify(plan, null, 2)}\n` : renderPlan(plan));
    return 0;
  }

  const result = await runInOsSandbox({ ...opts, command: cmd[0]!, osSandbox: true, ...(rio.osSandboxWhich ? { whichFn: rio.osSandboxWhich } : {}) }, rio.osSandboxExec);
  if (values.json) {
    io.stdout.write(`${JSON.stringify({ ok: result.ok, exitCode: result.exitCode, reason: result.reason, backend: result.backend, capabilities: result.capabilities, diagnostics: result.diagnostics, stdout: result.stdout, stderr: result.stderr }, null, 2)}\n`);
  } else {
    io.stdout.write(result.stdout);
    io.stderr.write(result.stderr);
    if (result.reason === 'os-sandbox-unavailable') io.stderr.write(`error: OS sandbox unavailable; "${cmd[0]}" was NOT executed (exit ${result.exitCode})\n`);
  }
  return result.ok ? 0 : 1;
}
