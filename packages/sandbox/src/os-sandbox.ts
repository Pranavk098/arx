/**
 * OS-level Ring-3 sandbox launcher (#9 / B2): confines a command and its ENTIRE child-process tree at the
 * OS/kernel boundary, so a two-step "write a script, then execute it" bypass (A2) still runs inside the
 * same mount namespace / Seatbelt profile / AppContainer and sees the same credential masks and egress block.
 *
 *   linux  — bubblewrap (namespaces + tmpfs / /dev/null masks) with a Landlock/seccomp policy descriptor;
 *            fallback: hardened `docker run`.
 *   darwin — `sandbox-exec -p <Seatbelt profile>`; fallback: hardened `docker run`.
 *   win32  — AppContainer + Job Object profile applied by an `arx-appcontainer-launcher` helper on PATH, or —
 *            when that helper is absent — by the built-in PowerShell/Win32 harness (`windows-launcher.ts`);
 *            fallback: hardened `docker run`.
 *
 * Plans are pure and deterministic given injected `homeDir` / `pathKind` / `realpath`. Execution FAILS
 * CLOSED: with no confinement primitive on the host the command is refused (exit 125) — it is never
 * silently run on the bare host. Zero dependencies beyond `node:*`.
 */
import { existsSync, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { runProcess, type ExecResult } from './process.js';
import {
  probeWindowsLauncherCapabilities,
  runWindowsConfined,
  windowsHarnessArgs,
  type WindowsLauncherDiagnostics,
  type WindowsLauncherExecFn,
} from './windows-launcher.js';

export type OsSandboxPlatform = 'linux' | 'darwin' | 'win32';
export type OsSandboxBackend = 'bwrap' | 'docker' | 'sandbox-exec' | 'windows-job-appcontainer';
export type PathKind = 'file' | 'dir' | 'missing';

/** Home-relative credential stores, blocked by default. */
export const DEFAULT_HOME_DENY_PATHS: readonly string[] = [
  '.ssh',
  '.aws',
  '.kube',
  '.docker',
  '.gnupg',
  '.config/gcloud',
  '.azure',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.git-credentials',
];

/** Project-relative (cwd) secret/config files, blocked by default. */
export const DEFAULT_PROJECT_DENY_PATHS: readonly string[] = ['.env', '.claude/settings.json', '.claude/settings.local.json', '.mcp.json', '.git/config'];

/** Name of the native helper that applies a Windows confinement profile (AppContainer + Job Object + WFP). */
export const WINDOWS_LAUNCHER = 'arx-appcontainer-launcher';
export const DEFAULT_DOCKER_IMAGE = 'node:24-alpine';
/** Exit code used when the sandbox itself could not run the command (mirrors `docker run`). */
export const OS_SANDBOX_UNAVAILABLE_EXIT = 125;

export interface OsSandboxOptions {
  platform: OsSandboxPlatform;
  /** Working directory bound read-write into the sandbox (absolute). */
  cwd: string;
  /** Command + args to confine. Optional so a profile can be printed on its own. */
  command?: string;
  args?: readonly string[];
  /** Extra denied paths (absolute, `~/`-relative, or cwd-relative). */
  denyPaths?: readonly string[];
  /** Default false: all outbound network is blocked. */
  allowNetwork?: boolean;
  /** Backend to plan for; defaults to the platform's primary primitive. */
  backend?: OsSandboxBackend;
  homeDir?: string;
  /** Host env to scrub into the sandbox env (defaults to `process.env`). */
  env?: NodeJS.ProcessEnv;
  dockerImage?: string;
  /** Injectable fs probe (bwrap/docker need to know file vs dir to mask it). */
  pathKind?: (p: string) => PathKind;
  /** Injectable realpath (Seatbelt matches resolved paths, e.g. /var -> /private/var). */
  realpath?: (p: string) => string;
  /** Memory cap in MiB (Windows job memory limit / docker `--memory`; not enforced by bwrap or Seatbelt). */
  memoryMb?: number;
  /** Hard CPU cap in percent of total CPU, 1..100 (Windows job CPU rate / docker `--cpus`; not enforced by bwrap or Seatbelt). */
  cpuPercent?: number;
}

export interface DeniedPath {
  /** As configured, e.g. `~/.ssh` or `.env`. */
  spec: string;
  /** Absolute path on the target platform. */
  path: string;
  kind: PathKind;
}

export interface LandlockPolicy {
  kind: 'landlock-seccomp-descriptor';
  minKernel: '5.13';
  landlockAbi: 1;
  /** Landlock is allow-list only: credential denial inside allowed trees is enforced by the bwrap masks. */
  fsRules: { path: string; access: string[] }[];
  deniedPathsEnforcedBy: 'bwrap-mount-masks';
  deniedPaths: string[];
  seccomp: { defaultAction: 'SCMP_ACT_ALLOW'; deny: { action: 'SCMP_ACT_ERRNO'; syscalls: string[] } };
  network: 'blocked' | 'allowed';
}

export interface WindowsConfinementProfile {
  kind: 'windows-appcontainer-job';
  appContainer: { name: string; capabilities: string[] };
  job: { limitFlags: string[]; activeProcessLimit: number; jobMemoryLimitBytes: number; uiRestrictions: string[]; cpuRatePercent?: number };
  wfp: { layer: string[]; action: 'block'; direction: 'outbound'; condition: 'appcontainer-sid' } | null;
  aclDeny: { spec: string; path: string; access: 'GENERIC_ALL'; trustee: 'appcontainer-sid' }[];
  aclGrant: { path: string; access: 'MODIFY'; trustee: 'appcontainer-sid' }[];
  restrictedToken: { disableMaxPrivilege: true; integrityLevel: 'Low'; removeAdminGroup: true };
  env: Record<string, string>;
}

export interface OsSandboxPlan {
  platform: OsSandboxPlatform;
  backend: OsSandboxBackend;
  network: 'blocked' | 'allowed';
  cwd: string;
  deniedPaths: DeniedPath[];
  /** Executable to spawn on the host (the confinement wrapper, never the raw command). */
  executable: string;
  /** Full argv after `executable`, ending with the confined command (if any). */
  argv: string[];
  /** Scrubbed environment for the spawned wrapper. */
  env: Record<string, string>;
  bwrapArgs?: string[];
  landlockPolicy?: LandlockPolicy;
  seatbeltProfile?: string;
  windowsProfile?: WindowsConfinementProfile;
  dockerArgs?: string[];
}

/** Throws on characters that could break out of an argv slot or a Seatbelt string literal. */
function assertSafePath(p: string): void {
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(p)) throw new Error(`unsafe path for OS sandbox (control character): ${JSON.stringify(p)}`);
}

/** Escapes a path for a Seatbelt S-expression string literal ("..."). */
export function escapeSeatbeltString(p: string): string {
  assertSafePath(p);
  return p.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

const pathApi = (platform: OsSandboxPlatform) => (platform === 'win32' ? path.win32 : path.posix);
const normalizeFor = (platform: OsSandboxPlatform, p: string) => (platform === 'win32' ? p : p.replace(/\\/g, '/'));

function defaultPathKind(p: string): PathKind {
  try {
    if (!existsSync(p)) return 'missing';
    return statSync(p).isDirectory() ? 'dir' : 'file';
  } catch {
    return 'missing';
  }
}

function defaultRealpath(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return p;
  }
}

/** Resolves default + extra denied paths to absolute paths on the target platform. */
export function resolveDeniedPaths(opts: OsSandboxOptions): DeniedPath[] {
  const api = pathApi(opts.platform);
  const home = normalizeFor(opts.platform, opts.homeDir ?? homedir());
  const cwd = normalizeFor(opts.platform, opts.cwd);
  const kindOf = opts.pathKind ?? defaultPathKind;
  const specs: { spec: string; path: string }[] = [
    ...DEFAULT_HOME_DENY_PATHS.map((p) => ({ spec: `~/${p}`, path: api.join(home, p) })),
    ...DEFAULT_PROJECT_DENY_PATHS.map((p) => ({ spec: p, path: api.join(cwd, p) })),
  ];
  for (const raw of opts.denyPaths ?? []) {
    const p = normalizeFor(opts.platform, raw);
    const abs = p === '~' || p.startsWith('~/') || p.startsWith('~\\') ? api.join(home, p.slice(1)) : api.isAbsolute(p) ? api.normalize(p) : api.join(cwd, p);
    specs.push({ spec: raw, path: abs });
  }
  const seen = new Set<string>();
  const out: DeniedPath[] = [];
  for (const s of specs) {
    assertSafePath(s.path);
    const key = opts.platform === 'win32' ? s.path.toLowerCase() : s.path;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...s, kind: kindOf(s.path) });
  }
  return out;
}

const ENV_ALLOW_POSIX = ['PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TERM', 'TZ', 'TMPDIR', 'SHELL'];
const ENV_ALLOW_WIN = ['PATH', 'PATHEXT', 'SystemRoot', 'SystemDrive', 'windir', 'ComSpec', 'TEMP', 'TMP', 'USERPROFILE', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'OS'];
const ENV_ALLOW_DOCKER_CLI = ['DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CERT_PATH', 'DOCKER_TLS_VERIFY'];

/** Allow-list env scrub: credential env vars (AWS_*, GITHUB_TOKEN, *_API_KEY…) never reach the sandbox. */
export function buildSandboxEnv(env: NodeJS.ProcessEnv, platform: OsSandboxPlatform, backend?: OsSandboxBackend): Record<string, string> {
  const allow = [...(platform === 'win32' ? ENV_ALLOW_WIN : ENV_ALLOW_POSIX), ...(backend === 'docker' ? ENV_ALLOW_DOCKER_CLI : [])];
  const out: Record<string, string> = {};
  const keys = Object.keys(env);
  for (const name of allow) {
    const key = platform === 'win32' ? keys.find((k) => k.toLowerCase() === name.toLowerCase()) : keys.includes(name) ? name : undefined;
    const value = key === undefined ? undefined : env[key];
    if (key !== undefined && value !== undefined) out[key] = value;
  }
  return out;
}

const isInside = (api: typeof path.posix, parent: string, child: string) => {
  const rel = api.relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !api.isAbsolute(rel));
};

const commandTail = (opts: OsSandboxOptions): string[] => (opts.command === undefined ? [] : [opts.command, ...(opts.args ?? [])]);

/** bubblewrap argv: read-only host, writable cwd, private /tmp, PID/net namespaces, credential masks. */
export function generateBwrapArgs(opts: OsSandboxOptions, denied = resolveDeniedPaths(opts)): string[] {
  const api = path.posix;
  const cwd = normalizeFor('linux', opts.cwd);
  assertSafePath(cwd);
  const mask = (d: DeniedPath) => (d.kind === 'dir' ? ['--tmpfs', d.path] : d.kind === 'file' ? ['--ro-bind', '/dev/null', d.path] : []);
  const outside = denied.filter((d) => !isInside(api, cwd, d.path));
  const inside = denied.filter((d) => isInside(api, cwd, d.path));
  return [
    '--ro-bind', '/', '/',
    '--dev', '/dev',
    '--proc', '/proc',
    '--tmpfs', '/tmp',
    // Masks outside cwd go first so a denied ancestor of cwd cannot hide the cwd bind; masks inside
    // cwd go after it so the writable bind cannot re-expose them.
    ...outside.flatMap(mask),
    '--bind', cwd, cwd,
    ...inside.flatMap(mask),
    '--unshare-pid',
    '--unshare-ipc',
    '--unshare-uts',
    ...(opts.allowNetwork ? [] : ['--unshare-net']),
    '--die-with-parent',
    '--new-session',
    '--chdir', cwd,
    ...(opts.command === undefined ? [] : ['--', ...commandTail(opts)]),
  ];
}

/** Landlock (kernel >= 5.13) + seccomp policy descriptor accompanying the bwrap plan. */
export function generateLandlockPolicy(opts: OsSandboxOptions, denied = resolveDeniedPaths(opts)): LandlockPolicy {
  const cwd = normalizeFor('linux', opts.cwd);
  const ro = ['read_file', 'read_dir', 'execute'];
  const rw = [...ro, 'write_file', 'remove_file', 'remove_dir', 'make_reg', 'make_dir', 'make_sym'];
  return {
    kind: 'landlock-seccomp-descriptor',
    minKernel: '5.13',
    landlockAbi: 1,
    fsRules: [
      { path: '/', access: ro },
      { path: cwd, access: rw },
      { path: '/tmp', access: rw },
    ],
    deniedPathsEnforcedBy: 'bwrap-mount-masks',
    deniedPaths: denied.map((d) => d.path),
    seccomp: {
      defaultAction: 'SCMP_ACT_ALLOW',
      deny: { action: 'SCMP_ACT_ERRNO', syscalls: ['ptrace', 'mount', 'umount2', 'pivot_root', 'kexec_load', 'init_module', 'finit_module', 'delete_module', 'bpf', 'perf_event_open', 'keyctl', 'add_key', 'request_key', 'unshare', 'setns'] },
    },
    network: opts.allowNetwork ? 'allowed' : 'blocked',
  };
}

/** macOS Seatbelt profile for `sandbox-exec -p`. Every path is escaped; control characters are refused. */
export function generateSeatbeltProfile(opts: OsSandboxOptions, denied = resolveDeniedPaths(opts)): string {
  // The fs realpath only means something when the plan targets the host platform.
  const real = opts.realpath ?? (process.platform === 'darwin' ? defaultRealpath : (p: string) => p);
  const paths: string[] = [];
  for (const d of denied) {
    for (const p of [d.path, normalizeFor('darwin', real(d.path))]) if (!paths.includes(p)) paths.push(p);
  }
  const lines = ['(version 1)', '(allow default)'];
  for (const p of paths) lines.push(`(deny file-read* file-write* (subpath "${escapeSeatbeltString(p)}"))`);
  if (!opts.allowNetwork) lines.push('(deny network-outbound)');
  return `${lines.join('\n')}\n`;
}

/** Windows AppContainer + Job Object + WFP + ACL profile, applied by {@link WINDOWS_LAUNCHER}. */
export function generateWindowsConfinementProfile(opts: OsSandboxOptions, denied = resolveDeniedPaths(opts)): WindowsConfinementProfile {
  const cwd = opts.cwd;
  const home = opts.homeDir ?? homedir();
  const toSpec = (d: DeniedPath) => {
    const rel = path.win32.relative(home, d.path);
    return rel && !rel.startsWith('..') && !path.win32.isAbsolute(rel) ? `%USERPROFILE%\\${rel}` : d.path;
  };
  const name = `arx.sandbox.${Buffer.from(cwd.toLowerCase()).toString('base64url').slice(0, 32)}`;
  return {
    kind: 'windows-appcontainer-job',
    appContainer: { name, capabilities: opts.allowNetwork ? ['internetClient'] : [] },
    job: {
      limitFlags: ['JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE', 'JOB_OBJECT_LIMIT_ACTIVE_PROCESS', 'JOB_OBJECT_LIMIT_JOB_MEMORY', 'JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION'],
      activeProcessLimit: 64,
      jobMemoryLimitBytes: (opts.memoryMb ?? 2048) * 1024 * 1024,
      uiRestrictions: ['JOB_OBJECT_UILIMIT_DESKTOP', 'JOB_OBJECT_UILIMIT_EXITWINDOWS', 'JOB_OBJECT_UILIMIT_GLOBALATOMS', 'JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS'],
      ...(opts.cpuPercent !== undefined ? { cpuRatePercent: opts.cpuPercent } : {}),
    },
    wfp: opts.allowNetwork ? null : { layer: ['FWPM_LAYER_ALE_AUTH_CONNECT_V4', 'FWPM_LAYER_ALE_AUTH_CONNECT_V6'], action: 'block', direction: 'outbound', condition: 'appcontainer-sid' },
    aclDeny: denied.map((d) => ({ spec: toSpec(d), path: d.path, access: 'GENERIC_ALL', trustee: 'appcontainer-sid' })),
    aclGrant: [{ path: cwd, access: 'MODIFY', trustee: 'appcontainer-sid' }],
    restrictedToken: { disableMaxPrivilege: true, integrityLevel: 'Low', removeAdminGroup: true },
    env: buildSandboxEnv(opts.env ?? process.env, 'win32'),
  };
}

/** Hardened `docker run` argv (fallback backend). Host home is never mounted; in-cwd secrets are masked. */
export function generateDockerArgs(opts: OsSandboxOptions, denied = resolveDeniedPaths(opts)): string[] {
  const api = pathApi(opts.platform);
  const masks: string[] = [];
  for (const d of denied) {
    if (d.kind === 'missing' || !isInside(api, opts.cwd, d.path)) continue;
    const target = path.posix.join('/workspace', api.relative(opts.cwd, d.path).split(api.sep).join('/'));
    masks.push(...(d.kind === 'dir' ? ['--tmpfs', `${target}:ro,size=1k`] : ['-v', `/dev/null:${target}:ro`]));
  }
  assertSafePath(opts.cwd);
  return [
    'run',
    '--rm',
    opts.allowNetwork ? '--network=bridge' : '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--pids-limit=128',
    ...(opts.memoryMb !== undefined ? [`--memory=${opts.memoryMb}m`] : []),
    ...(opts.cpuPercent !== undefined ? [`--cpus=${(opts.cpuPercent / 100).toFixed(2)}`] : []),
    '--user=10001:10001',
    '--tmpfs', '/tmp:rw,nosuid,nodev,size=64m',
    '-v', `${opts.cwd}:/workspace:rw`,
    ...masks,
    '-w', '/workspace',
    opts.dockerImage ?? DEFAULT_DOCKER_IMAGE,
    ...commandTail(opts),
  ];
}

const PRIMARY: Record<OsSandboxPlatform, OsSandboxBackend> = { linux: 'bwrap', darwin: 'sandbox-exec', win32: 'windows-job-appcontainer' };

/** Builds the full confinement plan for one platform/backend. Pure given the injected probes. */
export function buildOsSandboxPlan(opts: OsSandboxOptions): OsSandboxPlan {
  const backend = opts.backend ?? PRIMARY[opts.platform];
  if (backend !== 'docker' && backend !== PRIMARY[opts.platform]) throw new Error(`backend "${backend}" is not available on platform "${opts.platform}"`);
  const denied = resolveDeniedPaths(opts);
  const env = buildSandboxEnv(opts.env ?? process.env, opts.platform, backend);
  const base = {
    platform: opts.platform,
    backend,
    network: opts.allowNetwork ? ('allowed' as const) : ('blocked' as const),
    cwd: normalizeFor(opts.platform, opts.cwd),
    deniedPaths: denied,
    env,
  };
  switch (backend) {
    case 'bwrap': {
      const bwrapArgs = generateBwrapArgs(opts, denied);
      return { ...base, executable: 'bwrap', argv: bwrapArgs, bwrapArgs, landlockPolicy: generateLandlockPolicy(opts, denied) };
    }
    case 'sandbox-exec': {
      const seatbeltProfile = generateSeatbeltProfile(opts, denied);
      return { ...base, executable: 'sandbox-exec', argv: ['-p', seatbeltProfile, ...commandTail(opts)], seatbeltProfile };
    }
    case 'windows-job-appcontainer': {
      const windowsProfile = generateWindowsConfinementProfile(opts, denied);
      const encoded = Buffer.from(JSON.stringify(windowsProfile)).toString('base64url');
      const tail = commandTail(opts);
      return { ...base, executable: WINDOWS_LAUNCHER, argv: ['--profile-b64', encoded, ...(tail.length ? ['--', ...tail] : [])], windowsProfile };
    }
    case 'docker': {
      const dockerArgs = generateDockerArgs(opts, denied);
      return { ...base, executable: 'docker', argv: dockerArgs, dockerArgs };
    }
  }
}

export interface OsSandboxCapabilities {
  platform: OsSandboxPlatform;
  primitives: Record<OsSandboxBackend, boolean>;
  /** Usable backends for this platform, most preferred first. Empty => fail closed. */
  available: OsSandboxBackend[];
  preferred: OsSandboxBackend | null;
  /**
   * Which Windows confinement launcher backs `windows-job-appcontainer`: the native helper binary on PATH
   * (preferred), the built-in PowerShell/Win32 harness, or none.
   */
  windowsLauncher: 'native' | 'builtin' | null;
}

export type WhichFn = (name: string) => string | null;

/** Zero-dependency PATH lookup (honours PATHEXT on Windows). Never throws. */
export function defaultWhich(name: string, env: NodeJS.ProcessEnv = process.env): string | null {
  try {
    const win = process.platform === 'win32';
    const pathVar = (win ? Object.entries(env).find(([k]) => k.toLowerCase() === 'path')?.[1] : env.PATH) ?? '';
    const exts = win ? ['', ...(env.PATHEXT ?? '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean)] : [''];
    for (const dir of pathVar.split(path.delimiter).filter(Boolean)) {
      for (const ext of exts) {
        const candidate = path.join(dir, name + ext);
        try {
          if (statSync(candidate).isFile()) return candidate;
        } catch {
          // not here
        }
      }
    }
  } catch {
    // fall through
  }
  return null;
}

/**
 * Detects the OS confinement primitives present on this host. Never throws. On win32 the built-in launcher
 * counts only when the HOST is Windows (`hostPlatform`, default `process.platform`) and PowerShell is found.
 */
export function probeOsSandboxCapabilities(
  platform: OsSandboxPlatform,
  whichFn: WhichFn = (n) => defaultWhich(n),
  hostPlatform: NodeJS.Platform = process.platform,
): OsSandboxCapabilities {
  const has = (name: string) => {
    try {
      return Boolean(whichFn(name));
    } catch {
      return false;
    }
  };
  const safeWhich: WhichFn = (n) => (has(n) ? whichFn(n) : null);
  const windowsLauncher =
    platform !== 'win32' ? null : has(WINDOWS_LAUNCHER) ? 'native' : probeWindowsLauncherCapabilities({ hostPlatform, whichFn: safeWhich }).available ? 'builtin' : null;
  const primitives: Record<OsSandboxBackend, boolean> = {
    bwrap: platform === 'linux' && has('bwrap'),
    'sandbox-exec': platform === 'darwin' && has('sandbox-exec'),
    'windows-job-appcontainer': windowsLauncher !== null,
    docker: has('docker'),
  };
  const available = [PRIMARY[platform], 'docker' as const].filter((b) => primitives[b]);
  return { platform, primitives, available, preferred: available[0] ?? null, windowsLauncher };
}

export type OsSandboxExecFn = (cmd: string, args: readonly string[], opts: { cwd: string; env: Record<string, string>; timeoutMs: number }) => Promise<ExecResult>;

export interface RunInOsSandboxOptions extends OsSandboxOptions {
  command: string;
  /** OS confinement is mandatory; there is no bare-host mode. */
  osSandbox?: true;
  timeoutMs?: number;
  whichFn?: WhichFn;
  /** Host platform override (tests). Default `process.platform`. */
  hostPlatform?: NodeJS.Platform;
  /** Exec seam for the built-in Windows launcher (tests). */
  windowsLauncherExec?: WindowsLauncherExecFn;
  /** Built-in Windows launcher only: opt-in low-integrity restricted-token fallback. Default false. */
  allowFallbackToRestrictedToken?: boolean;
}

export type OsSandboxFailureReason = 'os-sandbox-unavailable' | 'spawn-error' | 'timeout' | 'nonzero-exit';

export interface OsSandboxRunResult {
  ok: boolean;
  exitCode: number;
  reason: OsSandboxFailureReason | null;
  backend: OsSandboxBackend | null;
  capabilities: OsSandboxCapabilities;
  plan: OsSandboxPlan | null;
  stdout: string;
  stderr: string;
  /** Built-in Windows launcher diagnostics; null for every other backend. */
  diagnostics: WindowsLauncherDiagnostics | null;
}

/**
 * Runs `command` confined by the best available OS primitive. FAILS CLOSED: if none is available the
 * command is not executed and the result is `{ ok: false, exitCode: 125, reason: 'os-sandbox-unavailable' }`.
 */
export async function runInOsSandbox(opts: RunInOsSandboxOptions, execFn: OsSandboxExecFn = runProcess): Promise<OsSandboxRunResult> {
  const capabilities = probeOsSandboxCapabilities(opts.platform, opts.whichFn, opts.hostPlatform);
  const backend = opts.backend ? (capabilities.available.includes(opts.backend) ? opts.backend : null) : capabilities.preferred;
  if (backend === null) {
    return {
      ok: false,
      exitCode: OS_SANDBOX_UNAVAILABLE_EXIT,
      reason: 'os-sandbox-unavailable',
      backend: null,
      capabilities,
      plan: null,
      stdout: '',
      stderr: `os-sandbox-unavailable: no OS confinement primitive (${opts.backend ?? [PRIMARY[opts.platform], 'docker'].join(' / ')}) found on this ${opts.platform} host; refusing to run on the bare host\n`,
      diagnostics: null,
    };
  }
  const plan = buildOsSandboxPlan({ ...opts, backend });
  if (backend === 'windows-job-appcontainer' && capabilities.windowsLauncher === 'builtin') {
    const profile = plan.windowsProfile!;
    const r = await runWindowsConfined(
      {
        command: opts.command,
        args: opts.args ?? [],
        cwd: opts.cwd,
        env: plan.env,
        allowNetwork: opts.allowNetwork === true,
        activeProcessLimit: profile.job.activeProcessLimit,
        appContainerName: profile.appContainer.name,
        // Enforced by the harness (explicit DENY ACEs inside cwd), not just reported by --print-profile.
        aclDeny: profile.aclDeny.map((d) => d.path),
        ...(opts.homeDir !== undefined ? { userProfileDir: opts.homeDir } : {}),
        ...(opts.memoryMb !== undefined ? { memoryMb: opts.memoryMb } : {}),
        ...(opts.cpuPercent !== undefined ? { cpuPercent: opts.cpuPercent } : {}),
        ...(opts.allowFallbackToRestrictedToken ? { allowFallbackToRestrictedToken: true } : {}),
        ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
        ...(opts.hostPlatform ? { hostPlatform: opts.hostPlatform } : {}),
        ...(opts.whichFn ? { whichFn: opts.whichFn } : {}),
      },
      opts.windowsLauncherExec,
    );
    const builtinPlan: OsSandboxPlan = { ...plan, executable: r.diagnostics.powershell ?? 'powershell', argv: windowsHarnessArgs() };
    return { ok: r.ok, exitCode: r.exitCode, reason: r.reason, backend, capabilities, plan: builtinPlan, stdout: r.stdout, stderr: r.stderr, diagnostics: r.diagnostics };
  }
  let res: ExecResult;
  try {
    res = await execFn(plan.executable, plan.argv, { cwd: opts.cwd, env: plan.env, timeoutMs: opts.timeoutMs ?? 600_000 });
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return { ok: false, exitCode: OS_SANDBOX_UNAVAILABLE_EXIT, reason: 'spawn-error', backend, capabilities, plan, stdout: '', stderr: `${message}\n`, diagnostics: null };
  }
  if (res.spawnError !== null) {
    return { ok: false, exitCode: OS_SANDBOX_UNAVAILABLE_EXIT, reason: 'spawn-error', backend, capabilities, plan, stdout: res.stdout, stderr: `${res.stderr}${res.spawnError}\n`, diagnostics: null };
  }
  if (res.timedOut || res.exitCode === null) {
    return { ok: false, exitCode: 124, reason: 'timeout', backend, capabilities, plan, stdout: res.stdout, stderr: res.stderr, diagnostics: null };
  }
  return { ok: res.exitCode === 0, exitCode: res.exitCode, reason: res.exitCode === 0 ? null : 'nonzero-exit', backend, capabilities, plan, stdout: res.stdout, stderr: res.stderr, diagnostics: null };
}
