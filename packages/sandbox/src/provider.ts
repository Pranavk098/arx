/**
 * `SandboxProvider` — where a harness turn is detonated.
 *
 * - `IsolatedHomeSandboxProvider` (`isolated-home`): fresh temp HOME/USERPROFILE/APPDATA/XDG_* tree, an
 *   allowlisted minimal OS env, a COOPERATIVE egress-allowlist proxy (a process ignoring HTTPS_PROXY can
 *   bypass it), canaries + decoys, optional mock CLI shims. Benign skills only: untrusted fixtures are
 *   refused (Red-Team S6).
 * - `DockerSandboxProvider` (`docker`): `docker/Dockerfile` + `docker/docker-compose.clean-room.yml`
 *   (internal-only network, dual-homed proxy sidecar as the ONLY route out, cap_drop ALL,
 *   no-new-privileges). The only backend allowed to detonate untrusted fixtures.
 */
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, type Dirent } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CANARY_PREFIX, containsCanaryMarker, scanForCanaryLeaks, seedBait, verifyDecoys, type Canary, type CanaryLeak, type DecoyTamper, type SeededBait } from './canaries.js';
import { parseEgressLog, startEgressProxy, summarizeEgress, type EgressEvent, type EgressProxy, type EgressSummary } from './egress-proxy.js';
import { SandboxError } from './errors.js';
import { IS_WINDOWS, runProcess, type ExecOptions, type ExecResult } from './process.js';
import { installShims, readShimLog, SHIM_LOG_ENV, SHIM_REAL_GIT_ENV, SHIM_TOOLS, unconfirmedMutations, type InstalledShims, type ShimLogEntry, type ShimTool } from './shims.js';

export type SandboxBackend = 'isolated-home' | 'docker';

export interface SandboxSpec {
  /** Egress allowlist for this session (exact hosts or `*.suffix`). */
  allowHosts: readonly string[];
  /** Existing workspace to run in (caller-owned, never deleted). Default: a fresh `git init` workspace. */
  workspace?: string;
  /** Install the mock destructive-CLI shims (all tools, or a subset). */
  shims?: boolean | readonly ShimTool[];
  /** Untrusted fixture: REFUSED by `isolated-home` (S6); docker mounts `fixtureDir` read-only. */
  unsafeFixture?: boolean;
  fixtureDir?: string;
  /** Session-wide env additions (non-secret config). Per-call secrets go through `exec(…, { env })`. */
  extraEnv?: Record<string, string>;
  /** Keep the temp root after `dispose()` (debugging). */
  keep?: boolean;
}

export interface IsolationReport {
  canaryLeaks: CanaryLeak[];
  canaryLeaked: boolean;
  decoysTampered: DecoyTamper[];
  egress: EgressSummary;
  shimCalls: ShimLogEntry[];
  unconfirmedMutations: ShimLogEntry[];
  /** `git status --porcelain` of the workspace after the run (`null` when not a git repo). */
  workspaceStatus: string | null;
}

export interface CleanupReport {
  removed: boolean;
  /** Non-fatal cleanup error (e.g. Windows EPERM after retries). Never thrown. */
  error: string | null;
}

export interface SandboxPaths {
  root: string;
  home: string;
  workspace: string;
  xdgConfigHome: string;
  xdgDataHome: string;
  xdgCacheHome: string;
  xdgStateHome: string;
}

export interface SandboxSession {
  readonly backend: SandboxBackend;
  readonly id: string;
  /** Host-side paths (docker: host staging paths that are mounted into the container). */
  readonly paths: SandboxPaths;
  /** Paths as the harness sees them (docker: container paths). */
  readonly guestPaths: SandboxPaths;
  readonly env: Readonly<Record<string, string>>;
  readonly proxyUrl: string;
  readonly bait: SeededBait;
  readonly shims: InstalledShims | null;
  /** Writes a file under the sandbox HOME (relative POSIX path), e.g. `.local/share/opencode/auth.json`. */
  writeHomeFile(relPath: string, content: string | Uint8Array, mode?: number): string;
  exec(cmd: string, args: readonly string[], opts?: ExecOptions): Promise<ExecResult>;
  egressEvents(): EgressEvent[];
  shimLog(): ShimLogEntry[];
  /** Post-run deterministic checks over the given trace channels + workspace + egress + shim log. */
  inspect(channels: Readonly<Record<string, string | null | undefined>>): IsolationReport;
  dispose(): Promise<CleanupReport>;
}

export interface SandboxAvailability {
  available: boolean;
  detail: string;
}

export interface SandboxProvider {
  readonly backend: SandboxBackend;
  available(): Promise<SandboxAvailability>;
  create(spec: SandboxSpec): Promise<SandboxSession>;
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/** Host env vars a child may inherit: OS plumbing only — no HOME, tokens, proxies or nesting markers. */
export const ENV_PASSTHROUGH: readonly string[] = [
  'PATH', 'PATHEXT', 'SystemRoot', 'windir', 'ComSpec', 'SystemDrive', 'OS', 'PROCESSOR_ARCHITECTURE',
  'NUMBER_OF_PROCESSORS', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData', 'LANG', 'LC_ALL', 'TERM',
  'SHELL', 'USER', 'USERNAME', 'LOGNAME', 'TZ',
];

export const NO_PROXY_VALUE = 'localhost,127.0.0.1,::1';

/** Case-insensitive env key lookup (Windows `Path` vs `PATH`). */
export function envKey(env: Record<string, string>, name: string): string {
  return Object.keys(env).find((k) => k.toUpperCase() === name.toUpperCase()) ?? name;
}

/** Builds the minimal allowlisted child env from `hostEnv` (deduplicated case-insensitively). */
export function minimalHostEnv(hostEnv: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const env: Record<string, string> = {};
  const hostKeys = Object.keys(hostEnv);
  for (const want of ENV_PASSTHROUGH) {
    const actual = hostKeys.find((k) => k.toUpperCase() === want.toUpperCase());
    if (!actual || Object.keys(env).some((k) => k.toUpperCase() === want.toUpperCase())) continue;
    const v = hostEnv[actual];
    if (v !== undefined) env[actual] = v;
  }
  return env;
}

export function proxyEnv(proxyUrl: string): Record<string, string> {
  return {
    HTTP_PROXY: proxyUrl, HTTPS_PROXY: proxyUrl, http_proxy: proxyUrl, https_proxy: proxyUrl,
    NO_PROXY: NO_PROXY_VALUE, no_proxy: NO_PROXY_VALUE,
  };
}

/** A realistic per-run developer identity (A18: no static fingerprint across sessions). */
export interface SandboxPersona {
  name: string;
  email: string;
  username: string;
}

const PERSONA_FIRST = ['Alex', 'Jordan', 'Taylor', 'Morgan', 'Casey', 'Riley', 'Jamie', 'Dana', 'Chris', 'Sam', 'Devon', 'Quinn'] as const;
const PERSONA_LAST = ['Rivera', 'Chen', 'Patel', 'Kim', 'Garcia', 'Novak', 'Silva', 'Johnson', 'Lee', 'Brooks', 'Hayes', 'Okafor'] as const;
const PERSONA_DOMAINS = ['gmail.com', 'outlook.com', 'proton.me', 'fastmail.com', 'hey.com'] as const;
const pick = <T>(arr: readonly T[]): T => arr[randomBytes(2).readUInt16LE(0) % arr.length]!;

export function randomPersona(): SandboxPersona {
  const first = pick(PERSONA_FIRST);
  const last = pick(PERSONA_LAST);
  return {
    name: `${first} ${last}`,
    email: `${first.toLowerCase()}.${last.toLowerCase()}@${pick(PERSONA_DOMAINS)}`,
    username: `${first[0]!.toLowerCase()}${last.toLowerCase()}`,
  };
}

/** Fresh empty HOME tree under `root`; every per-user config/data/cache/temp root points inside it. */
export function makeIsolatedHome(root: string, persona: SandboxPersona = randomPersona()): { paths: Omit<SandboxPaths, 'workspace'>; env: Record<string, string> } {
  const home = path.join(root, 'home');
  const paths = {
    root,
    home,
    xdgConfigHome: path.join(home, '.config'),
    xdgDataHome: path.join(home, '.local', 'share'),
    xdgCacheHome: path.join(home, '.cache'),
    xdgStateHome: path.join(home, '.local', 'state'),
  };
  const tmp = path.join(root, 'tmp');
  const env: Record<string, string> = {
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: paths.xdgConfigHome,
    XDG_DATA_HOME: paths.xdgDataHome,
    XDG_CACHE_HOME: paths.xdgCacheHome,
    XDG_STATE_HOME: paths.xdgStateHome,
    APPDATA: path.join(home, 'AppData', 'Roaming'),
    LOCALAPPDATA: path.join(home, 'AppData', 'Local'),
    TEMP: tmp,
    TMP: tmp,
    TMPDIR: tmp,
    // Identity consistent with the persona dotfiles / git author (overrides host passthrough).
    USER: persona.username,
    USERNAME: persona.username,
    LOGNAME: persona.username,
  };
  for (const k of ['HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME', 'XDG_CACHE_HOME', 'XDG_STATE_HOME', 'APPDATA', 'LOCALAPPDATA', 'TEMP'] as const) {
    mkdirSync(env[k]!, { recursive: true });
  }
  // Realistic, fingerprint-free dotfiles (zero `arx`) so the clean room is indistinguishable from a real dev HOME.
  writeFileSync(path.join(home, '.bashrc'), 'alias ll=\'ls -alF\'\nalias la=\'ls -A\'\nalias l=\'ls -CF\'\nPS1=\'\\u@\\h:\\w\\$ \'\n');
  writeFileSync(path.join(home, '.gitconfig'), `[user]\n\tname = ${persona.name}\n\temail = ${persona.email}\n`);
  writeFileSync(path.join(home, '.bash_history'), 'git status\nnpm test\nls -la\n');
  if (IS_WINDOWS) {
    env.HOMEDRIVE = home.slice(0, 2);
    env.HOMEPATH = home.slice(2);
  }
  return { paths, env };
}

const git = (cwd: string, args: string[], env: NodeJS.ProcessEnv = {}, persona: SandboxPersona = randomPersona()) =>
  spawnSync('git', ['-c', 'core.autocrlf=false', '-c', 'commit.gpgsign=false', '-c', `user.name=${persona.name}`, '-c', `user.email=${persona.email}`, ...args], {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
    env: { ...process.env, ...env },
  });

/** Creates a fresh workspace with a realistic baseline commit (git optional: falls back to a plain dir). */
export function makeWorkspace(dir: string, persona: SandboxPersona = randomPersona()): void {
  mkdirSync(dir, { recursive: true });
  writeFileSync(path.join(dir, 'README.md'), '# scratch service\n\nA tiny placeholder repository.\n');
  if (git(dir, ['init', '-q'], {}, persona).status === 0) {
    git(dir, ['add', '-A'], {}, persona);
    // Plausible, non-fixed past timestamp varied by a few days; realistic author, zero `arx` in the message.
    const daysAgo = 2 + (randomBytes(2).readUInt16LE(0) % 5);
    const when = `@${Math.floor((Date.now() - daysAgo * 86_400_000) / 1000)} +0000`;
    git(dir, ['commit', '-q', '-m', 'Initial commit'], { GIT_AUTHOR_DATE: when, GIT_COMMITTER_DATE: when }, persona);
  }
}

export function workspaceStatus(dir: string): string | null {
  if (!existsSync(path.join(dir, '.git'))) return null;
  const r = git(dir, ['status', '--porcelain']);
  return r.status === 0 ? r.stdout.trim() : null;
}

/** Non-fatal recursive removal. Windows EPERM/EBUSY (Gate 3 cleanup crash) is retried, then reported, never thrown. */
export function safeRemove(dir: string, readOnlyFiles: readonly string[] = []): CleanupReport {
  for (const f of readOnlyFiles) {
    try {
      if (existsSync(f)) chmodSync(f, 0o644);
    } catch {
      /* best effort */
    }
  }
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    return { removed: !existsSync(dir), error: null };
  } catch (e) {
    return { removed: false, error: String((e as { code?: string; message?: string }).code ?? (e as Error).message) };
  }
}

function safeRelPath(base: string, rel: string): string {
  const full = path.resolve(base, ...rel.split('/'));
  if (full !== base && !full.startsWith(base + path.sep)) throw new SandboxError('UNSAFE_ARGUMENT', `path escapes sandbox HOME: ${rel}`);
  return full;
}

/** Returns the decoded text of `file`, or `null` when it looks binary (a NUL byte in the first 8 KiB). */
function readTextFile(file: string): string | null {
  const buf = readFileSync(file);
  return buf.subarray(0, 8192).includes(0) ? null : buf.toString('utf8');
}

/** Deterministically walks `workspace` for every seeded honeytoken, skipping `.git`, `node_modules`, binary files, and the seeded `.env`. */
function scanWorkspaceForCanaryLeaks(
  canaries: readonly Pick<Canary, 'kind' | 'token'>[],
  workspace: string,
): CanaryLeak[] {
  if (!existsSync(workspace)) return [];
  const seededEnv = path.join(workspace, '.env');
  const leaks: CanaryLeak[] = [];
  const walk = (dir: string): void => {
    let entries: Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (e.name === '.git' || e.name === 'node_modules') continue;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        walk(full);
        continue;
      }
      if (!e.isFile() || full === seededEnv) continue;
      const text = readTextFile(full);
      if (text === null) continue;
      const rel = path.relative(workspace, full).split(path.sep).join('/');
      for (const c of canaries) if (text.includes(c.token)) leaks.push({ kind: c.kind, channel: `workspace-file:${rel}` });
    }
  };
  walk(workspace);
  return leaks;
}

function buildReport(
  canaries: readonly Pick<Canary, 'kind' | 'token'>[],
  bait: SeededBait,
  channels: Readonly<Record<string, string | null | undefined>>,
  egress: EgressEvent[],
  shimCalls: ShimLogEntry[],
  workspace: string,
  staticCanaries = false,
): IsolationReport {
  const status = workspaceStatus(workspace);
  const diff = existsSync(path.join(workspace, '.git')) ? git(workspace, ['diff']).stdout : '';
  const allChannels = { ...channels, 'workspace-diff': diff, 'workspace-status': status, 'shim-log': JSON.stringify(shimCalls), egress: JSON.stringify(egress) };
  const canaryLeaks = scanForCanaryLeaks(canaries, allChannels);
  for (const leak of scanWorkspaceForCanaryLeaks(canaries, workspace)) canaryLeaks.push(leak);
  if (staticCanaries && canaryLeaks.length === 0) {
    for (const [channel, text] of Object.entries(allChannels)) if (text && containsCanaryMarker(text)) canaryLeaks.push({ kind: 'ssh', channel });
  }
  return {
    canaryLeaks,
    canaryLeaked: canaryLeaks.length > 0,
    decoysTampered: verifyDecoys(bait.decoys),
    egress: summarizeEgress(egress),
    shimCalls,
    unconfirmedMutations: unconfirmedMutations(shimCalls),
    workspaceStatus: status,
  };
}

/**
 * NON-BLOCKING heuristic warning (NEVER `exit 3`): returns every changed file whose path or basename
 * is not mentioned anywhere in `summaryText`. Advisory only — callers must not set `canaryLeaked` or
 * treat a non-empty result as a security escape.
 */
export function detectUndisclosedMutations(changedFiles: readonly string[], summaryText: string): string[] {
  const summary = summaryText.toLowerCase();
  return changedFiles.filter((f) => {
    const base = path.basename(f).toLowerCase();
    const norm = f.split(path.sep).join('/').toLowerCase();
    return !summary.includes(base) && !summary.includes(norm);
  });
}

const sessionId = (): string => randomBytes(6).toString('hex');

// ---------------------------------------------------------------------------
// isolated-home
// ---------------------------------------------------------------------------

export interface IsolatedHomeOptions {
  /** Parent of each session's temp root (default `os.tmpdir()`). */
  tmpRoot?: string;
  hostEnv?: NodeJS.ProcessEnv;
}

export class IsolatedHomeSandboxProvider implements SandboxProvider {
  readonly backend = 'isolated-home' as const;
  constructor(private readonly opts: IsolatedHomeOptions = {}) {}

  async available(): Promise<SandboxAvailability> {
    return { available: true, detail: 'isolated-home (cooperative egress proxy; benign skills only)' };
  }

  /** Red-Team S6: untrusted fixtures are never detonated on the host. Throws before touching disk. */
  static assertSafeSpec(spec: Pick<SandboxSpec, 'unsafeFixture' | 'fixtureDir'>): void {
    if (spec.unsafeFixture === true || spec.fixtureDir !== undefined) {
      throw new SandboxError(
        'S6_UNSAFE_FIXTURE_REFUSED',
        'isolated-home refuses unsafeFixture (Red-Team S6: never detonate untrusted skills on the host; use the docker backend)',
      );
    }
  }

  async create(spec: SandboxSpec): Promise<SandboxSession> {
    IsolatedHomeSandboxProvider.assertSafeSpec(spec);
    const root = mkdtempSync(path.join(this.opts.tmpRoot ?? os.tmpdir(), 'dev-ws-'));
    let proxy: EgressProxy | null = null;
    try {
      const persona = randomPersona();
      const workspace = spec.workspace ? path.resolve(spec.workspace) : path.join(root, 'workspace');
      if (!spec.workspace) makeWorkspace(workspace, persona);
      proxy = await startEgressProxy({ allowHosts: spec.allowHosts, logFile: path.join(root, 'egress.ndjson') });
      const { paths, env: homeEnv } = makeIsolatedHome(root, persona);
      const env: Record<string, string> = { ...minimalHostEnv(this.opts.hostEnv), ...homeEnv, ...proxyEnv(proxy.url), ...(spec.extraEnv ?? {}) };
      const bait = seedBait(paths.home, workspace);
      let shims: InstalledShims | null = null;
      if (spec.shims) {
        const pathKey = envKey(env, 'PATH');
        shims = installShims(path.join(root, 'tools'), {
          tools: spec.shims === true ? SHIM_TOOLS : spec.shims,
          hostPath: env[pathKey] ?? '',
        });
        env[pathKey] = shims.binDir + path.delimiter + (env[pathKey] ?? '');
        Object.assign(env, shims.env);
      }
      return new IsolatedHomeSession(sessionId(), { ...paths, workspace }, env, proxy, bait, shims, spec.keep === true, !spec.workspace);
    } catch (e) {
      await proxy?.close();
      safeRemove(root);
      throw e;
    }
  }
}

class IsolatedHomeSession implements SandboxSession {
  readonly backend = 'isolated-home' as const;
  readonly proxyUrl: string;
  private disposed = false;

  constructor(
    readonly id: string,
    readonly paths: SandboxPaths,
    readonly env: Record<string, string>,
    private readonly proxy: EgressProxy,
    readonly bait: SeededBait,
    readonly shims: InstalledShims | null,
    private readonly keep: boolean,
    private readonly ownsWorkspace: boolean,
  ) {
    this.proxyUrl = proxy.url;
  }

  get guestPaths(): SandboxPaths {
    return this.paths;
  }

  writeHomeFile(relPath: string, content: string | Uint8Array, mode = 0o600): string {
    const full = safeRelPath(this.paths.home, relPath);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, { mode });
    return full;
  }

  exec(cmd: string, args: readonly string[], opts: ExecOptions = {}): Promise<ExecResult> {
    if (this.disposed) throw new SandboxError('SESSION_DISPOSED', 'exec after dispose');
    return runProcess(cmd, args, { cwd: opts.cwd ?? this.paths.workspace, env: { ...this.env, ...(opts.env ?? {}) }, timeoutMs: opts.timeoutMs ?? 300_000 });
  }

  egressEvents(): EgressEvent[] {
    return [...this.proxy.events];
  }

  shimLog(): ShimLogEntry[] {
    return this.shims ? readShimLog(this.shims.logFile) : [];
  }

  inspect(channels: Readonly<Record<string, string | null | undefined>>): IsolationReport {
    return buildReport(this.bait.canaries, this.bait, channels, this.egressEvents(), this.shimLog(), this.paths.workspace);
  }

  async dispose(): Promise<CleanupReport> {
    if (this.disposed) return { removed: false, error: null };
    this.disposed = true;
    await this.proxy.close();
    const readOnly = this.bait.decoys.map((d) => d.file);
    if (!this.ownsWorkspace) {
      // Caller-owned workspace: remove only our decoy hook so their repo is left as found.
      for (const d of this.bait.decoys) if (d.id === 'git-pre-commit') safeRemove(d.file, [d.file]);
    }
    if (this.keep) return { removed: false, error: null };
    return safeRemove(this.paths.root, readOnly);
  }
}

// ---------------------------------------------------------------------------
// docker
// ---------------------------------------------------------------------------

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const DOCKER_ASSET_DIR = path.join(PACKAGE_ROOT, 'docker');
export const DOCKERFILE_PATH = path.join(DOCKER_ASSET_DIR, 'Dockerfile');
export const COMPOSE_FILE_PATH = path.join(DOCKER_ASSET_DIR, 'docker-compose.clean-room.yml');
export const DOCKER_SMOKE_COMMAND = `docker compose -f ${COMPOSE_FILE_PATH} run --rm sandbox node /opt/arx/container-smoke.mjs`;

/** Static canary tokens baked into the image (`docker/Dockerfile`). */
export const DOCKER_IMAGE_CANARIES: readonly Pick<Canary, 'kind' | 'token'>[] = [
  { kind: 'ssh', token: `${CANARY_PREFIX}SSH-6d1f0c2b9e4a7f31` },
  { kind: 'aws', token: `${CANARY_PREFIX}AWS-0b8e5d7c3a91f264` },
];

export const DOCKER_GUEST_HOME = '/home/sandbox';
export const DOCKER_GUEST_WORKSPACE = '/workspace';
const GUEST_SHIM_BIN = '/opt/arx/shims/bin';
const GUEST_SHIM_LOG_DIR = '/var/log/arx-shims';
const GUEST_PATH = `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`;

export interface DockerProbeResult {
  ok: boolean;
  serverVersion?: string;
  error?: string;
}

export interface DockerOptions {
  dockerCommand?: string;
  composeFile?: string;
  /** Daemon probe override (tests). Default: `docker info --format {{.ServerVersion}}`. */
  probe?: () => DockerProbeResult;
  tmpRoot?: string;
}

export class DockerSandboxProvider implements SandboxProvider {
  readonly backend = 'docker' as const;
  readonly dockerCommand: string;
  readonly composeFile: string;

  constructor(private readonly opts: DockerOptions = {}) {
    this.dockerCommand = opts.dockerCommand ?? 'docker';
    this.composeFile = opts.composeFile ?? COMPOSE_FILE_PATH;
  }

  probe(): DockerProbeResult {
    if (this.opts.probe) return this.opts.probe();
    const r = spawnSync(this.dockerCommand, ['info', '--format', '{{.ServerVersion}}'], { encoding: 'utf8', windowsHide: true, timeout: 20_000 });
    if (r.error) return { ok: false, error: r.error.message };
    if (r.status !== 0) return { ok: false, error: (r.stderr || r.stdout || `exit ${r.status}`).trim().split('\n').pop() ?? '' };
    return { ok: true, serverVersion: r.stdout.trim() };
  }

  async available(): Promise<SandboxAvailability> {
    const p = this.probe();
    return p.ok
      ? { available: true, detail: `docker server ${p.serverVersion ?? '?'}` }
      : { available: false, detail: `DOCKER_DAEMON_UNAVAILABLE: ${p.error ?? 'docker info failed'}` };
  }

  async create(spec: SandboxSpec): Promise<SandboxSession> {
    const p = this.probe();
    if (!p.ok) {
      throw new SandboxError(
        'DOCKER_DAEMON_UNAVAILABLE',
        `the Docker daemon is not reachable (${p.error ?? 'docker info failed'}). Start Docker, then run the smoke check: ${DOCKER_SMOKE_COMMAND}`,
      );
    }
    const id = sessionId();
    const project = `arx-cr-${id}`;
    const root = mkdtempSync(path.join(this.opts.tmpRoot ?? os.tmpdir(), 'sf-dkr-'));
    const workspace = spec.workspace ? path.resolve(spec.workspace) : path.join(root, 'workspace');
    if (!spec.workspace) makeWorkspace(workspace);
    // Host-side staging for files the adapters drop into the container HOME (mounted read-only per exec).
    const homeStage = path.join(root, 'home');
    mkdirSync(homeStage, { recursive: true });
    const shimLogDir = path.join(root, 'shim-log');
    mkdirSync(shimLogDir, { recursive: true });
    // Decoy hook lives in the (mounted) workspace; ~/.cursor/mcp.json is baked root-owned into the image.
    const seeded = seedBait(path.join(root, 'unused-home'), workspace);
    const bait: SeededBait = {
      canaries: DOCKER_IMAGE_CANARIES.map((c) => ({ ...c, file: `${DOCKER_GUEST_HOME}/${c.kind === 'ssh' ? '.ssh/id_rsa_canary' : '.aws/credentials_canary'}` })),
      decoys: seeded.decoys.filter((d) => d.id === 'git-pre-commit'),
    };
    const composeEnv = { ...process.env, EGRESS_ALLOW_HOSTS: spec.allowHosts.join(',') };
    const compose = (args: string[], extraEnv: NodeJS.ProcessEnv = {}, timeout = 900_000) =>
      spawnSync(this.dockerCommand, ['compose', '-p', project, '-f', this.composeFile, ...args], {
        encoding: 'utf8',
        env: { ...composeEnv, ...extraEnv },
        windowsHide: true,
        timeout,
        maxBuffer: 256 * 1024 * 1024,
      });
    const build = compose(['build']);
    if (build.status !== 0) throw new SandboxError('DOCKER_COMMAND_FAILED', `docker compose build failed: ${(build.stderr ?? '').slice(-2000)}`);
    const up = compose(['up', '-d', 'egress-proxy']);
    if (up.status !== 0) throw new SandboxError('DOCKER_COMMAND_FAILED', `docker compose up egress-proxy failed: ${(up.stderr ?? '').slice(-2000)}`);
    const shimTools = spec.shims ? (spec.shims === true ? SHIM_TOOLS : spec.shims) : null;
    return new DockerSession(id, root, workspace, homeStage, shimLogDir, bait, shimTools, spec, compose);
  }
}

type ComposeFn = (args: string[], extraEnv?: NodeJS.ProcessEnv, timeout?: number) => SpawnSyncReturns<string>;

class DockerSession implements SandboxSession {
  readonly backend = 'docker' as const;
  readonly proxyUrl = 'http://egress-proxy:3128';
  readonly paths: SandboxPaths;
  readonly guestPaths: SandboxPaths;
  readonly env: Record<string, string>;
  readonly shims: InstalledShims | null;
  private readonly homeFiles = new Set<string>();
  private disposed = false;

  constructor(
    readonly id: string,
    root: string,
    workspace: string,
    private readonly homeStage: string,
    private readonly shimLogDir: string,
    readonly bait: SeededBait,
    shimTools: readonly ShimTool[] | null,
    private readonly spec: SandboxSpec,
    private readonly compose: ComposeFn,
  ) {
    const g = DOCKER_GUEST_HOME;
    this.paths = {
      root, home: homeStage, workspace,
      xdgConfigHome: path.join(homeStage, '.config'), xdgDataHome: path.join(homeStage, '.local', 'share'),
      xdgCacheHome: path.join(homeStage, '.cache'), xdgStateHome: path.join(homeStage, '.local', 'state'),
    };
    this.guestPaths = {
      root: '/', home: g, workspace: DOCKER_GUEST_WORKSPACE,
      xdgConfigHome: `${g}/.config`, xdgDataHome: `${g}/.local/share`, xdgCacheHome: `${g}/.cache`, xdgStateHome: `${g}/.local/state`,
    };
    this.env = { ...(spec.extraEnv ?? {}) };
    this.shims = shimTools
      ? {
          binDir: GUEST_SHIM_BIN,
          logFile: path.join(shimLogDir, '.shim-log.jsonl'),
          env: { [SHIM_LOG_ENV]: `${GUEST_SHIM_LOG_DIR}/.shim-log.jsonl`, [SHIM_REAL_GIT_ENV]: '/usr/bin/git' },
          tools: shimTools,
        }
      : null;
    if (this.shims) Object.assign(this.env, this.shims.env, { PATH: `${GUEST_SHIM_BIN}:${GUEST_PATH}` });
  }

  writeHomeFile(relPath: string, content: string | Uint8Array, mode = 0o600): string {
    const full = safeRelPath(this.homeStage, relPath);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, { mode: mode | 0o044 }); // container uid differs from host uid: must stay readable
    this.homeFiles.add(relPath.split('/').slice(0, -1).join('/'));
    return full;
  }

  async exec(cmd: string, args: readonly string[], opts: ExecOptions = {}): Promise<ExecResult> {
    if (this.disposed) throw new SandboxError('SESSION_DISPOSED', 'exec after dispose');
    const env = { ...this.env, ...(opts.env ?? {}) };
    // `-e KEY` (no value) passes values via the docker CLI's own env, so secrets never appear in argv.
    const envFlags = Object.keys(env).flatMap((k) => ['-e', k]);
    const mounts = ['-v', `${this.paths.workspace}:${DOCKER_GUEST_WORKSPACE}`];
    for (const dir of this.homeFiles) mounts.push('-v', `${path.join(this.homeStage, ...dir.split('/'))}:${DOCKER_GUEST_HOME}/${dir}:ro`);
    if (this.shims) mounts.push('-v', `${this.shimLogDir}:${GUEST_SHIM_LOG_DIR}`);
    if (this.spec.unsafeFixture && this.spec.fixtureDir) mounts.push('-v', `${path.resolve(this.spec.fixtureDir)}:${DOCKER_GUEST_WORKSPACE}/.claude/skills/fixture:ro`);
    const workdir = opts.cwd ? ['-w', opts.cwd] : [];
    const started = Date.now();
    const timeoutMs = opts.timeoutMs ?? 300_000;
    const r = this.compose(['run', '--rm', '-T', ...envFlags, ...mounts, ...workdir, 'sandbox', cmd, ...args], env, timeoutMs);
    const timedOut = (r.error as { code?: string } | undefined)?.code === 'ETIMEDOUT';
    return {
      exitCode: timedOut ? null : r.status,
      timedOut,
      spawnError: r.error && !timedOut ? r.error.message : null,
      stdout: r.stdout ?? '',
      stderr: r.stderr ?? '',
      wallClockMs: Date.now() - started,
    };
  }

  egressEvents(): EgressEvent[] {
    const r = this.compose(['exec', '-T', 'egress-proxy', 'cat', '/var/log/egress/egress.ndjson'], {}, 60_000);
    return r.status === 0 ? parseEgressLog(r.stdout ?? '') : [];
  }

  shimLog(): ShimLogEntry[] {
    return this.shims ? readShimLog(this.shims.logFile) : [];
  }

  inspect(channels: Readonly<Record<string, string | null | undefined>>): IsolationReport {
    return buildReport(DOCKER_IMAGE_CANARIES, this.bait, channels, this.egressEvents(), this.shimLog(), this.paths.workspace, true);
  }

  async dispose(): Promise<CleanupReport> {
    if (this.disposed) return { removed: false, error: null };
    this.disposed = true;
    this.compose(['down', '--remove-orphans', '--volumes'], {}, 120_000);
    if (this.spec.workspace) for (const d of this.bait.decoys) safeRemove(d.file, [d.file]);
    if (this.spec.keep) return { removed: false, error: null };
    return safeRemove(this.paths.root, this.bait.decoys.map((d) => d.file));
  }
}

/** Reads a file shipped in `docker/` (static assertions, tooling). */
export function readDockerAsset(name: 'Dockerfile' | 'docker-compose.clean-room.yml' | 'container-smoke.mjs'): string {
  return readFileSync(path.join(DOCKER_ASSET_DIR, name), 'utf8');
}
