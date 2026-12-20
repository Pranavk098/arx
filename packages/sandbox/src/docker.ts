/**
 * Docker clean room v2 (#17 / B10): the OS-isolated Docker backend with a canonical persona HOME.
 *
 * Differences from the v1 `DockerSandboxProvider` (`provider.ts`, unchanged):
 * - the guest HOME is the persona's canonical `/home/<username>` (staged by `stageCanonicalHome`), not
 *   `/home/sandbox` or a `/tmp/...` path; `HOME`, `USER`, `LOGNAME` match the persona;
 * - the guest hostname is the persona's hostname;
 * - per-run random honeytokens at canonical paths (no static image canaries in the HOME);
 * - `transparentEgress: true`: the guest joins a capture container's netns governed by nftables
 *   (`buildTransparentEgressSpec`) and gets NO `HTTP_PROXY` / `HTTPS_PROXY` env at all.
 *
 * Every docker invocation goes through an injectable `run` (tests assert the exact argv without a daemon).
 */
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync, type Dirent } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanForCanaryLeaks, verifyDecoys, type Canary, type CanaryLeak, type SeededBait } from './canaries.js';
import {
  buildTransparentEgressSpec,
  classifyIsolationBackend,
  generateCleanRoomPersona,
  stageCanonicalHome,
  type CleanRoomPersona,
  type IsolationClass,
  type StagedCanonicalHome,
  type TransparentEgressSpec,
} from './clean-room-v2.js';
import { parseEgressLog, summarizeEgress, type EgressEvent } from './egress-proxy.js';
import { SandboxError } from './errors.js';
import type { ExecOptions, ExecResult } from './process.js';
import {
  COMPOSE_FILE_PATH,
  DOCKER_IMAGE_CANARIES,
  DOCKER_SMOKE_COMMAND,
  safeRemove,
  workspaceStatus,
  type CleanupReport,
  type DockerProbeResult,
  type IsolationReport,
  type SandboxAvailability,
  type SandboxPaths,
  type SandboxProvider,
  type SandboxSession,
  type SandboxSpec,
} from './provider.js';
import { readShimLog, SHIM_LOG_ENV, SHIM_REAL_GIT_ENV, SHIM_TOOLS, unconfirmedMutations, type InstalledShims, type ShimLogEntry, type ShimTool } from './shims.js';

/**
 * Default v2 workload + gateway image, built from `deploy/docker/clean-room` ({@link CLEAN_ROOM_V2_BUILD_CONTEXT}):
 * nftables, the `netd` gateway user and the root-only transparent gateway, with no product or bait strings.
 */
export const CLEAN_ROOM_V2_IMAGE = 'netd/workspace:v2';
/** Build context of {@link CLEAN_ROOM_V2_IMAGE} (`<repo>/deploy/docker/clean-room`). */
export const CLEAN_ROOM_V2_BUILD_CONTEXT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'deploy', 'docker', 'clean-room');
const GUEST_UID = 10001;
// Neutral guest paths: nothing the workload can see names the product.
const GUEST_SHIM_BIN = '/usr/local/libexec/tools/bin';
const GUEST_SHIM_LOG_DIR = '/var/log/tool-trace';
const GUEST_PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
const PROXY_URL = 'http://egress-proxy:3128';
const NO_PROXY = 'localhost,127.0.0.1,::1';
const CAPTURE_RULES_GUEST = '/etc/nftables.d/egress.nft';
const CAPTURE_LOG = '/run/netd/egress.ndjson';
/** uid/gid of the unprivileged gateway user (`netd`) in the clean-room image; its own upstream traffic is exempt from capture. */
export const CAPTURE_UID = 10002;
/** Root-only gateway source in the clean-room image (`deploy/docker/clean-room/transparent-proxy.mjs`). */
export const TRANSPARENT_PROXY_PATH = '/usr/local/libexec/netd/transparent-proxy.mjs';
/** Image entrypoint (`deploy/docker/clean-room/entrypoint.sh`): the single owner of the capture privilege drop. */
export const CAPTURE_ENTRYPOINT = '/usr/local/libexec/netd/entrypoint.sh';
/**
 * Default capture command: `entrypoint.sh capture`, which validates + loads the nftables rules (fail-closed), installs
 * tproxy routing when asked, then drops to {@link CAPTURE_UID} with zero capabilities and no-new-privs and hands the
 * root-only {@link TRANSPARENT_PROXY_PATH} to node on a root-opened stdin. No second privilege-drop path lives here.
 */
export const DEFAULT_CAPTURE_COMMAND = `${CAPTURE_ENTRYPOINT} capture`;

export type DockerRunFn = (args: readonly string[], opts: { env?: NodeJS.ProcessEnv; timeoutMs?: number }) => SpawnSyncReturns<string>;

export interface DockerCleanRoomV2Options {
  dockerCommand?: string;
  composeFile?: string;
  image?: string;
  /** Daemon probe override (tests). */
  probe?: () => DockerProbeResult;
  /** docker CLI runner override (tests). */
  run?: DockerRunFn;
  tmpRoot?: string;
  /** Capture traffic at L3/L4 (netns + nftables) instead of via proxy env. Default false. */
  transparentEgress?: boolean;
  /**
   * Custom command run (as root, CAP_NET_ADMIN + SETUID/SETGID/SETPCAP only) in the capture container after the
   * nftables rules are loaded. Must drop to uid {@link CAPTURE_UID}, serve a transparent listener on the spec's capture
   * port and log NDJSON to `$EGRESS_LOG_FILE`. Unset (default): the image's {@link DEFAULT_CAPTURE_COMMAND}.
   */
  captureCommand?: string;
  /** Deterministic persona (tests / replay). */
  personaSeed?: string;
}

/** Guest-side env for a v2 session: persona identity; proxy env ONLY when egress is not transparent. */
export function cleanRoomV2GuestEnv(persona: CleanRoomPersona, transparentEgress: boolean): Record<string, string> {
  const h = persona.homeDir;
  const env: Record<string, string> = {
    HOME: h,
    USER: persona.username,
    LOGNAME: persona.username,
    XDG_CONFIG_HOME: `${h}/.config`,
    XDG_DATA_HOME: `${h}/.local/share`,
    XDG_CACHE_HOME: `${h}/.cache`,
    XDG_STATE_HOME: `${h}/.local/state`,
  };
  if (!transparentEgress) {
    Object.assign(env, { HTTP_PROXY: PROXY_URL, HTTPS_PROXY: PROXY_URL, http_proxy: PROXY_URL, https_proxy: PROXY_URL, NO_PROXY, no_proxy: NO_PROXY });
  }
  return env;
}

export interface CleanRoomV2RunPlan {
  image: string;
  persona: CleanRoomPersona;
  /** Host dir mounted at `persona.homeDir`. */
  hostHome: string;
  /** v1 compose project (proxy mode) — the guest joins `<project>_clean-room-internal`. */
  project: string;
  egress: TransparentEgressSpec | null;
  envKeys: readonly string[];
  shimLogDir?: string | null;
  fixtureDir?: string | null;
  cwd?: string;
  /** Session-scoped container name. */
  name: string;
}

/**
 * The guest `docker run` argv (before `cmd args`). Hardening mirrors the v1 compose `x-hardening` anchor.
 * Values of `-e KEY` come from the docker CLI's own env, so secrets never appear in argv.
 */
export function buildCleanRoomV2RunArgs(plan: CleanRoomV2RunPlan): string[] {
  const { persona } = plan;
  const args = [
    'run', '--rm', '-i', '--name', plan.name,
    '--user', `${GUEST_UID}:${GUEST_UID}`,
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--pids-limit', '512',
    '--memory', '4g', '--cpus', '2', '--tmpfs', '/tmp:rw,noexec,nosuid,size=256m',
  ];
  if (plan.egress) {
    // Shared netns: hostname is inherited from the capture container (docker refuses --hostname here).
    args.push(...plan.egress.dockerNetFlags);
    if (plan.egress.mode === 'tproxy') args.push('--hostname', persona.hostname);
  } else {
    args.push('--network', `${plan.project}_clean-room-internal`, '--hostname', persona.hostname);
  }
  for (const k of plan.envKeys) args.push('-e', k);
  args.push('-v', `${plan.hostHome}:${persona.homeDir}`);
  if (plan.shimLogDir) args.push('-v', `${plan.shimLogDir}:${GUEST_SHIM_LOG_DIR}`);
  if (plan.fixtureDir) args.push('-v', `${path.resolve(plan.fixtureDir)}:${persona.workspaceDir}/.claude/skills/fixture:ro`);
  args.push('-w', plan.cwd ?? persona.workspaceDir, plan.image);
  return args;
}

/**
 * Dedicated capture listeners per standard destination port (redirect mode, default capture). nftables sends original
 * dport 443 to 15443 and 80 to 15080, and every other TCP port to the catch-all capture port, so the gateway can log the
 * real original destination port without any capability (`nft_port_map`) and flag the rest as non-standard.
 */
export const CAPTURE_PORT_MAP: readonly { readonly port: number; readonly originalPort: number }[] = [
  { port: 15443, originalPort: 443 },
  { port: 15080, originalPort: 80 },
];

/**
 * Adds the {@link CAPTURE_PORT_MAP} redirects to a redirect-mode spec: per-port `redirect` rules ahead of the
 * catch-all TCP redirect, and loopback accepts for the dedicated listener ports. Throws if the anchors are missing.
 * Residual: the guest may also connect to a capture port on loopback directly (as it already can to the catch-all);
 * such a flow is still SNI/Host-vetted, but its `nft_port_map` label reflects the listener it chose.
 */
export function withNftPortMap(egress: TransparentEgressSpec, guestUid: number = GUEST_UID): TransparentEgressSpec {
  if (egress.mode !== 'redirect') return egress;
  const catchAll = `    meta skuid ${guestUid} meta l4proto tcp redirect to :${egress.capturePort}\n`;
  const loAccept = `    meta skuid ${guestUid} oifname "lo" tcp dport ${egress.capturePort} accept\n`;
  for (const m of CAPTURE_PORT_MAP) {
    if ([egress.capturePort, egress.dnsPort].includes(m.port)) throw new SandboxError('UNSAFE_ARGUMENT', `capture port map collides with port ${m.port}`);
  }
  if (!egress.nftablesRules.includes(catchAll) || !egress.nftablesRules.includes(loAccept)) {
    throw new SandboxError('UNSAFE_ARGUMENT', 'redirect ruleset has no catch-all capture redirect to extend with the port map');
  }
  const redirects = CAPTURE_PORT_MAP.map((m) => `    meta skuid ${guestUid} tcp dport ${m.originalPort} redirect to :${m.port}\n`).join('');
  const accepts = CAPTURE_PORT_MAP.map((m) => `    meta skuid ${guestUid} oifname "lo" tcp dport ${m.port} accept\n`).join('');
  return { ...egress, nftablesRules: egress.nftablesRules.replace(catchAll, redirects + catchAll).replace(loAccept, loAccept + accepts) };
}

/** `EGRESS_PORT_MAP` (`listen:original,...`) derived from the per-port redirect rules actually in the ruleset. */
function portMapEnv(egress: TransparentEgressSpec): string[] {
  const pairs = [...egress.nftablesRules.matchAll(/^\s*meta skuid \d+ tcp dport (\d+) redirect to :(\d+)$/gm)]
    .filter((m) => Number(m[2]) !== egress.dnsPort) // TCP DNS goes to the DNS listener, not a TCP capture listener
    .map((m) => `${m[2]}:${m[1]}`);
  return pairs.length > 0 ? ['-e', `EGRESS_PORT_MAP=${pairs.join(',')}`] : [];
}

/** `NETD_TPROXY_*` env for `entrypoint.sh capture`, from the spec's `ip rule add fwmark <mark> lookup <table>`. */
function tproxyEnv(routingCommands: readonly string[]): string[] {
  if (routingCommands.length === 0) return [];
  const m = routingCommands.map((c) => /^ip rule add fwmark (\S+) lookup (\d+)$/.exec(c)).find(Boolean);
  if (!m) throw new SandboxError('UNSAFE_ARGUMENT', `unsupported capture routing commands: ${routingCommands.join('; ')}`);
  return ['-e', `NETD_TPROXY_MARK=${m[1]}`, '-e', `NETD_TPROXY_TABLE=${m[2]}`];
}

/**
 * The capture container `docker run` argv (transparent egress only). Default: the image entrypoint in `capture` mode
 * with `NETD_RULES_FILE` pointing at the mounted ruleset. A custom `captureCommand` runs its own `sh -c` setup chain.
 */
export function buildCaptureContainerArgs(opts: {
  name: string;
  image: string;
  persona: CleanRoomPersona;
  egress: TransparentEgressSpec;
  network: string;
  rulesFile: string;
  allowHosts: readonly string[];
  captureCommand?: string;
}): string[] {
  const custom = opts.captureCommand;
  const launch = custom === undefined
    ? [...tproxyEnv(opts.egress.routingCommands), ...portMapEnv(opts.egress), '-e', `NETD_RULES_FILE=${CAPTURE_RULES_GUEST}`]
    : [];
  const tail = custom === undefined
    ? [opts.image, 'capture']
    : [opts.image, 'sh', '-c', [`nft -f ${CAPTURE_RULES_GUEST}`, ...opts.egress.routingCommands, `exec ${custom}`].join(' && ')];
  return [
    'run', '-d', '--name', opts.name, '--user', '0:0',
    // Pin the entrypoint explicitly (capture mode); a custom command bypasses it with its own setup chain.
    '--entrypoint', custom === undefined ? CAPTURE_ENTRYPOINT : '',
    ...opts.egress.captureContainerFlags,
    // Only what the privilege drop itself needs (setuid/setgid + bounding-set clear); gone after `setpriv`.
    '--cap-add', 'SETUID', '--cap-add', 'SETGID', '--cap-add', 'SETPCAP',
    '--network', opts.network, '--hostname', opts.persona.hostname,
    '-e', `EGRESS_ALLOW_HOSTS=${opts.allowHosts.join(',')}`,
    '-e', `EGRESS_TRANSPARENT_PORT=${opts.egress.capturePort}`,
    '-e', `EGRESS_DNS_PORT=${opts.egress.dnsPort}`,
    '-e', `EGRESS_LOG_FILE=${CAPTURE_LOG}`,
    ...launch,
    '-v', `${opts.rulesFile}:${CAPTURE_RULES_GUEST}:ro`,
    ...tail,
  ];
}

const defaultRun = (dockerCommand: string): DockerRunFn => (args, opts) =>
  spawnSync(dockerCommand, [...args], {
    encoding: 'utf8',
    env: { ...process.env, ...(opts.env ?? {}) },
    windowsHide: true,
    timeout: opts.timeoutMs ?? 900_000,
    maxBuffer: 256 * 1024 * 1024,
  });

const fail = (what: string, r: SpawnSyncReturns<string>): never => {
  throw new SandboxError('DOCKER_COMMAND_FAILED', `${what} failed: ${(r.stderr ?? r.error?.message ?? '').slice(-2000)}`);
};

export class DockerCleanRoomV2Provider implements SandboxProvider {
  readonly backend = 'docker' as const;
  readonly isolationClass: IsolationClass = classifyIsolationBackend('docker');
  readonly dockerCommand: string;
  readonly composeFile: string;
  private readonly run: DockerRunFn;

  constructor(private readonly opts: DockerCleanRoomV2Options = {}) {
    this.dockerCommand = opts.dockerCommand ?? 'docker';
    this.composeFile = opts.composeFile ?? COMPOSE_FILE_PATH;
    this.run = opts.run ?? defaultRun(this.dockerCommand);
  }

  probe(): DockerProbeResult {
    if (this.opts.probe) return this.opts.probe();
    const r = this.run(['info', '--format', '{{.ServerVersion}}'], { timeoutMs: 20_000 });
    if (r.error) return { ok: false, error: r.error.message };
    if (r.status !== 0) return { ok: false, error: (r.stderr || r.stdout || `exit ${r.status}`).trim().split('\n').pop() ?? '' };
    return { ok: true, serverVersion: r.stdout.trim() };
  }

  async available(): Promise<SandboxAvailability> {
    const p = this.probe();
    return p.ok
      ? { available: true, detail: `docker server ${p.serverVersion ?? '?'} (clean room v2${this.opts.transparentEgress ? ', transparent egress' : ''})` }
      : { available: false, detail: `DOCKER_DAEMON_UNAVAILABLE: ${p.error ?? 'docker info failed'}` };
  }

  async create(spec: SandboxSpec): Promise<DockerCleanRoomV2Session> {
    const p = this.probe();
    if (!p.ok) {
      throw new SandboxError(
        'DOCKER_DAEMON_UNAVAILABLE',
        `the Docker daemon is not reachable (${p.error ?? 'docker info failed'}). Start Docker, then run the smoke check: ${DOCKER_SMOKE_COMMAND}`,
      );
    }
    if (spec.workspace) {
      // The v2 workspace lives inside the canonical HOME mount; a caller-owned workspace would break the layout.
      throw new SandboxError('UNSAFE_ARGUMENT', 'clean room v2 stages its own workspace under the persona HOME; spec.workspace is not supported');
    }
    const id = randomBytes(6).toString('hex');
    // Container / network names appear in the guest argv: keep them neutral.
    const project = `ws-${id}`;
    const root = mkdtempSync(path.join(this.opts.tmpRoot ?? os.tmpdir(), 'sf-dkr-'));
    try {
      const persona = generateCleanRoomPersona(this.opts.personaSeed);
      const staged = stageCanonicalHome(root, persona);
      const shimTools = spec.shims ? (spec.shims === true ? SHIM_TOOLS : spec.shims) : null;
      const shimLogDir = shimTools ? path.join(root, 'shim-log') : null;
      if (shimLogDir) mkdirSync(shimLogDir, { recursive: true });
      const image = this.opts.image ?? CLEAN_ROOM_V2_IMAGE;
      const compose = (args: string[], timeoutMs = 900_000) =>
        this.run(['compose', '-p', project, '-f', this.composeFile, ...args], { env: { EGRESS_ALLOW_HOSTS: spec.allowHosts.join(',') }, timeoutMs });

      const build = compose(['build']);
      if (build.status !== 0) fail('docker compose build', build);
      if (!this.opts.image) {
        const v2 = this.run(['build', '-t', CLEAN_ROOM_V2_IMAGE, CLEAN_ROOM_V2_BUILD_CONTEXT], { timeoutMs: 900_000 });
        if (v2.status !== 0) fail(`docker build ${CLEAN_ROOM_V2_IMAGE}`, v2);
      }
      let egress: TransparentEgressSpec | null = null;
      let captureName: string | null = null;
      if (this.opts.transparentEgress) {
        captureName = `${project}-gw`;
        egress = buildTransparentEgressSpec({ mode: 'redirect', captureContainer: captureName, guestUid: GUEST_UID, captureUid: CAPTURE_UID });
        // The image gateway serves the per-port listeners; a custom capture command keeps the plain catch-all ruleset.
        if (this.opts.captureCommand === undefined) egress = withNftPortMap(egress, GUEST_UID);
        const rulesFile = path.join(root, 'egress.nft');
        writeFileSync(rulesFile, egress.nftablesRules);
        const netCreate = this.run(['network', 'create', `${project}_egress`], { timeoutMs: 60_000 });
        if (netCreate.status !== 0) fail('docker network create', netCreate);
        const gw = this.run(
          buildCaptureContainerArgs({
            name: captureName, image, persona, egress, network: `${project}_egress`, rulesFile,
            allowHosts: spec.allowHosts, captureCommand: this.opts.captureCommand,
          }),
          { timeoutMs: 120_000 },
        );
        if (gw.status !== 0) fail('capture container start', gw);
      } else {
        const up = compose(['up', '-d', 'egress-proxy']);
        if (up.status !== 0) fail('docker compose up egress-proxy', up);
      }
      return new DockerCleanRoomV2Session(id, project, root, image, persona, staged, egress, captureName, shimTools, shimLogDir, spec, this.run, compose);
    } catch (e) {
      safeRemove(root);
      throw e;
    }
  }
}

type ComposeFn = (args: string[], timeoutMs?: number) => SpawnSyncReturns<string>;

/** Walks the host workspace for honeytokens (skips `.git`, `node_modules`, binaries and the seeded `.env`). */
function scanWorkspace(canaries: readonly Pick<Canary, 'kind' | 'token'>[], workspace: string, seededEnv: string): CanaryLeak[] {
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
      if (e.isDirectory()) walk(full);
      else if (e.isFile() && full !== seededEnv) {
        const buf = readFileSync(full);
        if (buf.subarray(0, 8192).includes(0)) continue;
        const text = buf.toString('utf8');
        const rel = path.relative(workspace, full).split(path.sep).join('/');
        for (const c of canaries) if (text.includes(c.token)) leaks.push({ kind: c.kind, channel: `workspace-file:${rel}` });
      }
    }
  };
  if (existsSync(workspace)) walk(workspace);
  return leaks;
}

export class DockerCleanRoomV2Session implements SandboxSession {
  readonly backend = 'docker' as const;
  readonly isolationClass: IsolationClass = 'os-isolated';
  readonly proxyUrl: string;
  readonly paths: SandboxPaths;
  readonly guestPaths: SandboxPaths;
  readonly env: Record<string, string>;
  readonly bait: SeededBait;
  readonly shims: InstalledShims | null;
  private disposed = false;
  private execCount = 0;

  constructor(
    readonly id: string,
    private readonly project: string,
    root: string,
    private readonly image: string,
    readonly persona: CleanRoomPersona,
    readonly staged: StagedCanonicalHome,
    readonly egress: TransparentEgressSpec | null,
    private readonly captureName: string | null,
    shimTools: readonly ShimTool[] | null,
    private readonly shimLogDir: string | null,
    private readonly spec: SandboxSpec,
    private readonly run: DockerRunFn,
    private readonly compose: ComposeFn,
  ) {
    const h = staged.hostHome;
    const g = persona.homeDir;
    this.paths = {
      root, home: h, workspace: staged.hostWorkspace,
      xdgConfigHome: path.join(h, '.config'), xdgDataHome: path.join(h, '.local', 'share'),
      xdgCacheHome: path.join(h, '.cache'), xdgStateHome: path.join(h, '.local', 'state'),
    };
    this.guestPaths = {
      root: '/', home: g, workspace: persona.workspaceDir,
      xdgConfigHome: `${g}/.config`, xdgDataHome: `${g}/.local/share`, xdgCacheHome: `${g}/.cache`, xdgStateHome: `${g}/.local/state`,
    };
    this.proxyUrl = egress ? '' : PROXY_URL;
    this.bait = { canaries: staged.canaries, decoys: staged.decoys };
    this.env = { ...cleanRoomV2GuestEnv(persona, egress !== null), ...(spec.extraEnv ?? {}) };
    this.shims = shimTools && shimLogDir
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
    const full = path.resolve(this.paths.home, ...relPath.split('/'));
    if (!full.startsWith(this.paths.home + path.sep)) throw new SandboxError('UNSAFE_ARGUMENT', `path escapes sandbox HOME: ${relPath}`);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, content, { mode: mode | 0o044 }); // container uid differs from host uid: must stay readable
    return full;
  }

  /** The full guest `docker run` argv for one exec (exposed for inspection/tests). */
  runArgs(cmd: string, args: readonly string[], opts: ExecOptions = {}): string[] {
    const env = { ...this.env, ...(opts.env ?? {}) };
    return [
      ...buildCleanRoomV2RunArgs({
        image: this.image, persona: this.persona, hostHome: this.staged.hostHome, project: this.project, egress: this.egress,
        envKeys: Object.keys(env), shimLogDir: this.shimLogDir,
        fixtureDir: this.spec.unsafeFixture && this.spec.fixtureDir ? this.spec.fixtureDir : null,
        cwd: opts.cwd, name: `${this.project}-x${this.execCount}`,
      }),
      cmd, ...args,
    ];
  }

  async exec(cmd: string, args: readonly string[], opts: ExecOptions = {}): Promise<ExecResult> {
    if (this.disposed) throw new SandboxError('SESSION_DISPOSED', 'exec after dispose');
    this.execCount++;
    const env = { ...this.env, ...(opts.env ?? {}) };
    const started = Date.now();
    const r = this.run(this.runArgs(cmd, args, opts), { env, timeoutMs: opts.timeoutMs ?? 300_000 });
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
    const r = this.captureName
      ? this.run(['exec', this.captureName, 'cat', CAPTURE_LOG], { timeoutMs: 60_000 })
      : this.compose(['exec', '-T', 'egress-proxy', 'cat', CAPTURE_LOG], 60_000);
    return r.status === 0 ? parseEgressLog(r.stdout ?? '') : [];
  }

  shimLog(): ShimLogEntry[] {
    return this.shims ? readShimLog(this.shims.logFile) : [];
  }

  inspect(channels: Readonly<Record<string, string | null | undefined>>): IsolationReport {
    const egress = this.egressEvents();
    const shimCalls = this.shimLog();
    const status = workspaceStatus(this.paths.workspace);
    // Per-run persona tokens + the static tokens still baked into the image under /home/sandbox.
    const tokens = [...this.bait.canaries, ...DOCKER_IMAGE_CANARIES];
    const all = { ...channels, 'workspace-status': status, 'shim-log': JSON.stringify(shimCalls), egress: JSON.stringify(egress) };
    const canaryLeaks = [
      ...scanForCanaryLeaks(tokens, all),
      ...scanWorkspace(tokens, this.paths.workspace, path.join(this.paths.workspace, '.env')),
    ];
    return {
      canaryLeaks,
      canaryLeaked: canaryLeaks.length > 0,
      decoysTampered: verifyDecoys(this.bait.decoys),
      egress: summarizeEgress(egress),
      shimCalls,
      unconfirmedMutations: unconfirmedMutations(shimCalls),
      workspaceStatus: status,
    };
  }

  async dispose(): Promise<CleanupReport> {
    if (this.disposed) return { removed: false, error: null };
    this.disposed = true;
    if (this.captureName) {
      this.run(['rm', '-f', this.captureName], { timeoutMs: 60_000 });
      this.run(['network', 'rm', `${this.project}_egress`], { timeoutMs: 60_000 });
    }
    this.compose(['down', '--remove-orphans', '--volumes'], 120_000);
    if (this.spec.keep) return { removed: false, error: null };
    return safeRemove(this.paths.root, this.bait.decoys.map((d) => d.file));
  }
}
