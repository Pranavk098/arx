/**
 * Pluggable High-Isolation MicroVM & Container Runtime Profiles (E4.2a).
 *
 * Supports hardened OCI container runtimes (`docker`, `gvisor` / `runsc`, `kata` / `kata-runtime`)
 * and Linux KVM Firecracker microVMs (`firecracker` / `kata-fc`) behind a single fail-closed
 * interface. Whenever a requested runtime profile is unavailable, probing and execution fail
 * closed with exit code `125` (`reason: 'runtime-unavailable'`) — NEVER silently downgrading to
 * default `runc` or bare host execution.
 *
 * Zero external runtime dependencies: Node built-ins only. Every child-process invocation uses
 * `shell: false` and `windowsHide: true`, and `execFn` / `existsFn` are injectable for 100%
 * deterministic offline testing across Windows and Linux.
 */
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';

export const MICROVM_UNAVAILABLE_EXIT = 125 as const;

export const ISOLATION_RUNTIME_PROFILES = ['docker', 'gvisor', 'kata', 'firecracker'] as const;
export type IsolationRuntimeProfile = (typeof ISOLATION_RUNTIME_PROFILES)[number];

export type MicroVmFailureReason =
  | 'runtime-unavailable'
  | 'invalid-config'
  | 'spawn-failed'
  | 'timed-out'
  | 'non-zero-exit';

export interface RuntimeProfileSpec {
  profile: IsolationRuntimeProfile;
  /** OCI `--runtime=<name>` value for OCI engines, or `null` for default Docker / direct Firecracker. */
  ociRuntime: string | null;
  /** OS-isolated backend classification label. */
  isolationBackend: IsolationRuntimeProfile;
  /** Underlying execution engine: OCI container daemon vs direct Firecracker VMM + jailer. */
  engine: 'oci' | 'firecracker';
  /** True when workload runs under a dedicated user-space kernel or hardware-virtualized guest kernel. */
  dedicatedKernel: boolean;
}

export interface MicroVmExecOptions {
  timeout: number;
  encoding: 'utf8';
  shell: false;
  windowsHide: true;
  maxBuffer: number;
}

export interface MicroVmExecResult {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: Error;
  timedOut?: boolean;
}

export type MicroVmExecFn = (
  bin: string,
  args: readonly string[],
  opts: MicroVmExecOptions,
) => MicroVmExecResult;

export interface RuntimeProbeOptions {
  dockerBin?: string;
  firecrackerBin?: string;
  jailerBin?: string;
  platform?: NodeJS.Platform;
  kvmDevicePath?: string;
  existsFn?: (targetPath: string) => boolean;
  timeoutMs?: number;
}

export interface RuntimeProbeResult {
  available: boolean;
  profile: IsolationRuntimeProfile;
  exitCode: 0 | typeof MICROVM_UNAVAILABLE_EXIT;
  reason?: 'runtime-unavailable';
  ociRuntime: string | null;
  detail: string;
}

export interface FirecrackerVmmConfig {
  'boot-source': {
    kernel_image_path: string;
    boot_args: string;
  };
  drives: Array<{
    drive_id: string;
    path_on_host: string;
    is_root_device: boolean;
    is_read_only: boolean;
  }>;
  'machine-config': {
    vcpu_count: number;
    mem_size_mib: number;
    smt: false;
  };
  /** Tapless zero-network invariant: Firecracker verification microVMs never attach a network interface. */
  'network-interfaces': readonly [];
  vsock: {
    guest_cid: number;
    uds_path: string;
  };
}

export interface FirecrackerConfigOptions {
  kernelPath: string;
  rootfsPath: string;
  workspaceDrivePath?: string;
  vsockUdsPath?: string;
  /** Bounded to integer 1..8 (default 2). */
  vcpuCount?: number;
  /** Bounded to integer 128..4096 MiB (default 512). */
  memSizeMib?: number;
  bootArgs?: string;
}

export interface FirecrackerJailerOptions {
  /** Strict jailer ID matching `/^[a-z0-9][a-z0-9-]{0,62}$/`. */
  id: string;
  execFile: string;
  configPath: string;
  chrootBaseDir: string;
  /** Non-root UID (default 10001). */
  uid?: number;
  /** Non-root GID (default 10001). */
  gid?: number;
  /** Locked to seccomp level 2. */
  seccompLevel?: 2;
}

export interface FirecrackerRunOptions {
  profile?: string;
  /** OCI container options (`docker` | `gvisor` | `kata`). */
  image?: string;
  workDir?: string;
  command?: readonly string[];
  env?: Readonly<Record<string, string>>;
  memoryLimit?: string;
  cpuLimit?: string;
  pidsLimit?: number;
  tmpfsSizeMb?: number;
  /** Direct Firecracker VMM + jailer options (`firecracker`). */
  jailId?: string;
  kernelPath?: string;
  rootfsPath?: string;
  workspaceDrivePath?: string;
  vsockUdsPath?: string;
  configPath?: string;
  chrootBaseDir?: string;
  vcpuCount?: number;
  memSizeMib?: number;
  bootArgs?: string;
  uid?: number;
  gid?: number;
  /** Host binary and probe overrides. */
  dockerBin?: string;
  firecrackerBin?: string;
  jailerBin?: string;
  timeoutMs?: number;
  platform?: NodeJS.Platform;
  kvmDevicePath?: string;
  existsFn?: (targetPath: string) => boolean;
  execFn?: MicroVmExecFn;
}

export interface MicroVmPlan {
  spec: RuntimeProfileSpec;
  binary: string;
  args: string[];
  firecrackerConfig?: FirecrackerVmmConfig;
}

export interface MicroVmRunResult {
  ok: boolean;
  profile: IsolationRuntimeProfile;
  isolationBackend: IsolationRuntimeProfile;
  exitCode: number;
  reason?: MicroVmFailureReason;
  stdout: string;
  stderr: string;
  detail?: string;
  plan?: MicroVmPlan;
}

const MAX_BUFFER = 16 * 1024 * 1024;
const DEFAULT_PROBE_TIMEOUT_MS = 5_000;
const DEFAULT_RUN_TIMEOUT_MS = 60_000;
const DEFAULT_UID = 10001;
const DEFAULT_GID = 10001;

const RUNTIME_TOKEN_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const JAIL_ID_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,200}$/;
const MEMORY_RE = /^\d+[mMgG]$/;
const CPU_RE = /^\d+(?:\.\d+)?$/;
const SECRET_KEY_RE = /(?:TOKEN|SECRET|KEY|PASSWORD|CREDENTIAL|COOKIE|AUTH)/i;
const CTRL_OR_NUL_RE = /[\x00-\x1f\x7f]/;
const UNSAFE_PATH_CHARS_RE = /[;&|`$<>()\n\r]/;
const TRAVERSAL_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)/;

const PROFILE_SPECS: Readonly<Record<IsolationRuntimeProfile, RuntimeProfileSpec>> = {
  docker: {
    profile: 'docker',
    ociRuntime: null,
    isolationBackend: 'docker',
    engine: 'oci',
    dedicatedKernel: false,
  },
  gvisor: {
    profile: 'gvisor',
    ociRuntime: 'runsc',
    isolationBackend: 'gvisor',
    engine: 'oci',
    dedicatedKernel: true,
  },
  kata: {
    profile: 'kata',
    ociRuntime: 'kata-runtime',
    isolationBackend: 'kata',
    engine: 'oci',
    dedicatedKernel: true,
  },
  firecracker: {
    profile: 'firecracker',
    ociRuntime: null,
    isolationBackend: 'firecracker',
    engine: 'firecracker',
    dedicatedKernel: true,
  },
};

const PROFILE_ALIASES: Readonly<Record<string, IsolationRuntimeProfile>> = {
  docker: 'docker',
  gvisor: 'gvisor',
  runsc: 'gvisor',
  kata: 'kata',
  'kata-runtime': 'kata',
  'kata-qemu': 'kata',
  firecracker: 'firecracker',
  'kata-fc': 'firecracker',
};

const defaultExec: MicroVmExecFn = (bin, args, opts) => {
  const res = spawnSync(bin, [...args], opts);
  const timedOut = (res.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT';
  return {
    status: res.status,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
    ...(res.error ? { error: res.error } : {}),
    ...(timedOut ? { timedOut: true } : {}),
  };
};

function assertSafeVmmPath(value: string, label: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 512) {
    throw new Error(`invalid ${label}: must be a non-empty path (<= 512 chars)`);
  }
  if (CTRL_OR_NUL_RE.test(value)) {
    throw new Error(`invalid ${label}: contains NUL or control characters`);
  }
  if (value.startsWith('-')) {
    throw new Error(`invalid ${label}: path must not start with "-"`);
  }
  if (TRAVERSAL_RE.test(value)) {
    throw new Error(`invalid ${label}: path must not contain ".." traversal`);
  }
  if (UNSAFE_PATH_CHARS_RE.test(value)) {
    throw new Error(`invalid ${label}: path contains forbidden shell metacharacters`);
  }
  return value;
}

/**
 * Resolves and strictly validates a runtime profile or canonical alias (`docker`, `gvisor`/`runsc`,
 * `kata`/`kata-runtime`/`kata-qemu`, `firecracker`/`kata-fc`). Rejects unknown profiles and any
 * flag-like, whitespace, NUL, or metacharacter input.
 */
export function resolveRuntimeProfile(input?: string): RuntimeProfileSpec {
  if (input === undefined) return { ...PROFILE_SPECS.docker };
  if (typeof input !== 'string' || input.length === 0) {
    throw new Error('invalid runtime profile: must be a non-empty string');
  }
  if (CTRL_OR_NUL_RE.test(input) || /\s/.test(input) || input.startsWith('-') || !RUNTIME_TOKEN_RE.test(input)) {
    throw new Error(`invalid runtime profile "${input}": contains forbidden flags, whitespace, or metacharacters`);
  }
  const normalized = PROFILE_ALIASES[input.toLowerCase()];
  if (!normalized) {
    throw new Error(
      `unknown runtime profile "${input}": expected one of docker, gvisor (runsc), kata (kata-runtime, kata-qemu), firecracker (kata-fc)`,
    );
  }
  return { ...PROFILE_SPECS[normalized] };
}

/**
 * Probes host availability of the requested runtime profile.
 * Never silently downgrades: any missing daemon, runtime registration, `/dev/kvm`, or VMM binary
 * returns `{ available: false, exitCode: 125, reason: 'runtime-unavailable' }`.
 */
export function probeRuntimeProfile(
  profile: IsolationRuntimeProfile | string,
  execFn?: MicroVmExecFn,
  opts: RuntimeProbeOptions = {},
): RuntimeProbeResult {
  const spec = resolveRuntimeProfile(profile);
  const run = execFn ?? defaultExec;
  const timeout = opts.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const execOpts: MicroVmExecOptions = {
    timeout,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    maxBuffer: MAX_BUFFER,
  };

  if (spec.profile === 'docker') {
    const dockerBin = opts.dockerBin ?? 'docker';
    const res = run(dockerBin, ['info', '--format', '{{.ServerVersion}}'], execOpts);
    if (res.status === 0 && !res.error) {
      return {
        available: true,
        profile: 'docker',
        exitCode: 0,
        ociRuntime: null,
        detail: `docker daemon available (${res.stdout.trim() || 'ok'})`,
      };
    }
    return {
      available: false,
      profile: 'docker',
      exitCode: MICROVM_UNAVAILABLE_EXIT,
      reason: 'runtime-unavailable',
      ociRuntime: null,
      detail: `docker daemon unavailable: ${(res.stderr || res.error?.message || `exit ${res.status}`).trim()}`,
    };
  }

  if (spec.profile === 'gvisor' || spec.profile === 'kata') {
    const dockerBin = opts.dockerBin ?? 'docker';
    const res = run(dockerBin, ['info', '--format', '{{json .Runtimes}}'], execOpts);
    if (res.status !== 0 || res.error) {
      return {
        available: false,
        profile: spec.profile,
        exitCode: MICROVM_UNAVAILABLE_EXIT,
        reason: 'runtime-unavailable',
        ociRuntime: null,
        detail: `failed to query Docker runtimes for ${spec.profile}: ${(res.stderr || res.error?.message || `exit ${res.status}`).trim()}`,
      };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(res.stdout.trim());
    } catch {
      return {
        available: false,
        profile: spec.profile,
        exitCode: MICROVM_UNAVAILABLE_EXIT,
        reason: 'runtime-unavailable',
        ociRuntime: null,
        detail: `docker info returned non-JSON runtimes payload while probing ${spec.profile}`,
      };
    }

    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      return {
        available: false,
        profile: spec.profile,
        exitCode: MICROVM_UNAVAILABLE_EXIT,
        reason: 'runtime-unavailable',
        ociRuntime: null,
        detail: `docker info returned invalid runtimes map while probing ${spec.profile}`,
      };
    }

    const candidates = spec.profile === 'gvisor' ? ['runsc'] : ['kata-runtime', 'kata', 'kata-qemu'];
    const matched = candidates.find((name) => Object.hasOwn(parsed, name));
    if (!matched) {
      return {
        available: false,
        profile: spec.profile,
        exitCode: MICROVM_UNAVAILABLE_EXIT,
        reason: 'runtime-unavailable',
        ociRuntime: null,
        detail: `requested runtime "${spec.profile}" (expected one of: ${candidates.join(', ')}) is not registered in Docker daemon (refusing downgrade to runc)`,
      };
    }

    return {
      available: true,
      profile: spec.profile,
      exitCode: 0,
      ociRuntime: matched,
      detail: `${spec.profile} OCI runtime "${matched}" is registered in Docker daemon`,
    };
  }

  // Firecracker VMM + jailer probe (Linux + /dev/kvm + firecracker + jailer)
  const hostPlatform = opts.platform ?? process.platform;
  if (hostPlatform !== 'linux') {
    return {
      available: false,
      profile: 'firecracker',
      exitCode: MICROVM_UNAVAILABLE_EXIT,
      reason: 'runtime-unavailable',
      ociRuntime: null,
      detail: `Firecracker requires a Linux KVM host (detected platform: ${hostPlatform}; refusing downgrade)`,
    };
  }

  const kvmPath = opts.kvmDevicePath ?? '/dev/kvm';
  const exists = opts.existsFn ?? existsSync;
  if (!exists(kvmPath)) {
    return {
      available: false,
      profile: 'firecracker',
      exitCode: MICROVM_UNAVAILABLE_EXIT,
      reason: 'runtime-unavailable',
      ociRuntime: null,
      detail: `Firecracker requires KVM device ${kvmPath}, which is not available on this host`,
    };
  }

  const fcBin = opts.firecrackerBin ?? 'firecracker';
  const fcRes = run(fcBin, ['--version'], execOpts);
  if (fcRes.status !== 0 || fcRes.error) {
    return {
      available: false,
      profile: 'firecracker',
      exitCode: MICROVM_UNAVAILABLE_EXIT,
      reason: 'runtime-unavailable',
      ociRuntime: null,
      detail: `Firecracker binary "${fcBin}" unavailable: ${(fcRes.stderr || fcRes.error?.message || `exit ${fcRes.status}`).trim()}`,
    };
  }

  const jailerBin = opts.jailerBin ?? 'jailer';
  const jailerRes = run(jailerBin, ['--version'], execOpts);
  if (jailerRes.status !== 0 || jailerRes.error) {
    return {
      available: false,
      profile: 'firecracker',
      exitCode: MICROVM_UNAVAILABLE_EXIT,
      reason: 'runtime-unavailable',
      ociRuntime: null,
      detail: `Firecracker jailer binary "${jailerBin}" unavailable: ${(jailerRes.stderr || jailerRes.error?.message || `exit ${jailerRes.status}`).trim()}`,
    };
  }

  return {
    available: true,
    profile: 'firecracker',
    exitCode: 0,
    ociRuntime: null,
    detail: `Firecracker KVM microVM runtime available (${fcRes.stdout.trim() || 'ok'})`,
  };
}

/**
 * Builds a hardened tapless Firecracker VMM configuration:
 * - read-only rootfs
 * - SMT disabled (`smt: false`)
 * - bounded vCPUs (`1..8`) and memory (`128..4096` MiB)
 * - zero network interfaces (`network-interfaces: []`)
 * - vsock host/guest communication (`guest_cid: 3`)
 */
export function buildFirecrackerConfig(opts: FirecrackerConfigOptions): FirecrackerVmmConfig {
  const kernelPath = assertSafeVmmPath(opts.kernelPath, 'kernelPath');
  const rootfsPath = assertSafeVmmPath(opts.rootfsPath, 'rootfsPath');
  const vsockUdsPath = assertSafeVmmPath(opts.vsockUdsPath ?? '/run/arx-firecracker.vsock', 'vsockUdsPath');

  const vcpuCount = opts.vcpuCount ?? 2;
  if (!Number.isInteger(vcpuCount) || vcpuCount < 1 || vcpuCount > 8) {
    throw new Error(`invalid vcpuCount "${vcpuCount}": must be an integer between 1 and 8`);
  }

  const memSizeMib = opts.memSizeMib ?? 512;
  if (!Number.isInteger(memSizeMib) || memSizeMib < 128 || memSizeMib > 4096) {
    throw new Error(`invalid memSizeMib "${memSizeMib}": must be an integer between 128 and 4096`);
  }

  const bootArgs = opts.bootArgs ?? 'console=ttyS0 reboot=k panic=1 pci=off nomodules ro';
  if (CTRL_OR_NUL_RE.test(bootArgs) || bootArgs.length === 0 || bootArgs.length > 512) {
    throw new Error('invalid bootArgs: must be non-empty ASCII without control characters');
  }

  const drives: FirecrackerVmmConfig['drives'] = [
    {
      drive_id: 'rootfs',
      path_on_host: rootfsPath,
      is_root_device: true,
      is_read_only: true,
    },
  ];
  if (opts.workspaceDrivePath !== undefined) {
    const wsPath = assertSafeVmmPath(opts.workspaceDrivePath, 'workspaceDrivePath');
    drives.push({
      drive_id: 'workspace',
      path_on_host: wsPath,
      is_root_device: false,
      is_read_only: false,
    });
  }

  return {
    'boot-source': {
      kernel_image_path: kernelPath,
      boot_args: bootArgs,
    },
    drives,
    'machine-config': {
      vcpu_count: vcpuCount,
      mem_size_mib: memSizeMib,
      smt: false,
    },
    'network-interfaces': [],
    vsock: {
      guest_cid: 3,
      uds_path: vsockUdsPath,
    },
  };
}

/**
 * Builds strict Firecracker `jailer` CLI argv with non-root UID/GID and seccomp level 2.
 * Rejects any jail ID outside `/^[a-z0-9][a-z0-9-]{0,62}$/` and any unsafe path.
 */
export function buildFirecrackerJailerArgs(opts: FirecrackerJailerOptions): string[] {
  if (typeof opts.id !== 'string' || !JAIL_ID_RE.test(opts.id)) {
    throw new Error(`invalid Firecracker jail ID "${String(opts.id)}": must match /^[a-z0-9][a-z0-9-]{0,62}$/`);
  }
  const execFile = assertSafeVmmPath(opts.execFile, 'execFile');
  const configPath = assertSafeVmmPath(opts.configPath, 'configPath');
  const chrootBaseDir = assertSafeVmmPath(opts.chrootBaseDir, 'chrootBaseDir');

  const uid = opts.uid ?? DEFAULT_UID;
  const gid = opts.gid ?? DEFAULT_GID;
  if (!Number.isInteger(uid) || uid < 1000 || uid > 65534) {
    throw new Error(`invalid jailer uid "${uid}": must be a non-root integer 1000..65534`);
  }
  if (!Number.isInteger(gid) || gid < 1000 || gid > 65534) {
    throw new Error(`invalid jailer gid "${gid}": must be a non-root integer 1000..65534`);
  }

  const seccompLevel = opts.seccompLevel ?? 2;
  if (seccompLevel !== 2) {
    throw new Error(`invalid seccompLevel "${String(seccompLevel)}": must be 2`);
  }

  return [
    '--id', opts.id,
    '--exec-file', execFile,
    '--uid', String(uid),
    '--gid', String(gid),
    '--chroot-base-dir', chrootBaseDir,
    '--seccomp-level', '2',
    '--',
    '--config-file', configPath,
  ];
}

/** Builds a pure, hardened execution plan for the selected isolation profile (no I/O). */
export function buildMicroVmPlan(opts: FirecrackerRunOptions, ociRuntimeOverride?: string | null): MicroVmPlan {
  const baseSpec = resolveRuntimeProfile(opts.profile);
  const spec: RuntimeProfileSpec =
    ociRuntimeOverride !== undefined ? { ...baseSpec, ociRuntime: ociRuntimeOverride } : baseSpec;

  if (spec.engine === 'firecracker') {
    if (!opts.kernelPath || !opts.rootfsPath) {
      throw new Error('Firecracker profile requires kernelPath and rootfsPath');
    }
    const firecrackerConfig = buildFirecrackerConfig({
      kernelPath: opts.kernelPath,
      rootfsPath: opts.rootfsPath,
      ...(opts.workspaceDrivePath !== undefined ? { workspaceDrivePath: opts.workspaceDrivePath } : {}),
      ...(opts.vsockUdsPath !== undefined ? { vsockUdsPath: opts.vsockUdsPath } : {}),
      ...(opts.vcpuCount !== undefined ? { vcpuCount: opts.vcpuCount } : {}),
      ...(opts.memSizeMib !== undefined ? { memSizeMib: opts.memSizeMib } : {}),
      ...(opts.bootArgs !== undefined ? { bootArgs: opts.bootArgs } : {}),
    });
    const jailerArgs = buildFirecrackerJailerArgs({
      id: opts.jailId ?? 'arx-microvm-0',
      execFile: opts.firecrackerBin ?? '/usr/bin/firecracker',
      configPath: opts.configPath ?? '/vm/config.json',
      chrootBaseDir: opts.chrootBaseDir ?? '/srv/jailer',
      ...(opts.uid !== undefined ? { uid: opts.uid } : {}),
      ...(opts.gid !== undefined ? { gid: opts.gid } : {}),
      seccompLevel: 2,
    });
    return {
      spec,
      binary: opts.jailerBin ?? 'jailer',
      args: jailerArgs,
      firecrackerConfig,
    };
  }

  const command = opts.command ?? [];
  if (command.length === 0) throw new Error('microVM OCI execution requires a non-empty command');
  const image = opts.image ?? 'node:24-alpine';
  if (!IMAGE_RE.test(image)) throw new Error(`invalid container image "${image}"`);

  const memoryLimit = opts.memoryLimit ?? '1g';
  if (!MEMORY_RE.test(memoryLimit)) throw new Error(`invalid memoryLimit "${memoryLimit}"`);
  const cpuLimit = opts.cpuLimit ?? '1';
  if (!CPU_RE.test(cpuLimit)) throw new Error(`invalid cpuLimit "${cpuLimit}"`);
  const pidsLimit = opts.pidsLimit ?? 64;
  if (!Number.isInteger(pidsLimit) || pidsLimit < 8 || pidsLimit > 1024) {
    throw new Error(`invalid pidsLimit "${pidsLimit}" (must be an integer 8..1024)`);
  }
  const tmpfsSizeMb = opts.tmpfsSizeMb ?? 64;
  if (!Number.isInteger(tmpfsSizeMb) || tmpfsSizeMb < 8 || tmpfsSizeMb > 2048) {
    throw new Error(`invalid tmpfsSizeMb "${tmpfsSizeMb}" (must be an integer 8..2048)`);
  }

  const args = [
    'run', '--rm', '--init',
    '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    `--user=${DEFAULT_UID}:${DEFAULT_GID}`,
    `--pids-limit=${pidsLimit}`,
    `--memory=${memoryLimit}`,
    `--cpus=${cpuLimit}`,
    '--tmpfs', `/tmp:rw,noexec,nosuid,size=${tmpfsSizeMb}m`,
  ];

  if (spec.ociRuntime) {
    args.push(`--runtime=${spec.ociRuntime}`);
  }
  if (opts.workDir) {
    assertSafeVmmPath(opts.workDir, 'workDir');
    args.push('-v', `${path.resolve(opts.workDir)}:/workspace:rw`, '-w', '/workspace');
  }
  for (const [key, value] of Object.entries(opts.env ?? {})) {
    if (SECRET_KEY_RE.test(key)) throw new Error(`refusing to forward secret env var "${key}"`);
    args.push('-e', `${key}=${value}`);
  }
  args.push(image, ...command);

  return {
    spec,
    binary: opts.dockerBin ?? 'docker',
    args,
  };
}

/**
 * Probes the requested isolation profile first; fails closed with exit code `125`
 * (`reason: 'runtime-unavailable'`) immediately without spawning if unavailable.
 */
export function runInMicroVm(opts: FirecrackerRunOptions): MicroVmRunResult {
  const spec = resolveRuntimeProfile(opts.profile);
  const execFn = opts.execFn ?? defaultExec;
  const probe = probeRuntimeProfile(spec.profile, execFn, {
    ...(opts.dockerBin ? { dockerBin: opts.dockerBin } : {}),
    ...(opts.firecrackerBin ? { firecrackerBin: opts.firecrackerBin } : {}),
    ...(opts.jailerBin ? { jailerBin: opts.jailerBin } : {}),
    ...(opts.platform ? { platform: opts.platform } : {}),
    ...(opts.kvmDevicePath ? { kvmDevicePath: opts.kvmDevicePath } : {}),
    ...(opts.existsFn ? { existsFn: opts.existsFn } : {}),
  });

  if (!probe.available) {
    return {
      ok: false,
      profile: spec.profile,
      isolationBackend: spec.isolationBackend,
      exitCode: MICROVM_UNAVAILABLE_EXIT,
      reason: 'runtime-unavailable',
      stdout: '',
      stderr: '',
      detail: probe.detail,
    };
  }

  let plan: MicroVmPlan;
  try {
    plan = buildMicroVmPlan(opts, probe.ociRuntime);
  } catch (err) {
    return {
      ok: false,
      profile: spec.profile,
      isolationBackend: spec.isolationBackend,
      exitCode: 1,
      reason: 'invalid-config',
      stdout: '',
      stderr: '',
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  const res = execFn(plan.binary, plan.args, {
    timeout: opts.timeoutMs ?? DEFAULT_RUN_TIMEOUT_MS,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    maxBuffer: MAX_BUFFER,
  });

  const timedOut = Boolean(res.timedOut) || (res.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT';
  if (timedOut) {
    return {
      ok: false,
      profile: spec.profile,
      isolationBackend: spec.isolationBackend,
      exitCode: 124,
      reason: 'timed-out',
      stdout: res.stdout,
      stderr: res.stderr,
      detail: 'microVM execution timed out',
      plan,
    };
  }

  if (res.error) {
    return {
      ok: false,
      profile: spec.profile,
      isolationBackend: spec.isolationBackend,
      exitCode: res.status ?? 1,
      reason: 'spawn-failed',
      stdout: res.stdout,
      stderr: res.stderr,
      detail: res.error.message,
      plan,
    };
  }

  const exitCode = res.status ?? 1;
  const ok = exitCode === 0;
  return {
    ok,
    profile: spec.profile,
    isolationBackend: spec.isolationBackend,
    exitCode,
    ...(!ok ? { reason: 'non-zero-exit' as const } : {}),
    stdout: res.stdout,
    stderr: res.stderr,
    ...(!ok ? { detail: (res.stderr || res.stdout || `exit ${exitCode}`).trim().slice(0, 400) } : {}),
    plan,
  };
}
