/**
 * Hardened ephemeral-container repo-check runner (Gate 2 regression check).
 *
 * Runs the target project's check inside a throwaway OCI container with `--network=none`,
 * `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, a non-root
 * `--user=10001:10001`, and explicit pid/memory/cpu/tmpfs limits (optionally under gVisor via
 * `--runtime=runsc`, Kata via `--runtime=kata-runtime`, or a pre-warmed `VerificationContainerPool`).
 * The container bind-mounts ONLY a materialized throwaway copy of the repo at `/workspace` — never
 * the real `repoRoot` — and never forwards host secrets.
 *
 * When a high-isolation `runtimeProfile` (`gvisor` | `kata` | `firecracker` | `docker`) is
 * requested, availability is probed fail-closed via `@arx-sec/sandbox`; unavailable runtimes exit
 * `125` (`runtime-unavailable`) and NEVER downgrade to `runc` or bare host execution.
 *
 * Zero external runtime deps: Node built-ins plus workspace packages only.
 * `spawnImpl` is injectable so every path is deterministic and testable offline.
 */
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import {
  MICROVM_UNAVAILABLE_EXIT,
  probeRuntimeProfile,
  resolveRuntimeProfile,
  type IsolationRuntimeProfile,
  type MicroVmExecFn,
} from '@arx-sec/sandbox';
import { PoolRuntimeUnavailableError, type VerificationContainerPool } from './container-pool.js';
import type { IsolatedRepoCheckResult } from './repo-runner.js';

export type IsolationMode = 'container' | 'host-isolated' | 'auto';

export interface ContainerSpawnResult {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: Error;
}

export type ContainerSpawnFn = (
  bin: string,
  args: readonly string[],
  opts: { timeout: number; encoding: 'utf8'; shell: false; maxBuffer: number; windowsHide?: boolean },
) => ContainerSpawnResult;

export interface ContainerCheckOptions {
  /** Materialized throwaway repo directory containing overlaid afterFiles. */
  workDir: string;
  /** Exact command argv to execute inside the container (shell: false). */
  command: readonly string[];
  /** Container image to run (default: auto-selected `node:24-alpine` for node/npm/npx, `python:3.12-slim` for python/pytest, else `node:24-alpine`). */
  image?: string;
  /** Optional OCI runtime (e.g. `runsc` for gVisor, `kata-runtime` for Kata Containers). Validated against /^[a-z0-9._-]+$/i. */
  runtime?: string;
  /** Optional high-isolation runtime profile (`docker` | `gvisor` | `kata` | `firecracker`). Fails closed exit 125 if unavailable. */
  runtimeProfile?: IsolationRuntimeProfile;
  /** Optional pre-warmed container pool for amortized standby container reuse. */
  pool?: VerificationContainerPool;
  /** Optional repoRoot used for pool lockfile key detection. */
  repoRoot?: string;
  /** Optional explicit lockfile bytes for pool cache keying. */
  lockfileBytes?: Uint8Array;
  /** Docker-compatible CLI binary (default: `'docker'`). */
  dockerBin?: string;
  timeoutMs?: number;
  memoryLimit?: string; // default '1g'
  cpuLimit?: string; // default '1'
  pidsLimit?: number; // default 64
  tmpfsSizeMb?: number; // default 64
  /** Explicit non-secret env vars forwarded into container via `-e KEY=VALUE`. Never forwards host secrets! */
  env?: Readonly<Record<string, string>>;
  /** Injectable spawn for 100% offline deterministic unit tests. */
  spawnImpl?: ContainerSpawnFn;
}

const IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,200}$/;
const RUNTIME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const MEMORY_RE = /^\d+[mMgG]$/;
const CPU_RE = /^\d+(?:\.\d+)?$/;
const SECRET_KEY_RE = /(?:TOKEN|SECRET|KEY|PASSWORD|CREDENTIAL|COOKIE|AUTH)/i;
const MAX_BUFFER = 16 * 1024 * 1024;

const defaultSpawn: ContainerSpawnFn = (bin, args, opts) => {
  const res = spawnSync(bin, [...args], { ...opts, windowsHide: true });
  return {
    status: res.status,
    stdout: res.stdout,
    stderr: res.stderr,
    ...(res.error ? { error: res.error } : {}),
  };
};

export function selectDefaultCheckImage(command: readonly string[]): string {
  return /^(?:python|python3|pytest|uv)$/i.test(command[0] ?? '') ? 'python:3.12-slim' : 'node:24-alpine';
}

export function isDockerAvailable(dockerBin?: string, spawnImpl?: ContainerSpawnFn): boolean {
  const spawn = spawnImpl ?? defaultSpawn;
  const res = spawn(dockerBin ?? 'docker', ['info', '--format', '{{.ServerVersion}}'], {
    timeout: 3000,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    maxBuffer: MAX_BUFFER,
  });
  return res.status === 0 && !res.error;
}

function resolveValidatedOciRuntime(opts: Pick<ContainerCheckOptions, 'runtime' | 'runtimeProfile'>): string | undefined {
  if (opts.runtime !== undefined) {
    if (!RUNTIME_RE.test(opts.runtime)) {
      throw new Error(`invalid container runtime "${opts.runtime}"`);
    }
  }
  if (opts.runtimeProfile !== undefined) {
    const profileSpec = resolveRuntimeProfile(opts.runtimeProfile);
    if (opts.runtime !== undefined) {
      const runtimeSpec = resolveRuntimeProfile(opts.runtime);
      if (runtimeSpec.profile !== profileSpec.profile) {
        throw new Error(
          `conflicting container runtime "${opts.runtime}" (${runtimeSpec.profile}) and runtimeProfile "${opts.runtimeProfile}" (${profileSpec.profile})`,
        );
      }
      return opts.runtime;
    }
    return profileSpec.ociRuntime ?? undefined;
  }
  return opts.runtime;
}

export function buildHardenedDockerArgs(opts: ContainerCheckOptions): string[] {
  const { command } = opts;
  if (command.length === 0) throw new Error('container command must not be empty');

  const image = opts.image ?? selectDefaultCheckImage(command);
  if (!IMAGE_RE.test(image)) throw new Error(`invalid container image "${image}"`);

  const effectiveRuntime = resolveValidatedOciRuntime(opts);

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
    throw new Error(`invalid tmpfsSizeMb "${String(tmpfsSizeMb)}" (must be an integer 8..2048)`);
  }

  const args = [
    'run', '--rm', '--init',
    '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true',
    '--user=10001:10001',
    `--pids-limit=${pidsLimit}`,
    `--memory=${memoryLimit}`,
    `--cpus=${cpuLimit}`,
    '--tmpfs', `/tmp:rw,noexec,nosuid,size=${tmpfsSizeMb}m`,
  ];
  if (effectiveRuntime !== undefined) args.push(`--runtime=${effectiveRuntime}`);
  // Mount ONLY the throwaway temp copy — never the real repoRoot — at /workspace.
  args.push('-v', `${path.resolve(opts.workDir)}:/workspace:rw`, '-w', '/workspace');
  for (const [key, value] of Object.entries(opts.env ?? {})) {
    if (SECRET_KEY_RE.test(key)) throw new Error(`refusing to forward secret env var "${key}"`);
    args.push('-e', `${key}=${value}`);
  }
  args.push(image, ...command);
  return args;
}

export function runContainerizedRepoCheck(opts: ContainerCheckOptions): IsolatedRepoCheckResult {
  const spawn = opts.spawnImpl ?? defaultSpawn;
  const dockerBin = opts.dockerBin ?? 'docker';
  const timeout = opts.timeoutMs ?? 30_000;

  // Validate image, command, and runtime/runtimeProfile strictly before probing or spawning.
  if (opts.command.length === 0) throw new Error('container command must not be empty');
  const image = opts.image ?? selectDefaultCheckImage(opts.command);
  if (!IMAGE_RE.test(image)) throw new Error(`invalid container image "${image}"`);
  resolveValidatedOciRuntime(opts);

  let probedOciRuntime: string | undefined;
  if (opts.runtimeProfile !== undefined) {
    const profileSpec = resolveRuntimeProfile(opts.runtimeProfile);
    const probeExec: MicroVmExecFn = (bin, args, execOpts) => spawn(bin, args, execOpts);
    const probe = probeRuntimeProfile(profileSpec.profile, probeExec, { dockerBin });
    if (!probe.available) {
      return {
        ok: false,
        regressions: 1,
        exitCode: MICROVM_UNAVAILABLE_EXIT,
        isolationBackend: 'container',
        detail: `runtime-unavailable: ${probe.detail}`,
      };
    }
    if (profileSpec.profile === 'firecracker') {
      return {
        ok: false,
        regressions: 1,
        exitCode: MICROVM_UNAVAILABLE_EXIT,
        isolationBackend: 'container',
        detail: 'runtime-unavailable: direct Firecracker microVM execution requires kernelPath/rootfsPath via runInMicroVm',
      };
    }
    probedOciRuntime = probe.ociRuntime ?? undefined;
  }

  // Optional pre-warmed container pool execution path.
  if (opts.pool) {
    let lease;
    try {
      lease = opts.pool.acquire({
        baseImage: image,
        runtimeProfile: opts.runtimeProfile ?? (opts.runtime ? resolveRuntimeProfile(opts.runtime).profile : 'docker'),
        ...(opts.repoRoot ? { repoRoot: opts.repoRoot } : {}),
        ...(opts.lockfileBytes ? { lockfileBytes: opts.lockfileBytes } : {}),
        timeoutMs: timeout,
      });
    } catch (err) {
      if (err instanceof PoolRuntimeUnavailableError) {
        return {
          ok: false,
          regressions: 1,
          exitCode: MICROVM_UNAVAILABLE_EXIT,
          isolationBackend: 'container',
          detail: err.message,
        };
      }
      throw err;
    }

    let ok = false;
    try {
      const execArgs = ['exec', '-w', '/tmp'];
      for (const [key, value] of Object.entries(opts.env ?? {})) {
        if (SECRET_KEY_RE.test(key)) throw new Error(`refusing to forward secret env var "${key}"`);
        execArgs.push('-e', `${key}=${value}`);
      }
      execArgs.push(lease.containerId, ...opts.command);
      const res = spawn(dockerBin, execArgs, {
        timeout,
        encoding: 'utf8',
        shell: false,
        windowsHide: true,
        maxBuffer: MAX_BUFFER,
      });
      const exitCode = res.status ?? (res.error ? 1 : 0);
      ok = exitCode === 0;
      const detail =
        [res.stdout, res.stderr, res.error?.message]
          .filter(Boolean)
          .map((s) => String(s).trim())
          .filter(Boolean)
          .join('\n')
          .slice(0, 400) || undefined;
      return { ok, regressions: ok ? 0 : 1, exitCode, isolationBackend: 'container', ...(detail ? { detail } : {}) };
    } finally {
      opts.pool.release(lease, { tainted: !ok });
    }
  }

  const effectiveOpts: ContainerCheckOptions =
    probedOciRuntime !== undefined && opts.runtime === undefined
      ? { ...opts, runtime: probedOciRuntime }
      : opts;
  const args = buildHardenedDockerArgs(effectiveOpts);
  const res = spawn(dockerBin, args, {
    timeout,
    encoding: 'utf8',
    shell: false,
    windowsHide: true,
    maxBuffer: MAX_BUFFER,
  });

  const exitCode = res.status ?? (res.error ? 1 : 0);
  const ok = exitCode === 0;
  const detail =
    [res.stdout, res.stderr, res.error?.message]
      .filter(Boolean)
      .map((s) => String(s).trim())
      .filter(Boolean)
      .join('\n')
      .slice(0, 400) || undefined;
  return { ok, regressions: ok ? 0 : 1, exitCode, isolationBackend: 'container', ...(detail ? { detail } : {}) };
}
