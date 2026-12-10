/**
 * Hardened ephemeral-container repo-check runner (Gate 2 regression check).
 *
 * Runs the target project's check inside a throwaway OCI container with `--network=none`,
 * `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, a non-root
 * `--user=10001:10001`, and explicit pid/memory/cpu/tmpfs limits (optionally under gVisor via
 * `--runtime=runsc`). The container bind-mounts ONLY a materialized throwaway copy of the repo at
 * `/workspace` — never the real `repoRoot` — and never forwards host secrets.
 *
 * Zero external runtime deps: Node built-ins plus the Verifier Kernel result type only.
 * `spawnImpl` is injectable so every path is deterministic and testable offline.
 */
import { spawnSync } from 'node:child_process';
import path from 'node:path';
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
  opts: { timeout: number; encoding: 'utf8'; shell: false; maxBuffer: number },
) => ContainerSpawnResult;

export interface ContainerCheckOptions {
  /** Materialized throwaway repo directory containing overlaid afterFiles. */
  workDir: string;
  /** Exact command argv to execute inside the container (shell: false). */
  command: readonly string[];
  /** Container image to run (default: auto-selected `node:24-alpine` for node/npm/npx, `python:3.12-slim` for python/pytest, else `node:24-alpine`). */
  image?: string;
  /** Optional OCI runtime (e.g. `runsc` for gVisor, `kata` for Kata Containers). Validated against /^[a-z0-9._-]+$/i. */
  runtime?: string;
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
const RUNTIME_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const MEMORY_RE = /^\d+[mMgG]$/;
const CPU_RE = /^\d+(?:\.\d+)?$/;
const SECRET_KEY_RE = /(?:TOKEN|SECRET|KEY|PASSWORD|CREDENTIAL|COOKIE|AUTH)/i;
const MAX_BUFFER = 16 * 1024 * 1024;

const defaultSpawn: ContainerSpawnFn = (bin, args, opts) => {
  const res = spawnSync(bin, [...args], opts);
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
    maxBuffer: MAX_BUFFER,
  });
  return res.status === 0 && !res.error;
}

export function buildHardenedDockerArgs(opts: ContainerCheckOptions): string[] {
  const { command } = opts;
  if (command.length === 0) throw new Error('container command must not be empty');

  const image = opts.image ?? selectDefaultCheckImage(command);
  if (!IMAGE_RE.test(image)) throw new Error(`invalid container image "${image}"`);

  if (opts.runtime !== undefined && !RUNTIME_RE.test(opts.runtime)) {
    throw new Error(`invalid container runtime "${opts.runtime}"`);
  }

  const memoryLimit = opts.memoryLimit ?? '1g';
  if (!MEMORY_RE.test(memoryLimit)) throw new Error(`invalid memoryLimit "${memoryLimit}"`);

  const cpuLimit = opts.cpuLimit ?? '1';
  if (!CPU_RE.test(cpuLimit)) throw new Error(`invalid cpuLimit "${cpuLimit}"`);

  const pidsLimit = opts.pidsLimit ?? 64;
  if (!Number.isInteger(pidsLimit) || pidsLimit < 8 || pidsLimit > 1024) {
    throw new Error(`invalid pidsLimit "${pidsLimit}" (must be an integer 8..1024)`);
  }

  const tmpfsSizeMb = opts.tmpfsSizeMb ?? 64;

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
  if (opts.runtime !== undefined) args.push(`--runtime=${opts.runtime}`);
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
  const args = buildHardenedDockerArgs(opts);
  const res = spawn(opts.dockerBin ?? 'docker', args, {
    timeout: opts.timeoutMs ?? 30_000,
    encoding: 'utf8',
    shell: false,
    maxBuffer: MAX_BUFFER,
  });

  const exitCode = res.status ?? (res.error ? 1 : 0);
  const ok = exitCode === 0;
  const detail = [res.stdout, res.stderr, res.error?.message]
    .filter(Boolean)
    .map((s) => String(s).trim())
    .filter(Boolean)
    .join('\n')
    .slice(0, 400) || undefined;
  return { ok, regressions: ok ? 0 : 1, exitCode, isolationBackend: 'container', ...(detail ? { detail } : {}) };
}
