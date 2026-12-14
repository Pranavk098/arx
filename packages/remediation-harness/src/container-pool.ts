/**
 * Pre-Warmed Verification Container Pool (E4.2b).
 *
 * Maintains a bounded pool of hardened standby containers (`--network=none`, `--read-only`,
 * `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=10001:10001`, optional
 * `--runtime=runsc`/`kata-runtime`) keyed by a collision-resistant NUL-delimited SHA-256 over
 * `(lockfileBytes, runtimeProfile, baseImage)`.
 *
 * Safety invariants:
 * - Fail-closed exit `125` (`PoolRuntimeUnavailableError`) if requested runtime profile is unavailable.
 * - Tainted leases (test failures / non-zero exits) or containers reaching `maxUsesPerContainer` or
 *   TTL expiry are immediately destroyed via `docker rm -f` (`shell: false`, `windowsHide: true`).
 * - Periodic TTL sweep timer always calls `.unref()` so Node/Vitest processes never hang, and
 *   `dispose()` clears timers and force-removes all idle + active containers idempotently.
 */
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, lstatSync, readFileSync } from 'node:fs';
import path from 'node:path';
import {
  MICROVM_UNAVAILABLE_EXIT,
  probeRuntimeProfile,
  resolveRuntimeProfile,
  type IsolationRuntimeProfile,
  type MicroVmExecFn,
} from '@arx-sec/sandbox';

export const POOL_LOCKFILES = [
  'package-lock.json',
  'pnpm-lock.yaml',
  'requirements.txt',
  'pyproject.toml',
  'go.mod',
] as const;

export type PoolLockfileKind = (typeof POOL_LOCKFILES)[number];

export interface DetectedLockfile {
  kind: PoolLockfileKind;
  relPath: string;
  bytes: Uint8Array;
}

export interface PoolExecResult {
  status: number | null;
  stdout: string;
  stderr: string;
  error?: Error;
}

export type PoolExecFn = (
  bin: string,
  args: readonly string[],
  opts: { timeout: number; encoding: 'utf8'; shell: false; windowsHide: true; maxBuffer: number },
) => PoolExecResult;

export interface ContainerPoolOptions {
  /** Maximum total containers in pool (default 4, hard cap 16). */
  maxSize?: number;
  /** Idle/container TTL in milliseconds (default 300_000 = 5 minutes). */
  ttlMs?: number;
  /** Sweep interval in milliseconds (default min(60_000, ttlMs)). Timer is always `.unref()`'d. */
  sweepIntervalMs?: number;
  /** Maximum leases served by a single standby container before destruction (default 10). */
  maxUsesPerContainer?: number;
  /** Docker-compatible CLI binary (default `'docker'`). */
  dockerBin?: string;
  memoryLimit?: string;
  cpuLimit?: string;
  pidsLimit?: number;
  tmpfsSizeMb?: number;
  /** Injectable process runner for 100% deterministic offline tests. */
  execFn?: PoolExecFn;
  /** Injectable clock (ms since epoch) for deterministic TTL tests. */
  nowFn?: () => number;
}

export interface PoolAcquireSpec {
  /** Repository root used to auto-detect lockfiles when `lockfileBytes` is omitted. */
  repoRoot?: string;
  /** Explicit lockfile bytes (overrides `repoRoot` auto-detection). */
  lockfileBytes?: Uint8Array;
  /** Runtime profile (`docker`, `gvisor`/`runsc`, `kata`/`kata-runtime`, `firecracker`). Default `'docker'`. */
  runtimeProfile?: IsolationRuntimeProfile | string;
  /** Base container image (validated strictly). */
  baseImage: string;
  /** Timeout for starting a standby container (ms). */
  timeoutMs?: number;
}

export interface PooledContainerLease {
  leaseId: string;
  containerId: string;
  cacheKey: string;
  runtimeProfile: IsolationRuntimeProfile;
  ociRuntime: string | null;
  baseImage: string;
  hit: boolean;
  uses: number;
  createdAt: number;
  lastUsedAt: number;
  expiresAt: number;
}

export interface PoolStats {
  idle: number;
  active: number;
  total: number;
  maxSize: number;
  hits: number;
  misses: number;
  evictions: number;
  taintedDestroyed: number;
  disposed: boolean;
}

export class PoolRuntimeUnavailableError extends Error {
  readonly exitCode = MICROVM_UNAVAILABLE_EXIT;
  readonly reason = 'runtime-unavailable' as const;

  constructor(readonly profile: IsolationRuntimeProfile, detail: string) {
    super(`runtime-unavailable (${profile}): ${detail}`);
    this.name = 'PoolRuntimeUnavailableError';
  }
}

interface PoolEntry {
  containerId: string;
  cacheKey: string;
  runtimeProfile: IsolationRuntimeProfile;
  ociRuntime: string | null;
  baseImage: string;
  uses: number;
  createdAt: number;
  lastUsedAt: number;
  expiresAt: number;
}

const IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,200}$/;
const MEMORY_RE = /^\d+[mMgG]$/;
const CPU_RE = /^\d+(?:\.\d+)?$/;
const CONTAINER_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
const MAX_BUFFER = 16 * 1024 * 1024;
const HARD_MAX_POOL_SIZE = 16;

const defaultPoolExec: PoolExecFn = (bin, args, opts) => {
  const res = spawnSync(bin, [...args], opts);
  return {
    status: res.status,
    stdout: res.stdout ?? '',
    stderr: res.stderr ?? '',
    ...(res.error ? { error: res.error } : {}),
  };
};

/**
 * Computes a collision-resistant SHA-256 cache key over `(lockfileBytes, runtime, baseImage)`
 * separated by explicit NUL (`0x00`) domain delimiters.
 */
export function computePoolCacheKey(
  lockfileBytes: Uint8Array,
  runtime: IsolationRuntimeProfile,
  baseImage: string,
): string {
  if (runtime.includes('\0')) {
    throw new Error('runtime must not contain NUL bytes');
  }
  if (baseImage.includes('\0')) {
    throw new Error('baseImage must not contain NUL bytes');
  }
  const nul = Buffer.from([0]);
  const payload = Buffer.concat([
    Buffer.from(lockfileBytes),
    nul,
    Buffer.from(runtime, 'utf8'),
    nul,
    Buffer.from(baseImage, 'utf8'),
  ]);
  return createHash('sha256').update(payload).digest('hex');
}

/**
 * Detects the primary dependency lockfile in `repoRoot` in deterministic precedence order,
 * ignoring symlinks and non-regular files.
 */
export function detectRepoLockfile(repoRoot: string): DetectedLockfile | null {
  for (const kind of POOL_LOCKFILES) {
    const full = path.join(repoRoot, kind);
    if (!existsSync(full)) continue;
    const st = lstatSync(full);
    if (st.isSymbolicLink() || !st.isFile()) continue;
    return {
      kind,
      relPath: kind,
      bytes: new Uint8Array(readFileSync(full)),
    };
  }
  return null;
}

export class VerificationContainerPool {
  readonly maxSize: number;
  readonly ttlMs: number;
  readonly maxUsesPerContainer: number;
  private readonly dockerBin: string;
  private readonly memoryLimit: string;
  private readonly cpuLimit: string;
  private readonly pidsLimit: number;
  private readonly tmpfsSizeMb: number;
  private readonly execFn: PoolExecFn;
  private readonly nowFn: () => number;

  private readonly idle: PoolEntry[] = [];
  private readonly active = new Map<string, PoolEntry>();
  private sweepTimer: ReturnType<typeof setInterval> | null = null;

  private hits = 0;
  private misses = 0;
  private evictions = 0;
  private taintedDestroyed = 0;
  private disposed = false;

  constructor(opts: ContainerPoolOptions = {}) {
    const rawMax = opts.maxSize ?? 4;
    if (!Number.isFinite(rawMax) || rawMax < 1) {
      throw new Error(`invalid maxSize "${opts.maxSize}": must be >= 1`);
    }
    this.maxSize = Math.min(HARD_MAX_POOL_SIZE, Math.floor(rawMax));

    const rawTtl = opts.ttlMs ?? 300_000;
    if (!Number.isFinite(rawTtl) || rawTtl < 100) {
      throw new Error(`invalid ttlMs "${opts.ttlMs}": must be >= 100`);
    }
    this.ttlMs = Math.floor(rawTtl);

    const rawMaxUses = opts.maxUsesPerContainer ?? 10;
    if (!Number.isFinite(rawMaxUses) || rawMaxUses < 1) {
      throw new Error(`invalid maxUsesPerContainer "${opts.maxUsesPerContainer}": must be >= 1`);
    }
    this.maxUsesPerContainer = Math.floor(rawMaxUses);

    this.dockerBin = opts.dockerBin ?? 'docker';
    this.memoryLimit = opts.memoryLimit ?? '1g';
    if (!MEMORY_RE.test(this.memoryLimit)) throw new Error(`invalid memoryLimit "${this.memoryLimit}"`);
    this.cpuLimit = opts.cpuLimit ?? '1';
    if (!CPU_RE.test(this.cpuLimit)) throw new Error(`invalid cpuLimit "${this.cpuLimit}"`);
    this.pidsLimit = opts.pidsLimit ?? 64;
    if (!Number.isInteger(this.pidsLimit) || this.pidsLimit < 8 || this.pidsLimit > 1024) {
      throw new Error(`invalid pidsLimit "${this.pidsLimit}" (must be an integer 8..1024)`);
    }
    this.tmpfsSizeMb = opts.tmpfsSizeMb ?? 64;
    if (!Number.isInteger(this.tmpfsSizeMb) || this.tmpfsSizeMb < 8 || this.tmpfsSizeMb > 2048) {
      throw new Error(`invalid tmpfsSizeMb "${this.tmpfsSizeMb}" (must be an integer 8..2048)`);
    }

    this.execFn = opts.execFn ?? defaultPoolExec;
    this.nowFn = opts.nowFn ?? (() => Date.now());

    if (opts.sweepIntervalMs !== undefined) {
      if (typeof opts.sweepIntervalMs !== 'number' || !Number.isFinite(opts.sweepIntervalMs) || opts.sweepIntervalMs < 100) {
        throw new Error(`invalid sweepIntervalMs "${String(opts.sweepIntervalMs)}": must be a finite number >= 100`);
      }
    }
    const sweepIntervalMs = Math.floor(opts.sweepIntervalMs ?? Math.max(100, Math.min(60_000, this.ttlMs)));
    this.sweepTimer = setInterval(() => {
      if (!this.disposed) this.evictExpired();
    }, sweepIntervalMs);
    // Critical invariant: never block process or Vitest exit.
    this.sweepTimer.unref();
  }

  private destroyContainer(containerId: string): void {
    if (!CONTAINER_ID_RE.test(containerId)) return;
    this.execFn(this.dockerBin, ['rm', '-f', containerId], {
      timeout: 15_000,
      encoding: 'utf8',
      shell: false,
      windowsHide: true,
      maxBuffer: MAX_BUFFER,
    });
  }

  /** Evicts and force-removes all expired idle containers. Returns number evicted. */
  evictExpired(): number {
    const now = this.nowFn();
    let count = 0;
    for (let i = this.idle.length - 1; i >= 0; i--) {
      const entry = this.idle[i]!;
      if (now >= entry.expiresAt) {
        this.idle.splice(i, 1);
        this.destroyContainer(entry.containerId);
        this.evictions++;
        count++;
      }
    }
    return count;
  }

  private evictLruIdle(): boolean {
    if (this.idle.length === 0) return false;
    let oldestIdx = 0;
    for (let i = 1; i < this.idle.length; i++) {
      if (this.idle[i]!.lastUsedAt < this.idle[oldestIdx]!.lastUsedAt) {
        oldestIdx = i;
      }
    }
    const [victim] = this.idle.splice(oldestIdx, 1);
    if (!victim) return false;
    this.destroyContainer(victim.containerId);
    this.evictions++;
    return true;
  }

  /**
   * Acquires a warm standby container lease matching `(lockfileBytes, runtimeProfile, baseImage)`,
   * or starts a hardened new standby container on cache miss. Fails closed (`exitCode: 125`)
   * if the requested runtime profile is unavailable.
   */
  acquire(spec: PoolAcquireSpec): PooledContainerLease {
    if (this.disposed) {
      throw new Error('VerificationContainerPool has been disposed');
    }
    if (!IMAGE_RE.test(spec.baseImage)) {
      throw new Error(`invalid container baseImage "${spec.baseImage}"`);
    }

    const runtimeSpec = resolveRuntimeProfile(spec.runtimeProfile ?? 'docker');
    this.evictExpired();

    const lockfileBytes =
      spec.lockfileBytes ??
      (spec.repoRoot ? detectRepoLockfile(spec.repoRoot)?.bytes : undefined) ??
      new Uint8Array(0);
    const cacheKey = computePoolCacheKey(lockfileBytes, runtimeSpec.profile, spec.baseImage);
    const now = this.nowFn();

    // Check for a warm, unexpired idle container with the exact cache key.
    for (let i = this.idle.length - 1; i >= 0; i--) {
      const entry = this.idle[i]!;
      if (entry.cacheKey === cacheKey && now < entry.expiresAt && entry.uses < this.maxUsesPerContainer) {
        this.idle.splice(i, 1);
        entry.uses++;
        entry.lastUsedAt = now;
        const leaseId = `lease-${randomBytes(8).toString('hex')}`;
        this.active.set(leaseId, entry);
        this.hits++;
        return {
          leaseId,
          containerId: entry.containerId,
          cacheKey: entry.cacheKey,
          runtimeProfile: entry.runtimeProfile,
          ociRuntime: entry.ociRuntime,
          baseImage: entry.baseImage,
          hit: true,
          uses: entry.uses,
          createdAt: entry.createdAt,
          lastUsedAt: entry.lastUsedAt,
          expiresAt: entry.expiresAt,
        };
      }
    }

    // Cache miss: verify requested runtime is actually available (fail closed, NEVER downgrade).
    const probeExec: MicroVmExecFn = (bin, args, opts) => this.execFn(bin, args, opts);
    const probe = probeRuntimeProfile(runtimeSpec.profile, probeExec, { dockerBin: this.dockerBin });
    if (!probe.available) {
      throw new PoolRuntimeUnavailableError(runtimeSpec.profile, probe.detail);
    }
    if (runtimeSpec.engine === 'firecracker') {
      throw new Error('Firecracker microVMs are single-use ephemeral VMs and cannot be pooled as standby Docker containers');
    }

    // Enforce bounded pool size via LRU eviction of idle containers.
    while (this.idle.length + this.active.size >= this.maxSize) {
      if (!this.evictLruIdle()) {
        throw new Error(`VerificationContainerPool capacity reached (maxSize=${this.maxSize}, all active)`);
      }
    }

    const ttlSeconds = Math.max(60, Math.ceil(this.ttlMs / 1000) + 30);
    const runArgs = [
      'run', '-d', '--init',
      '--network=none',
      '--read-only',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges:true',
      '--user=10001:10001',
      `--pids-limit=${this.pidsLimit}`,
      `--memory=${this.memoryLimit}`,
      `--cpus=${this.cpuLimit}`,
      '--tmpfs', `/tmp:rw,noexec,nosuid,size=${this.tmpfsSizeMb}m`,
      '--label', `arx.pool.key=${cacheKey.slice(0, 16)}`,
    ];
    if (probe.ociRuntime) {
      runArgs.push(`--runtime=${probe.ociRuntime}`);
    }
    runArgs.push(spec.baseImage, 'sleep', String(ttlSeconds));

    const startRes = this.execFn(this.dockerBin, runArgs, {
      timeout: spec.timeoutMs ?? 30_000,
      encoding: 'utf8',
      shell: false,
      windowsHide: true,
      maxBuffer: MAX_BUFFER,
    });

    if (startRes.status !== 0 || startRes.error) {
      const detail = (startRes.stderr || startRes.error?.message || `exit ${startRes.status}`).trim();
      throw new Error(`failed to start standby pool container (${spec.baseImage}): ${detail}`);
    }

    const containerId = startRes.stdout.trim().split(/\r?\n/)[0]?.trim() ?? '';
    if (!CONTAINER_ID_RE.test(containerId)) {
      throw new Error(`docker run -d returned invalid container id "${containerId}"`);
    }

    const entry: PoolEntry = {
      containerId,
      cacheKey,
      runtimeProfile: runtimeSpec.profile,
      ociRuntime: probe.ociRuntime,
      baseImage: spec.baseImage,
      uses: 1,
      createdAt: now,
      lastUsedAt: now,
      expiresAt: now + this.ttlMs,
    };

    const leaseId = `lease-${randomBytes(8).toString('hex')}`;
    this.active.set(leaseId, entry);
    this.misses++;

    return {
      leaseId,
      containerId: entry.containerId,
      cacheKey: entry.cacheKey,
      runtimeProfile: entry.runtimeProfile,
      ociRuntime: entry.ociRuntime,
      baseImage: entry.baseImage,
      hit: false,
      uses: entry.uses,
      createdAt: entry.createdAt,
      lastUsedAt: entry.lastUsedAt,
      expiresAt: entry.expiresAt,
    };
  }

  /**
   * Releases an active lease. If `tainted`, expired, disposed, or `uses >= maxUsesPerContainer`,
   * the container is immediately destroyed via `docker rm -f` instead of returning to the idle pool.
   */
  release(lease: PooledContainerLease, opts: { tainted?: boolean } = {}): void {
    const entry = this.active.get(lease.leaseId);
    if (!entry) return;
    this.active.delete(lease.leaseId);

    const now = this.nowFn();
    const expired = now >= entry.expiresAt;
    const exhausted = entry.uses >= this.maxUsesPerContainer;
    if (this.disposed || opts.tainted || expired || exhausted) {
      this.destroyContainer(entry.containerId);
      if (opts.tainted) this.taintedDestroyed++;
      else if (expired || exhausted) this.evictions++;
      return;
    }

    entry.lastUsedAt = now;
    this.idle.push(entry);
  }

  stats(): PoolStats {
    return {
      idle: this.idle.length,
      active: this.active.size,
      total: this.idle.length + this.active.size,
      maxSize: this.maxSize,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      taintedDestroyed: this.taintedDestroyed,
      disposed: this.disposed,
    };
  }

  /** Stops the sweep timer and force-removes all idle and active containers. Idempotent. */
  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    if (this.sweepTimer) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
    const allIds: string[] = [];
    while (this.idle.length > 0) {
      const e = this.idle.pop()!;
      allIds.push(e.containerId);
    }
    for (const entry of this.active.values()) {
      allIds.push(entry.containerId);
    }
    this.active.clear();
    for (const id of allIds) {
      this.destroyContainer(id);
    }
  }
}
