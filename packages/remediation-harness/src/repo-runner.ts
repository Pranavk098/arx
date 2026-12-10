/**
 * Isolated scratchpad verification runner (Gate 2 regression check).
 *
 * `host-isolated` (default): copies `repoRoot` into a throwaway temp dir (skipping `.git` and
 * `node_modules`, symlinking `node_modules` back read-only when present), overlays ONLY
 * `afterFiles`, runs the target project's check with `shell: false` and a stripped environment,
 * and cleans up in `finally`. `repoRoot` is never written: the copy is strictly one-way.
 *
 * `container`: runs the same check inside a hardened ephemeral container (see container-runner.ts),
 * failing closed when no Docker daemon is reachable. `auto` prefers the container and falls back to
 * `host-isolated`.
 */
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { normalizeRelPath, type RegressionCheckResult } from '@arx-sec/verifier-kernel';
import { isDockerAvailable, runContainerizedRepoCheck, type ContainerSpawnFn, type IsolationMode } from './container-runner.js';

export interface IsolatedRepoCheckInput {
  repoRoot: string;
  afterFiles: Readonly<Record<string, string>>;
  command: string[];
  timeoutMs?: number;
  envAllowlist?: string[];
  /** Default: 'host-isolated' (backwards compat). 'container' fails closed when Docker is unavailable. */
  isolationMode?: IsolationMode;
  containerImage?: string;
  containerRuntime?: string;
  dockerBin?: string;
  spawnImpl?: ContainerSpawnFn;
}

export interface IsolatedRepoCheckResult extends RegressionCheckResult {
  exitCode: number;
  isolationBackend?: 'container' | 'host-isolated';
}

const SKIPPED = new Set(['.git', 'node_modules']);

/** Recursively copies `src` → `dest`, skipping `.git`/`node_modules` and never following symlinks. */
function copyTree(src: string, dest: string): void {
  mkdirSync(dest, { recursive: true });
  for (const name of readdirSync(src)) {
    if (SKIPPED.has(name)) continue;
    const s = path.join(src, name);
    const d = path.join(dest, name);
    const st = lstatSync(s);
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) copyTree(s, d);
    else copyFileSync(s, d);
  }
}

/**
 * A minimal child environment: only OS/runtime essentials plus the caller's explicit allowlist.
 * Host secrets (AWS_*, OPENAI_API_KEY, ANTHROPIC_API_KEY, NPM_TOKEN, ...) are never inherited.
 */
function strippedEnv(allowlist: readonly string[]): Record<string, string> {
  const keep = new Set([
    'PATH', 'SystemRoot', 'ComSpec', 'PATHEXT', 'TEMP', 'TMP', 'TMPDIR',
    'HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH',
    'OS', 'WINDIR', 'NUMBER_OF_PROCESSORS', 'PROCESSOR_ARCHITECTURE', 'PROCESSOR_LEVEL', 'PROCESSOR_REVISION', 'PROCESSOR_IDENTIFIER',
    'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData',
    'LANG', 'LC_ALL', 'LC_CTYPE', 'SHELL',
  ]);
  for (const k of allowlist) keep.add(k);
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined && keep.has(k)) env[k] = v;
  }
  return env;
}

/**
 * Copies `repoRoot` into a fresh throwaway dir and overlays `afterFiles`; cleans up on error.
 * In container mode the host `node_modules` is NOT symlinked: symlinks pointing outside
 * `/workspace` cannot resolve inside the container bind mount, so the copy stays hermetic.
 */
function copyRepoToScratch(input: IsolatedRepoCheckInput, linkNodeModules: boolean): { base: string; dir: string } {
  const base = mkdtempSync(path.join(tmpdir(), 'arx-repo-check-'));
  try {
    const dir = path.join(base, 'repo');
    copyTree(input.repoRoot, dir);

    if (linkNodeModules) {
      // Best-effort read-only link to the host's node_modules (junction on Windows, no admin needed).
      const nm = path.join(input.repoRoot, 'node_modules');
      if (existsSync(nm) && !existsSync(path.join(dir, 'node_modules'))) {
        try {
          symlinkSync(nm, path.join(dir, 'node_modules'), process.platform === 'win32' ? 'junction' : 'dir');
        } catch {
          /* node_modules link is best-effort; the check may still run without it */
        }
      }
    }

    for (const [rel, text] of Object.entries(input.afterFiles)) {
      const full = path.join(dir, ...normalizeRelPath(rel).split('/'));
      if (!full.startsWith(dir + path.sep)) throw new Error(`after-file "${rel}" escapes the isolated copy`);
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, text, 'utf8');
    }
    return { base, dir };
  } catch (e) {
    rmSync(base, { recursive: true, force: true });
    throw e;
  }
}

/** Materializes the throwaway copy and runs the check inside a hardened container. */
function runInContainer(input: IsolatedRepoCheckInput): IsolatedRepoCheckResult {
  const { base, dir } = copyRepoToScratch(input, false);
  try {
    return runContainerizedRepoCheck({
      workDir: dir,
      command: input.command,
      ...(input.containerImage ? { image: input.containerImage } : {}),
      ...(input.containerRuntime ? { runtime: input.containerRuntime } : {}),
      ...(input.dockerBin ? { dockerBin: input.dockerBin } : {}),
      ...(input.timeoutMs ? { timeoutMs: input.timeoutMs } : {}),
      ...(input.spawnImpl ? { spawnImpl: input.spawnImpl } : {}),
    });
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

/** Existing host-isolated behavior, unchanged. */
function runHostIsolated(input: IsolatedRepoCheckInput): IsolatedRepoCheckResult {
  const timeoutMs = input.timeoutMs ?? 30_000;
  const { base, dir } = copyRepoToScratch(input, true);
  try {
    const res = spawnSync(input.command[0]!, input.command.slice(1), {
      cwd: dir,
      env: strippedEnv(input.envAllowlist ?? []),
      shell: false,
      timeout: timeoutMs,
      encoding: 'utf8',
    });

    const exitCode = res.status ?? (res.error || res.signal ? 1 : 0);
    const ok = exitCode === 0;
    const detail = [res.stdout, res.stderr, res.error?.message].filter(Boolean).map((s) => String(s).trim()).filter(Boolean).join('\n').slice(0, 4000) || undefined;
    return { ok, regressions: ok ? 0 : 1, exitCode, isolationBackend: 'host-isolated', ...(detail ? { detail } : {}) };
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

export function runIsolatedRepoCheck(input: IsolatedRepoCheckInput): IsolatedRepoCheckResult {
  const mode = input.isolationMode ?? 'host-isolated';
  if (mode === 'container') {
    if (!isDockerAvailable(input.dockerBin, input.spawnImpl)) {
      return {
        ok: false,
        regressions: 1,
        exitCode: 125,
        isolationBackend: 'container',
        detail: 'container isolation requested but Docker daemon is unavailable (fail-closed)',
      };
    }
    return runInContainer(input);
  }
  if (mode === 'auto' && isDockerAvailable(input.dockerBin, input.spawnImpl)) {
    return runInContainer(input);
  }
  return runHostIsolated(input);
}
