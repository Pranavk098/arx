/** Child-process helper shared by both sandbox backends: bounded wall clock, full stdout/stderr capture, tree kill. */
import { spawn, spawnSync } from 'node:child_process';
import { SandboxError } from './errors.js';

export const IS_WINDOWS = process.platform === 'win32';

export interface ExecOptions {
  cwd?: string;
  /** Extra env for this call only, merged over the session env. */
  env?: Record<string, string>;
  timeoutMs?: number;
}

export interface ExecResult {
  /** `null` when the process was killed by a signal / timeout or failed to spawn. */
  exitCode: number | null;
  timedOut: boolean;
  spawnError: string | null;
  stdout: string;
  stderr: string;
  wallClockMs: number;
}

/** Characters cmd.exe would interpret; refused on Windows where `.cmd` CLIs need `shell: true`. */
export const WINDOWS_SHELL_METACHARS = /["%\r\n^&|<>!`]/;

export const quoteWindowsArg = (a: string): string => (/^[\w\-./:=@\\]+$/.test(a) ? a : `"${a}"`);

export function runProcess(cmd: string, args: readonly string[], opts: { cwd: string; env: Record<string, string>; timeoutMs: number }): Promise<ExecResult> {
  if (IS_WINDOWS) {
    const bad = [cmd, ...args].find((a) => WINDOWS_SHELL_METACHARS.test(a));
    if (bad !== undefined) throw new SandboxError('UNSAFE_ARGUMENT', `argument contains cmd.exe metacharacters: ${JSON.stringify(bad.slice(0, 80))}`);
  }
  return new Promise((resolve) => {
    const started = Date.now();
    const child = IS_WINDOWS
      ? spawn([cmd, ...args].map(quoteWindowsArg).join(' '), { cwd: opts.cwd, env: opts.env, shell: true, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
      : spawn(cmd, [...args], { cwd: opts.cwd, env: opts.env, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let spawnError: string | null = null;
    child.stdout?.setEncoding('utf8').on('data', (d: string) => { stdout += d; });
    child.stderr?.setEncoding('utf8').on('data', (d: string) => { stderr += d; });
    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid === undefined) return;
      if (IS_WINDOWS) spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true });
      else {
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch {
          child.kill('SIGKILL');
        }
      }
    }, opts.timeoutMs);
    child.on('error', (e) => { spawnError = e.message; });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ exitCode: timedOut ? null : code, timedOut, spawnError, stdout, stderr, wallClockMs: Date.now() - started });
    });
  });
}
