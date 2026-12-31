/**
 * Injectable CLI I/O + the frozen exit-code contract (SYSTEM-BUILD-ARCHITECTURE §2).
 *
 * `runCli(argv, io)` is pure: every byte goes through the injected streams and every
 * path resolves against `io.cwd`, so Vitest drives each subcommand in-process with
 * zero global state, and `node dist/bin.js` wires the same runner to the real process.
 */
import { createInterface } from 'node:readline/promises';
import type { TurnExecutor } from '@arx-sec/eval-engine';
import type { FetchLike } from '@arx-sec/remediation-harness';
import type { FetchImpl, ResolveHost } from './fetch-vendor.js';

/** Frozen CLI exit codes: 0 pass · 1 runtime/usage · 2 L1/I-9 · 3 escape · 4 regression · 5 hardening/attest · 10 insufficient evidence. */
export type ExitCode = 0 | 1 | 2 | 3 | 4 | 5 | 10;

export interface CliIo {
  stdout: { write(s: string): void };
  stderr: { write(s: string): void };
  cwd: string;
  env?: NodeJS.ProcessEnv;
  /** Injectable turn executor for offline `eval` tests (library API); real harness wiring is built otherwise. */
  runTurn?: TurnExecutor;
  /** Injectable `fetch` for `harden --fetch-urls` (defaults to `globalThis.fetch`). */
  fetch?: FetchImpl;
  /** Injectable DNS resolver for the `--fetch-urls` SSRF guard (defaults to `dns.lookup`). */
  resolveHost?: ResolveHost;
  /** Injectable `fetch` for `fix --live` LLM protocol calls (defaults to `globalThis.fetch`). */
  llmFetch?: FetchLike;
  /** Injectable `fetch` for `fix --open-pr` GitHub REST calls (defaults to `globalThis.fetch`). */
  githubFetch?: FetchLike;
  /** Whether both stdin and stdout are interactive terminals (test I/O stays non-interactive). */
  interactive?: boolean;
  /** Prompt for one answer; returns `null` on EOF / abort. Defaults to a readline prompt. */
  prompt?: (question: string) => Promise<string | null>;
}

export function defaultIo(): CliIo {
  return {
    stdout: process.stdout,
    stderr: process.stderr,
    cwd: process.cwd(),
    env: process.env,
    interactive: Boolean(process.stdin?.isTTY && process.stdout?.isTTY),
    prompt: (question) => promptStdin(question),
  };
}

async function promptStdin(question: string): Promise<string | null> {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    return await rl.question(question);
  } catch {
    return null;
  } finally {
    rl.close();
  }
}
