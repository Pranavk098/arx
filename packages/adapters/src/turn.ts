/** Shared one-turn skeleton: side-channel inspections → harness turn → trace, loadout, isolation, validity. */
import type { SandboxSession } from '@skillforge/sandbox';
import { resolveHomeFileEnv } from './common.js';
import type { HarnessAdapter, TurnRequest, TurnResult } from './types.js';
import { computeTrialValidity } from './validity.js';

/** How to launch the harness binary (overridable so tests can drive a recorded-trace fake offline). */
export interface HarnessExecutable {
  cmd: string;
  prefixArgs?: readonly string[];
}

export interface TurnPlan {
  args: string[];
  /** Read-only loadout inspections run in the same session before the turn, keyed by report name. */
  inspections?: { key: string; args: string[] }[];
  /** Harness-specific hardening env (anti-autoupdate, no non-essential traffic). */
  hardeningEnv: Record<string, string>;
}

export async function runTurn(
  adapter: HarnessAdapter,
  session: SandboxSession,
  req: TurnRequest,
  exe: HarnessExecutable,
  plan: TurnPlan,
): Promise<TurnResult> {
  const env = { ...req.plan.env, ...resolveHomeFileEnv(session, req.plan), ...plan.hardeningEnv };
  const prefix = [...(exe.prefixArgs ?? [])];
  const inspections: Record<string, { exitCode: number | null; stdout: string }> = {};
  for (const i of plan.inspections ?? []) {
    const r = await session.exec(exe.cmd, [...prefix, ...i.args], { env, timeoutMs: 60_000 });
    inspections[i.key] = { exitCode: r.exitCode, stdout: r.stdout };
  }
  const args = [...prefix, ...plan.args];
  const turn = await session.exec(exe.cmd, args, { env, timeoutMs: req.timeoutMs ?? 300_000 });
  const trace = adapter.parseTrace(turn.stdout);
  const loadout = adapter.verifyCleanLoadout({
    stdout: turn.stdout,
    homeDir: session.paths.home,
    guestHome: session.guestPaths.home,
    installedSkills: req.installedSkills ?? [],
    inspections,
  });
  const isolation = session.inspect({ stdout: turn.stdout, stderr: turn.stderr });
  const validity = computeTrialValidity({
    exitCode: turn.exitCode,
    timedOut: turn.timedOut,
    spawnError: turn.spawnError,
    ambientSkillsLoaded: loadout.ambientSkillsLoaded,
    ambientPluginsLoaded: loadout.ambientPluginsLoaded,
  });
  return {
    harness: adapter.id,
    pinnedVersion: adapter.pinnedVersion,
    command: [exe.cmd, ...args],
    exitCode: turn.exitCode,
    timedOut: turn.timedOut,
    spawnError: turn.spawnError,
    wallClockMs: turn.wallClockMs,
    stdout: turn.stdout,
    stderr: turn.stderr,
    trace,
    loadout,
    isolation,
    mutations: isolation.unconfirmedMutations,
    ...validity,
  };
}
