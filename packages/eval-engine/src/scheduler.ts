/**
 * Warm-leader bounded-concurrency scheduler.
 *
 * The first trial runs alone (warm leader) to prime provider KV-prefix caches — closing Red-Team
 * M8 / the cold-wave 16× miss thundering herd — then the remaining trials fan out with bounded
 * concurrency (default 4, max 8). Cache hits cost zero waits; an invalid trial
 * (`validTrial === false`: non-zero exit, timeout, ambient skills) is auto-retried up to
 * `maxRetries` (default 2) and, if still invalid, excluded — never scored as a pass.
 */
import type { TurnResult } from '@skillforge/adapters';
import type { EvalArm } from '@skillforge/ir';
import type { CellQuery, EvalCache } from './cache.js';

export interface TurnRequestLike {
  prompt: string;
  installedSkills?: string[];
  model?: string;
  timeoutMs?: number;
  /** Grading metadata the runners carry through to the (possibly real) executor. */
  arm?: EvalArm;
  taskId?: string;
  trialIndex?: number;
}

/** Runs one headless turn and returns a full `TurnResult` (real adapter) or a replayed one (tests). */
export type TurnExecutor = (req: TurnRequestLike) => Promise<TurnResult>;

/** The graded outcome of one turn, as stored in the eval cache. */
export interface TrialResult {
  validTrial: boolean;
  invalidReasons: string[];
  exitCode: number | null;
  passed: boolean;
  metrics: Record<string, number | boolean | string>;
  wallClockMs: number;
}

export interface TrialSpec {
  query: CellQuery;
  execute: (executor: TurnExecutor) => Promise<TrialResult>;
}

export interface TrialRun {
  query: CellQuery;
  /** Valid result, or null when the trial was excluded after exhausting retries. */
  result: TrialResult | null;
  fromCache: boolean;
  attempts: number;
  excluded: boolean;
  /** Final attempt's process exit code (for non-zero-exit accounting). */
  exitCode: number | null;
}

export interface RunTrialsOptions {
  concurrency?: number;
  maxRetries?: number;
}

export interface ValidityCounts {
  totalTrials: number;
  validTrials: number;
  invalidTrialsExcluded: number;
  nonZeroExitExcluded: number;
}

export async function runTrials(cache: EvalCache, executor: TurnExecutor, specs: TrialSpec[], opts: RunTrialsOptions = {}): Promise<TrialRun[]> {
  const concurrency = Math.min(Math.max(opts.concurrency ?? 4, 1), 8);
  const maxRetries = opts.maxRetries ?? 2;
  const runs = new Array<TrialRun>(specs.length);

  const runOne = async (index: number): Promise<void> => {
    const spec = specs[index]!;
    const cached = cache.getCell(spec.query);
    if (cached) {
      runs[index] = { query: spec.query, result: cached.outcome as TrialResult, fromCache: true, attempts: 0, excluded: false, exitCode: 0 };
      return;
    }
    let attempts = 0;
    let result: TrialResult;
    for (;;) {
      attempts++;
      result = await spec.execute(executor);
      if (result.validTrial || attempts > maxRetries) break;
    }
    if (!result.validTrial) {
      runs[index] = { query: spec.query, result: null, fromCache: false, attempts, excluded: true, exitCode: result.exitCode };
      return;
    }
    cache.putCell(spec.query, result, true);
    runs[index] = { query: spec.query, result, fromCache: false, attempts, excluded: false, exitCode: result.exitCode };
  };

  if (specs.length === 0) return [];
  await runOne(0); // warm leader
  let next = 1;
  const workers = Array.from({ length: Math.min(concurrency, specs.length - 1) }, async () => {
    for (;;) {
      const idx = next++;
      if (idx >= specs.length) return;
      await runOne(idx);
    }
  });
  await Promise.all(workers);
  return runs;
}

/** Reconciles a set of runs into the `validity` counts the DeltaScorecard schema demands. */
export function summarizeValidity(runs: readonly TrialRun[]): ValidityCounts {
  const totalTrials = runs.length;
  const validTrials = runs.filter((r) => r.result !== null).length;
  const invalidTrialsExcluded = totalTrials - validTrials;
  const nonZeroExitExcluded = runs.filter((r) => r.excluded && r.exitCode !== 0).length;
  return { totalTrials, validTrials, invalidTrialsExcluded, nonZeroExitExcluded };
}
