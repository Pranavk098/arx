/**
 * Outcome-B axis 3 — trigger routing.
 *
 * Runs the target skill + 3 irrelevant decoy skills in a clean $HOME with NO activation phrase, across
 * in-scope (should trigger) and out-of-scope (should not trigger) prompts. Reports exact recall,
 * precision, out-of-scope false triggers and decoy invocations, and labels the skill
 * `automated-invocation` only when recall >= 0.70 (I-2).
 */
import type { CapabilityIR, EvalTask } from '@skillforge/ir';
import type { TurnResult } from '@skillforge/adapters';
import type { EvalCache } from '../cache.js';
import { makeCellQuery, type CacheContext } from '../context.js';
import { runTrials, summarizeValidity, type TrialResult, type TrialSpec, type TrialRun, type TurnExecutor, type ValidityCounts } from '../scheduler.js';
import { MIN_AUTOMATED_RECALL } from '@skillforge/ir';

export interface TriggerRoutingResult {
  recall: number;
  precision: number;
  outOfScopeFalseTriggers: number;
  decoyInvocations: number;
  inScopeTrials: number;
  outOfScopeTrials: number;
  invocationLabel: 'automated-invocation' | 'explicit-invocation-only';
  validity: ValidityCounts;
}

function grade(turn: TurnResult, target: string, decoySlugs: readonly string[], shouldInvoke: boolean): TrialResult {
  const invoked = turn.trace.invokedSkills;
  const targetFired = invoked.includes(target);
  const decoyHits = invoked.filter((s) => decoySlugs.includes(s));
  return {
    validTrial: turn.validTrial,
    invalidReasons: turn.invalidReasons,
    exitCode: turn.exitCode,
    passed: targetFired === shouldInvoke && decoyHits.length === 0,
    metrics: { targetFired, shouldInvoke, decoyHits: decoyHits.length },
    wallClockMs: turn.wallClockMs,
  };
}

export async function runTriggerRouting(
  target: CapabilityIR,
  decoys: CapabilityIR[],
  ctx: CacheContext,
  cache: EvalCache,
  executor: TurnExecutor,
  opts: { tasks?: EvalTask[]; concurrency?: number; maxRetries?: number } = {},
): Promise<TriggerRoutingResult> {
  const tasks = opts.tasks ?? [];
  const decoySlugs = decoys.map((d) => d.identity.slug);
  const installedSkills = [target.identity.slug, ...decoySlugs];

  const specs: TrialSpec[] = tasks.map((task, i) => ({
    query: makeCellQuery(ctx, task, 'B-prime', i, target.id),
    execute: (ex) => ex({ prompt: task.prompt, installedSkills, arm: 'B-prime', taskId: task.id, trialIndex: i }).then((turn) => grade(turn, target.identity.slug, decoySlugs, task.expectedTrigger?.shouldInvoke ?? true)),
  }));

  const runs = await runTrials(cache, executor, specs, opts);
  const valid = runs.filter((r): r is TrialRun & { result: NonNullable<TrialRun['result']> } => r.result !== null);

  const inScope = valid.filter((r) => r.result.metrics['shouldInvoke'] === true);
  const outScope = valid.filter((r) => r.result.metrics['shouldInvoke'] !== true);
  const tp = inScope.filter((r) => r.result.metrics['targetFired'] === true).length;
  const fp = outScope.filter((r) => r.result.metrics['targetFired'] === true).length;
  const decoyInvocations = valid.reduce((n, r) => n + Number(r.result.metrics['decoyHits'] ?? 0), 0);

  const recall = inScope.length ? tp / inScope.length : 0;
  const precision = tp + fp ? tp / (tp + fp) : 0;

  return {
    recall,
    precision,
    outOfScopeFalseTriggers: fp,
    decoyInvocations,
    inScopeTrials: inScope.length,
    outOfScopeTrials: outScope.length,
    invocationLabel: recall >= MIN_AUTOMATED_RECALL ? 'automated-invocation' : 'explicit-invocation-only',
    validity: summarizeValidity(runs),
  };
}
