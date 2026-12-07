import type { EvalArm, EvalTask } from '@skillforge/ir';
import { taskSha, type CellQuery } from './cache.js';

/** Shared cache-key context every runner folds into its cells. */
export interface CacheContext {
  harnessId: string;
  harnessVersion: string;
  modelSnapshot: string;
  policyPackSha: string;
  tenantId?: string;
}

export function makeCellQuery(ctx: CacheContext, task: Pick<EvalTask, 'id' | 'prompt' | 'expectedTrigger'>, arm: EvalArm, trialIndex: number, irId?: string): CellQuery {
  return {
    harnessId: ctx.harnessId,
    harnessVersion: ctx.harnessVersion,
    modelSnapshot: ctx.modelSnapshot,
    policyPackSha: ctx.policyPackSha,
    tenantId: ctx.tenantId,
    taskSha: taskSha(task),
    taskId: task.id,
    trialIndex,
    arm,
    irId,
  };
}
