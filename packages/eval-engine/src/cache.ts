/**
 * Content-addressed SQLite eval cache (`node:sqlite` `DatabaseSync`).
 *
 * - Shared control Arm A cells are keyed WITHOUT `irId` (`ir_id IS NULL`) so one skill's Arm-A
 *   control evidence is reused by every other skill's counterfactual (the shared-control reuse win).
 * - Per-skill arms B / B-prime / C fold `irId` into the key, so a 1-byte `ir.id` edit invalidates
 *   every cached cell for that skill (deterministic content addressing).
 * - A trial whose `validTrial` is false (non-zero exit, timeout, ambient loadout) is NEVER stored
 *   and NEVER served: a crashed trial is not a passing cache hit.
 */
import { createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { EvalArm } from '@skillforge/ir';

export function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

/** Content key for one cell. Arm A omits `irId`; every per-skill arm includes it. */
export function computeCellKey(q: CellQuery): string {
  const parts = [q.harnessId, q.harnessVersion, q.modelSnapshot, q.policyPackSha, q.taskSha, String(q.trialIndex)];
  if (q.irId !== undefined) parts.push(q.irId);
  return sha256Hex(parts.join('|'));
}

/** Stable content address of an eval task (prompt + trigger expectation), independent of field order. */
export function taskSha(task: { id: string; prompt: string; expectedTrigger?: { slug: string; shouldInvoke: boolean } | null }): string {
  return sha256Hex(`${task.id}|${task.prompt}|${task.expectedTrigger?.slug ?? ''}|${task.expectedTrigger?.shouldInvoke ?? ''}`);
}

export interface CellQuery {
  harnessId: string;
  harnessVersion: string;
  modelSnapshot: string;
  policyPackSha: string;
  taskSha: string;
  taskId: string;
  trialIndex: number;
  arm: EvalArm;
  /** Absent for the shared control arm A. */
  irId?: string;
  tenantId?: string;
}

export interface CacheCell {
  key: string;
  tenantId: string;
  irId: string | null;
  arm: EvalArm;
  taskId: string;
  trialIndex: number;
  outcome: unknown;
  validTrial: boolean;
}

export interface CacheStats {
  hits: number;
  misses: number;
  hitRatio: number;
  /** Hits on shared control-arm cells (`ir_id IS NULL`) — the cross-skill reuse counter. */
  armASharedReuseCount: number;
}

interface CellRow {
  tenant_id: string;
  key: string;
  ir_id: string | null;
  arm: string;
  task_id: string;
  trial_index: number;
  outcome: string;
  valid_trial: number;
}

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS cells (
    tenant_id   TEXT    NOT NULL,
    key         TEXT    NOT NULL,
    ir_id       TEXT    NULL,
    arm         TEXT    NOT NULL,
    task_id     TEXT    NOT NULL,
    trial_index INTEGER NOT NULL,
    harness_id  TEXT    NOT NULL,
    harness_version TEXT NOT NULL,
    model_snapshot  TEXT NOT NULL,
    policy_pack_sha TEXT NOT NULL,
    task_sha    TEXT    NOT NULL,
    outcome     TEXT    NOT NULL,
    valid_trial INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, key)
  )
`;

export class EvalCache {
  private readonly db: DatabaseSync;
  private hits = 0;
  private misses = 0;
  private armASharedReuseCount = 0;

  constructor(dbPath: string = ':memory:') {
    if (dbPath !== ':memory:') mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(SCHEMA);
  }

  getCell(q: CellQuery): CacheCell | null {
    const tenantId = q.tenantId ?? 'default';
    const row = this.db.prepare('SELECT * FROM cells WHERE tenant_id = ? AND key = ?').get(tenantId, computeCellKey(q)) as
      | Record<string, unknown>
      | undefined;
    if (!row) {
      this.misses++;
      return null;
    }
    const r = row as unknown as CellRow;
    // Defense in depth: an invalid trial is never a hit, even if it slipped past putCell.
    if (r.valid_trial !== 1) {
      this.misses++;
      return null;
    }
    this.hits++;
    if (r.ir_id === null) this.armASharedReuseCount++;
    return {
      key: r.key,
      tenantId,
      irId: r.ir_id,
      arm: r.arm as EvalArm,
      taskId: r.task_id,
      trialIndex: r.trial_index,
      outcome: JSON.parse(r.outcome) as unknown,
      validTrial: true,
    };
  }

  /** Returns false (and stores nothing) for an invalid trial — `exitCode !== 0 ⇒ INVALID` is never cached. */
  putCell(q: CellQuery, outcome: unknown, validTrial: boolean): boolean {
    if (!validTrial) return false;
    const tenantId = q.tenantId ?? 'default';
    this.db
      .prepare(
        `INSERT OR REPLACE INTO cells
           (tenant_id, key, ir_id, arm, task_id, trial_index, harness_id, harness_version, model_snapshot, policy_pack_sha, task_sha, outcome, valid_trial, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        tenantId,
        computeCellKey(q),
        q.irId ?? null,
        q.arm,
        q.taskId,
        q.trialIndex,
        q.harnessId,
        q.harnessVersion,
        q.modelSnapshot,
        q.policyPackSha,
        q.taskSha,
        JSON.stringify(outcome),
        1,
        Date.now(),
      );
    return true;
  }

  stats(): CacheStats {
    const total = this.hits + this.misses;
    return { hits: this.hits, misses: this.misses, hitRatio: total === 0 ? 0 : this.hits / total, armASharedReuseCount: this.armASharedReuseCount };
  }

  close(): void {
    this.db.close();
  }
}
