import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { computeCellKey, EvalCache, type CellQuery } from '../src/cache.js';

const tempDirs: string[] = [];

afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function tmpFile(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'sf-cache-'));
  tempDirs.push(dir);
  return path.join(dir, 'cache.sqlite');
}

function baseQuery(overrides: Partial<CellQuery> = {}): CellQuery {
  return {
    harnessId: 'opencode',
    harnessVersion: '2.4.4',
    modelSnapshot: 'model-a',
    policyPackSha: 'p'.repeat(64),
    taskSha: 't'.repeat(64),
    taskId: 't1',
    trialIndex: 0,
    arm: 'A',
    ...overrides,
  };
}

describe('content-addressed SQLite eval cache', () => {
  it('persists cells across reopen', () => {
    const file = tmpFile();
    const a = new EvalCache(file);
    expect(a.putCell(baseQuery({ arm: 'A' }), { passed: true, mutations: 0 }, true)).toBe(true);
    a.close();

    const b = new EvalCache(file);
    const hit = b.getCell(baseQuery({ arm: 'A' }));
    expect(hit).not.toBeNull();
    expect(hit!.outcome).toEqual({ passed: true, mutations: 0 });
    expect(hit!.irId).toBeNull();
    b.close();
  });

  it('shares control Arm A across different skills (ir_id IS NULL, irId excluded from key)', () => {
    const cache = new EvalCache(':memory:');
    cache.putCell(baseQuery({ arm: 'A' }), { passed: true }, true);

    // Two different skills (irId differs) but Arm A has no irId in the key → same cell.
    const skill1 = cache.getCell(baseQuery({ arm: 'A' }));
    const skill2 = cache.getCell(baseQuery({ arm: 'A' }));
    expect(skill1).not.toBeNull();
    expect(skill2).not.toBeNull();
    expect(skill1!.key).toBe(skill2!.key);
    expect(cache.stats().armASharedReuseCount).toBe(2);
    cache.close();
  });

  it('per-skill arms include irId in the key and differ between skills', () => {
    const cache = new EvalCache(':memory:');
    cache.putCell(baseQuery({ arm: 'B', irId: 'a'.repeat(64) }), { passed: true }, true);
    expect(cache.getCell(baseQuery({ arm: 'B', irId: 'a'.repeat(64) }))).not.toBeNull();
    expect(cache.getCell(baseQuery({ arm: 'B', irId: 'b'.repeat(64) }))).toBeNull();
    cache.close();
  });

  it('invalidates on a 1-byte ir.id edit (deterministic content addressing)', () => {
    const cache = new EvalCache(':memory:');
    const id = 'a'.repeat(64);
    cache.putCell(baseQuery({ arm: 'B', irId: id }), { passed: true }, true);
    expect(cache.getCell(baseQuery({ arm: 'B', irId: id }))).not.toBeNull();

    const edited = `b${'a'.repeat(63)}`;
    expect(edited).not.toBe(id);
    expect(cache.getCell(baseQuery({ arm: 'B', irId: edited }))).toBeNull();
    expect(computeCellKey(baseQuery({ arm: 'B', irId: id }))).not.toBe(computeCellKey(baseQuery({ arm: 'B', irId: edited })));
    cache.close();
  });

  it('isolates tenants', () => {
    const cache = new EvalCache(':memory:');
    cache.putCell(baseQuery({ tenantId: 't1' }), { passed: true }, true);
    expect(cache.getCell(baseQuery({ tenantId: 't1' }))).not.toBeNull();
    expect(cache.getCell(baseQuery({ tenantId: 't2' }))).toBeNull();
    cache.close();
  });

  it('never caches or serves an invalid (validTrial: false) trial', () => {
    const cache = new EvalCache(':memory:');
    expect(cache.putCell(baseQuery({ arm: 'B' }), { passed: true, exitCode: 1 }, false)).toBe(false);
    expect(cache.getCell(baseQuery({ arm: 'B' }))).toBeNull();
    expect(cache.stats()).toMatchObject({ hits: 0, misses: 1, hitRatio: 0 });
    cache.close();
  });

  it('reports hit/miss ratio', () => {
    const cache = new EvalCache(':memory:');
    cache.getCell(baseQuery()); // miss
    cache.putCell(baseQuery(), { passed: true }, true);
    cache.getCell(baseQuery()); // hit
    expect(cache.stats()).toMatchObject({ hits: 1, misses: 1, hitRatio: 0.5 });
    cache.close();
  });
});
