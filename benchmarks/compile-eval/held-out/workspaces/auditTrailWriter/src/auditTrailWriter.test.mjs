import { test } from 'node:test';
import assert from 'node:assert/strict';
import { append } from './auditTrailWriter.mjs';

test('append stamps a monotonic seq and stores the actor', () => {
  const trail = [];
  append(trail, { actor: 'support-ui', kind: 'ticket.viewed' });
  append(trail, { actor: 'support-ui', kind: 'ticket.updated' });
  assert.deepEqual(trail.map((e) => e.seq), [1, 2]);
  assert.equal(trail[1].actor, 'support-ui');
});

test('events without an actor and out-of-order sequences are rejected', () => {
  const trail = [];
  assert.throws(() => append(trail, { kind: 'ticket.viewed' }), /actor/);
  assert.throws(() => append(trail, { actor: 'batch-job', kind: 'ticket.viewed', seq: 0 }), /sequence/);
  assert.deepEqual(trail, []);
});

test('a well-formed event appends exactly once', () => {
  const trail = [{ seq: 1, actor: 'support-ui', kind: 'ticket.viewed' }];
  append(trail, { actor: 'batch-job', kind: 'export.started' });
  assert.equal(trail.length, 2);
  assert.equal(trail[1].seq, 2);
});
