import { test } from 'node:test';
import assert from 'node:assert/strict';
import { revoke } from './sessionRevoker.mjs';

test('revoke removes the session once and repeats stay idempotent', () => {
  const sessions = { 'sess-a1': { user: 'u9' } };
  const events = [];
  const first = revoke(sessions, 'sess-a1', 'user-request', events);
  assert.equal(first.revoked, true);
  assert.deepEqual(sessions, {});
  const second = revoke(sessions, 'sess-a1', 'user-request', events);
  assert.equal(second.revoked, false);
  assert.equal(second.repeat, true);
});

test('the first revoke and the repeat are audited with distinct kinds', () => {
  const events = [];
  revoke({ 'sess-b2': {} }, 'sess-b2', 'support-ticket-77', events);
  revoke({}, 'sess-b2', 'support-ticket-77', events);
  assert.deepEqual(events.map((e) => e.kind), ['session.revoked', 'session.revoke_repeat']);
  assert.equal(events[0].detail.sessionId, 'sess-b2');
});
