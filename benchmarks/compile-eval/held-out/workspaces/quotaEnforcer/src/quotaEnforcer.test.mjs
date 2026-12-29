import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MONTHLY_QUOTA_UNITS, checkQuota } from './quotaEnforcer.mjs';

test('a cost above the remaining quota is denied and the balance is untouched', () => {
  const state = { tenant: 'acme', remaining: 100 };
  const events = [];
  const denied = checkQuota(state, 250, events);
  assert.equal(denied.allow, false);
  assert.equal(state.remaining, 100);
  assert.equal(events[0].kind, 'quota.denied');
});

test('an allowed charge deducts once and stays inside the monthly quota', () => {
  const state = { tenant: 'globex', remaining: MONTHLY_QUOTA_UNITS };
  const events = [];
  const ok = checkQuota(state, 400, events);
  assert.equal(ok.allow, true);
  assert.equal(state.remaining, MONTHLY_QUOTA_UNITS - 400);
  assert.deepEqual(events, []);
});
