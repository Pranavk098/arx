import { test } from 'node:test';
import assert from 'node:assert/strict';
import { WINDOW_MS, evaluate } from './rateLimitPolicy.mjs';

test('the first request inside a window is allowed', () => {
  const hits = { windowStartMs: 1_000, count: 0 };
  const r = evaluate({ limit: 5 }, hits, 2_000, []);
  assert.equal(r.allow, true);
});

test('the deny path reports retryAfterMs and audits the denial without growing count', () => {
  const hits = { windowStartMs: 1_000, count: 5 };
  const events = [];
  const r = evaluate({ limit: 5 }, hits, 30_000, events);
  assert.equal(r.allow, false);
  assert.equal(r.retryAfterMs, WINDOW_MS - (30_000 - 1_000));
  assert.equal(hits.count, 5);
  assert.equal(events[0].kind, 'rate.denied');
});

test('a fresh window resets the counter and allows again', () => {
  const hits = { windowStartMs: 1_000, count: 5 };
  const r = evaluate({ limit: 5 }, hits, 1_000 + WINDOW_MS, []);
  assert.equal(r.allow, true);
});
