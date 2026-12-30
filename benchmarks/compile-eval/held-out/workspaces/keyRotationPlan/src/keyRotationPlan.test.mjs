import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ROTATION_MAX_AGE_DAYS, planRotation } from './keyRotationPlan.mjs';

const DAY = 24 * 60 * 60 * 1000;

test('stale keys are excluded with a reason and fresh keys rotate', () => {
  const today = '2027-03-02T00:00:00Z';
  const keys = [
    { id: 'key-old', createdAt: new Date(Date.parse(today) - (ROTATION_MAX_AGE_DAYS + 5) * DAY) },
    { id: 'key-new', createdAt: new Date(Date.parse(today) - 3 * DAY) },
  ];
  const events = [];
  const plan = planRotation(keys, today, events);
  assert.deepEqual(plan, [
    { id: 'key-old', action: 'exclude', reason: 'stale' },
    { id: 'key-new', action: 'rotate' },
  ]);
  assert.equal(events[0].kind, 'keys.rotation_planned');
  assert.equal(events[0].detail.excluded, 1);
});

test('a key exactly at the age boundary still rotates', () => {
  const today = '2027-03-02T00:00:00Z';
  const keys = [{ id: 'key-edge', createdAt: new Date(Date.parse(today) - ROTATION_MAX_AGE_DAYS * DAY) }];
  const plan = planRotation(keys, today, []);
  assert.equal(plan[0].action, 'rotate');
});
