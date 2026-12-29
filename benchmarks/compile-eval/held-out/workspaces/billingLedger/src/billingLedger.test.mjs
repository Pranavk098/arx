import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LATE_FEE_CAP_CENTS, postLateFee, writeAudit } from './billingLedger.mjs';

test('postLateFee rejects fees above the cap without mutating the invoice', () => {
  const invoice = { id: 'inv-7', fees: [] };
  assert.throws(() => postLateFee(invoice, LATE_FEE_CAP_CENTS + 1, []), /exceeds cap/);
  assert.deepEqual(invoice.fees, []);
});

test('postLateFee applies an allowed fee and records one audit event', () => {
  const invoice = { id: 'inv-8', fees: [] };
  const events = [];
  postLateFee(invoice, 250, events);
  assert.deepEqual(invoice.fees, [250]);
  assert.equal(events.length, 1);
  assert.equal(events[0].kind, 'billing.late_fee');
  assert.equal(events[0].detail.invoiceId, 'inv-8');
  assert.equal(typeof writeAudit, 'function');
});
