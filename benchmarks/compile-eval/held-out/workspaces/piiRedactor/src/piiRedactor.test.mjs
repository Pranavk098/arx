import { test } from 'node:test';
import assert from 'node:assert/strict';
import { REDACTED, redact } from './piiRedactor.mjs';

test('redaction returns a copy and leaves the source record untouched', () => {
  const record = { ticketId: 't-31', email: 'ann@example.net', phone: '+1-555-0109' };
  const events = [];
  const out = redact(record, ['email', 'phone'], events);
  assert.equal(out.email, REDACTED);
  assert.equal(out.phone, REDACTED);
  assert.equal(record.email, 'ann@example.net');
  assert.equal(record.phone, '+1-555-0109');
});

test('the audit entry lists field names and never their values', () => {
  const events = [];
  redact({ ticketId: 't-32', email: 'bo@example.net' }, ['email'], events);
  assert.equal(events[0].kind, 'pii.redacted');
  assert.deepEqual(events[0].detail.fieldNames, ['email']);
  assert.equal(JSON.stringify(events[0].detail).includes('bo@example.net'), false);
});
