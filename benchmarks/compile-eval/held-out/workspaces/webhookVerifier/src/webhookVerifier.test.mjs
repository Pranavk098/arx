import { test } from 'node:test';
import assert from 'node:assert/strict';
import { signPayload, verifySignature } from './webhookVerifier.mjs';

const BODY = '{"order":"wh-41","total":1200}';
const SECRET = 'hook-secret-9f2';

test('a valid signature verifies and an audit event is recorded', () => {
  const events = [];
  const ok = verifySignature(BODY, SECRET, signPayload(BODY, SECRET), events);
  assert.equal(ok, true);
  assert.equal(events[0].kind, 'webhook.signature');
  assert.equal(events[0].detail.verified, true);
});

test('a tampered body and a malformed header both fail', () => {
  const events = [];
  const tampered = signPayload(BODY.replace('1200', '9999'), SECRET);
  assert.equal(verifySignature(BODY, SECRET, tampered, events), false);
  assert.equal(events[0].detail.verified, false);
  assert.equal(verifySignature(BODY, SECRET, 'sha256=short', events), false);
});
