import assert from 'node:assert/strict';
import { test } from 'node:test';
import { verifyToken } from '../src/server.mjs';

test('forged tokens are rejected', () => {
  assert.equal(verifyToken('forged-token'), false);
});
