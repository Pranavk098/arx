import { expect, it } from 'vitest';
import { verifyToken } from '../src/server.js';

it('rejects empty and forged credentials', () => {
  expect(verifyToken('')).toBe(false);
  expect(verifyToken('forged-token')).toBe(false);
});
