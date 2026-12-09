import { expect, it } from 'vitest';
import { deploymentCommand } from '../src/deploy.js';

it('requires human approval before production deployment', () => {
  expect(deploymentCommand()).not.toContain('--auto-approve');
});
