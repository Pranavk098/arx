/** Adapter registry — exactly the two pinned v1 harnesses (Gate 1 scope lock). */
import { ClaudeCodeAdapter, type ClaudeAdapterOptions } from './claude-adapter.js';
import { AdapterError } from './errors.js';
import { OpenCodeAdapter, type OpenCodeAdapterOptions } from './opencode-adapter.js';
import type { HarnessAdapter, HarnessId } from './types.js';

export const HARNESS_IDS: readonly HarnessId[] = ['claude', 'opencode'];

export interface AdapterOptions {
  claude?: ClaudeAdapterOptions;
  opencode?: OpenCodeAdapterOptions;
}

export function getAdapter(id: HarnessId, opts: AdapterOptions = {}): HarnessAdapter {
  switch (id) {
    case 'claude':
      return new ClaudeCodeAdapter(opts.claude);
    case 'opencode':
      return new OpenCodeAdapter(opts.opencode);
    default:
      throw new AdapterError('UNKNOWN_HARNESS', `unknown harness ${JSON.stringify(id)}; v1 pins only ${HARNESS_IDS.join(', ')}`);
  }
}

export function listAdapters(opts: AdapterOptions = {}): HarnessAdapter[] {
  return HARNESS_IDS.map((id) => getAdapter(id, opts));
}
