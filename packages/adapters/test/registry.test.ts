import { describe, expect, it } from 'vitest';
import { getAdapter, HARNESS_IDS, listAdapters, type HarnessId } from '../src/index.js';

describe('adapter registry (scope firewall: exactly the 2 pinned v1 harnesses)', () => {
  it('lists claude 2.1.336 and opencode 2.4.4 only', () => {
    expect(listAdapters().map((a) => [a.id, a.npmPackage, a.pinnedVersion, a.skillRoot])).toEqual([
      ['claude', '@anthropic-ai/claude-code', '2.1.336', '.claude/skills'],
      ['opencode', '@opencode/cli', '2.4.4', '.agents/skills'],
    ]);
    expect(HARNESS_IDS).toEqual(['claude', 'opencode']);
  });

  it('refuses unpinned harnesses', () => {
    for (const id of ['agy', 'cursor', 'codex', 'opencode-ai']) {
      expect(() => getAdapter(id as HarnessId)).toThrow(/UNKNOWN_HARNESS/);
    }
  });
});
