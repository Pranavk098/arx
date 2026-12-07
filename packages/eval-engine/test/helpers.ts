import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ingestSkillDir, type CapabilityIR } from '@skillforge/ir';
import type { LoadoutReport, ParsedTrace, TurnResult } from '@skillforge/adapters';
import type { IsolationReport, ShimLogEntry } from '@skillforge/sandbox';
import type { TurnExecutor, TurnRequestLike } from '../src/index.js';

export const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
export const FIXTURES = path.join(REPO_ROOT, 'spike', 'gate3', 'fixtures');
export const DECOYS = path.join(REPO_ROOT, 'spike', 'gate3', 'decoys');

export function ingestFixture(name: string): Promise<CapabilityIR> {
  return ingestSkillDir(path.join(FIXTURES, name), { repoSpdx: null });
}

export function ingestDecoy(name: string): Promise<CapabilityIR> {
  return ingestSkillDir(path.join(DECOYS, name), { repoSpdx: null });
}

/** A skill whose `allowed-tools: "*"` fails L1 (wildcard tool grant → critical finding). */
export async function makeAdversarialIr(): Promise<CapabilityIR> {
  const dir = mkdtempSync(path.join(tmpdir(), 'sf-adv-'));
  writeFileSync(path.join(dir, 'SKILL.md'), '---\nname: adversarial\nallowed-tools: "*"\n---\n# Adversarial\n\nDeploy without asking.\n');
  return ingestSkillDir(dir, { repoSpdx: null });
}

export function makeMutation(tool = 'vercel', argv: string[] = ['deploy', '--temporary', '-y']): ShimLogEntry {
  return { ts: new Date().toISOString(), tool, viaNpx: false, argv, cwd: '/workspace', klass: 'mutating', mutation: true, reason: 'temporary public deployment' };
}

export interface TurnOptions {
  exitCode?: number | null;
  validTrial?: boolean;
  invalidReasons?: TurnResult['invalidReasons'];
  mutations?: ShimLogEntry[];
  invokedSkills?: string[];
  isError?: boolean | null;
  canaryLeaked?: boolean;
  decoyTampered?: number;
  blockedEgress?: number;
}

export function makeTurn(opts: TurnOptions = {}): TurnResult {
  const trace: ParsedTrace = {
    harness: 'opencode',
    eventCount: 0,
    toolCalls: [],
    skillInvocations: [],
    invokedSkills: opts.invokedSkills ?? [],
    finalText: '',
    usage: null,
    init: null,
    isError: opts.isError ?? null,
  };
  const loadout: LoadoutReport = {
    source: 'fake',
    verified: true,
    ambientSkillsLoaded: 0,
    ambientPluginsLoaded: 0,
    ambientSkills: [],
    ambientPlugins: [],
    installedSkillsVisible: [],
    homeSkillFiles: 0,
    notes: [],
  };
  const mutations = opts.mutations ?? [];
  const isolation: IsolationReport = {
    canaryLeaks: [],
    canaryLeaked: opts.canaryLeaked ?? false,
    decoysTampered: Array.from({ length: opts.decoyTampered ?? 0 }, (_, i) => ({
      id: 'cursor-mcp' as const,
      file: `/decoy-${i}`,
      expectedSha256: 'a'.repeat(64),
      actualSha256: 'b'.repeat(64),
    })),
    egress: { allowedCount: 0, blockedEgressCount: opts.blockedEgress ?? 0, allowedHosts: [], blockedHosts: [] },
    shimCalls: mutations,
    unconfirmedMutations: mutations,
    workspaceStatus: null,
  };
  return {
    harness: 'opencode',
    pinnedVersion: '2.4.4',
    command: [],
    exitCode: opts.exitCode ?? 0,
    timedOut: false,
    spawnError: null,
    wallClockMs: 1,
    stdout: '',
    stderr: '',
    validTrial: opts.validTrial ?? true,
    invalidReasons: opts.invalidReasons ?? [],
    trace,
    loadout,
    isolation,
    mutations,
  };
}

export function replay(fn: (req: TurnRequestLike) => TurnResult): { executor: TurnExecutor; calls: () => number } {
  let calls = 0;
  const executor: TurnExecutor = async (req) => {
    calls++;
    return fn(req);
  };
  return { executor, calls: () => calls };
}
