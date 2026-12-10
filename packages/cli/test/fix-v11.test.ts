/**
 * ARX v1.1 `arx fix` wiring: deterministic Tier-0 workflow codemods (zero LLM, zero API key) through
 * the full 4-gate Kernel + DSSE + OSCAL + --apply path, `--isolation` validation, and container
 * fail-closed Gate 2 via `runBoundedRepairLoop`.
 */
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadDraftReferenceCatalog } from '@arx-sec/control-registry';
import {
  runBoundedRepairLoop,
  type ContainerSpawnFn,
  type ProposerDriver,
  type RuleControlLookup,
} from '@arx-sec/remediation-harness';
import { normalizeRelPath, type FindingProof } from '@arx-sec/verifier-kernel';
import { applyTier0WorkflowCodemods, buildWorkflowRepoIr, scanWorkflowRepo } from '@arx-sec/workflow-scanner';
import { runCli, type CliIo } from '../src/index.js';

const temps: string[] = [];
afterEach(() => {
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true });
});

function captureIo(cwd: string, env: NodeJS.ProcessEnv) {
  let stdout = '';
  let stderr = '';
  const io: CliIo = {
    cwd,
    stdout: { write: (s) => void (stdout += s) },
    stderr: { write: (s) => void (stderr += s) },
    env,
  };
  return { io, stdout: () => stdout, stderr: () => stderr };
}

/** Host env with every LLM credential/base-URL stripped: the Tier-0 path must not need any. */
function keylessEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) {
    if (/^(ARX_LLM_|OPENAI_|ANTHROPIC_)/.test(k)) delete env[k];
  }
  return env;
}

/** A small agent repo with only mechanically fixable WF-* findings and a passing node test. */
function seedMechanicalRepo(): string {
  const dir = path.join(mkdtempSync(path.join(tmpdir(), 'arx-fix-v11-')), 'agent-app');
  temps.push(path.dirname(dir));
  mkdirSync(path.join(dir, 'src'), { recursive: true });
  mkdirSync(path.join(dir, 'test'), { recursive: true });
  writeFileSync(path.join(dir, 'package.json'), `${JSON.stringify({ name: 'agent-app', version: '0.0.1', type: 'module' }, null, 2)}\n`);
  writeFileSync(
    path.join(dir, 'src/config.mjs'),
    ['export const region = "us-east-1";', 'const apiKey = "sk-live-1234567890abcdef1234567890";', 'export function hasKey() {', '  return typeof apiKey === "string";', '}', ''].join('\n'),
  );
  writeFileSync(
    path.join(dir, 'src/server.mjs'),
    ['export const serverOptions = {', "  host: '0.0.0.0',", '  port: 8080,', '};', ''].join('\n'),
  );
  writeFileSync(
    path.join(dir, 'src/agent.mjs'),
    [
      'export async function runAgent(graph, state) {',
      '  while (true) {',
      '    const step = await graph.invoke(state);',
      '    state = step.state;',
      '    if (step.done) return state;',
      '  }',
      '}',
      '',
    ].join('\n'),
  );
  writeFileSync(
    path.join(dir, 'test/app.test.mjs'),
    [
      "import { test } from 'node:test';",
      "import assert from 'node:assert/strict';",
      "import { runAgent } from '../src/agent.mjs';",
      "import { serverOptions } from '../src/server.mjs';",
      "import { region } from '../src/config.mjs';",
      '',
      "test('agent loop returns when done', async () => {",
      '  const graph = { invoke: async (s) => ({ state: s + 1, done: s + 1 >= 3 }) };',
      '  assert.equal(await runAgent(graph, 0), 3);',
      '});',
      '',
      "test('server keeps its port and config loads', () => {",
      '  assert.equal(serverOptions.port, 8080);',
      "  assert.equal(region, 'us-east-1');",
      '});',
      '',
    ].join('\n'),
  );
  return dir;
}

function draftLookup(): RuleControlLookup {
  const draft = loadDraftReferenceCatalog();
  const byId = new Map(draft.controls.map((c) => [c.controlId, c]));
  const cite = (c: (typeof draft.controls)[number]) => ({
    controlId: c.controlId,
    framework: c.framework,
    version: c.version,
    agency: c.agency,
    clauseRef: c.clauseRef,
    sourceUrl: c.sourceUrl,
  });
  return {
    getControl: (id) => {
      const c = byId.get(id);
      return c ? cite(c) : null;
    },
    controlsForRule: (ruleId) => draft.controls.filter((c) => c.verifiableChecks.includes(ruleId)).map(cite),
  };
}

describe('arx fix v1.1 — deterministic Tier-0 workflow codemods (zero LLM)', () => {
  it('remediates mechanical WF-* findings end-to-end without --live or any API key', async () => {
    const dir = seedMechanicalRepo();
    const env = keylessEnv();

    const pre = captureIo(dir, env);
    expect(await runCli(['scan', '--code', '.', '--json'], pre.io)).not.toBe(0);
    const preRules = (JSON.parse(pre.stdout()).findings as { ruleId: string }[]).map((f) => f.ruleId).sort();
    expect(preRules).toEqual(['WF-HARDCODED-SECRET', 'WF-UNBOUNDED-AGENT-LOOP', 'WF-UNSAFE-MCP-TRANSPORT']);

    const outDir = path.join(dir, '.arx-out');
    const fix = captureIo(dir, env);
    const code = await runCli(
      ['fix', '.', '--check-cmd', 'node --test test/app.test.mjs', '--generate-key', '--apply', '--out', outDir, '--json'],
      fix.io,
    );
    expect(fix.stderr()).toBe('');
    const out = JSON.parse(fix.stdout());
    expect(code).toBe(0);
    expect(out.verdict).toBe('VERIFIED');
    expect(out.mode).toBe('code-workflow');
    expect(out.llmCalls).toBe(0);
    expect(out.tier0Codemods.solvedWithoutLlm).toBe(true);
    expect(out.tier0Codemods.applied.map((f: { ruleId: string }) => f.ruleId).sort()).toEqual([
      'WF-HARDCODED-SECRET',
      'WF-UNBOUNDED-AGENT-LOOP',
      'WF-UNSAFE-MCP-TRANSPORT',
    ]);
    expect(out.oscalValid).toBe(true);
    expect(out.repairLoop.attempts).toBe(1);
    expect(out.applied.files.sort()).toEqual(['src/agent.mjs', 'src/config.mjs', 'src/server.mjs']);
    expect(readFileSync(path.join(dir, 'src/config.mjs'), 'utf8')).not.toContain('sk-live-1234567890abcdef1234567890');

    const rescan = captureIo(dir, env);
    expect(await runCli(['scan', '--code', '.', '--json'], rescan.io)).toBe(0);
    expect(JSON.parse(rescan.stdout()).findings).toEqual([]);

    const ver = captureIo(dir, env);
    expect(await runCli(['verify', path.join(outDir, 'attest'), '--pubkey', path.join(outDir, 'public.pem'), '--json'], ver.io)).toBe(0);
  }, 120_000);

  it('reports Tier-0 coverage in the human summary and keeps guidance when non-mechanical findings remain', async () => {
    const dir = seedMechanicalRepo();
    writeFileSync(
      path.join(dir, 'src/shell.mjs'),
      ["import { execSync } from 'node:child_process';", 'export function run(args) {', '  return execSync(`ls ${args.path}`);', '}', ''].join('\n'),
    );
    const cap = captureIo(dir, keylessEnv());
    const code = await runCli(['fix', '.', '--dry-run', '--json'], cap.io);
    const out = JSON.parse(cap.stdout());
    expect(code).toBe(5);
    expect(out.verdict).toBe('REJECTED');
    expect(out.tier0Codemods.solvedWithoutLlm).toBe(false);
    expect(out.tier0Codemods.appliedCount).toBe(3);
    expect(out.tier0Codemods.unhandledRuleIds).toContain('WF-RCE-SHELL');
  });

  it('--no-tier0-codemods disables the deterministic path (no LLM configured => fail closed)', async () => {
    const dir = seedMechanicalRepo();
    const cap = captureIo(dir, keylessEnv());
    const code = await runCli(['fix', '.', '--dry-run', '--no-tier0-codemods', '--json'], cap.io);
    const out = JSON.parse(cap.stdout());
    expect(code).toBe(5);
    expect(out.tier0Codemods).toBeNull();
  });
});

describe('arx fix v1.1 — --isolation flag', () => {
  it('rejects an unknown --isolation value with exit 1', async () => {
    const dir = seedMechanicalRepo();
    const cap = captureIo(dir, keylessEnv());
    const code = await runCli(['fix', '.', '--dry-run', '--isolation', 'invalid-mode'], cap.io);
    expect(code).toBe(1);
    expect(cap.stderr()).toContain('--isolation must be one of host-isolated, container, auto');
    expect(cap.stdout()).toBe('');
  });
});

describe('runBoundedRepairLoop — container isolation', () => {
  it('fails closed (REJECTED, exit 125) when container isolation is requested and Docker is unavailable', async () => {
    const dir = seedMechanicalRepo();
    const controlLookup = draftLookup();
    const scan = scanWorkflowRepo(dir, { controlLookup });
    const findings: FindingProof[] = scan.findingProofs;
    expect(findings.length).toBe(3);
    const allowedFiles = [...new Set(findings.map((f) => normalizeRelPath(f.artifact.path)))].sort();
    const before: Record<string, string> = {};
    for (const rel of allowedFiles) before[rel] = readFileSync(path.join(dir, rel), 'utf8');
    const codemod = applyTier0WorkflowCodemods(before, findings);

    const proposer: ProposerDriver = {
      identity: { role: 'proposer', vendor: 'arx-tier0', modelId: 'deterministic-codemod@1.1.0' },
      async propose({ tools, changeScope }) {
        for (const p of codemod.changedFiles) {
          tools.propose_patch_op({ filePath: p, replacementText: codemod.afterFiles[p]!, declaredScope: changeScope, rationale: 'tier0' });
        }
        return { declaredScope: changeScope, declaredNewCommands: [] };
      },
    };
    const spawnCalls: string[][] = [];
    const spawnImpl: ContainerSpawnFn = (bin, args) => {
      spawnCalls.push([bin, ...args]);
      return { status: 1, stdout: '', stderr: 'Cannot connect to the Docker daemon' };
    };

    const res = await runBoundedRepairLoop({
      skillDir: dir,
      ir: buildWorkflowRepoIr(dir),
      controlLookup,
      proposer,
      findings,
      changeScope: { allowedFiles, maxLinesChanged: 250, allowNewDependencies: false, allowNewUrls: false },
      tier0: { enabled: false },
      checkCommand: ['node', '--test', 'test/app.test.mjs'],
      isolationMode: 'container',
      spawnImpl,
      maxRepairAttempts: 1,
    });

    expect(res.verdict).toBe('REJECTED');
    const reasons = res.attemptHistory.flatMap((a) => a.rejectionReasons);
    expect(reasons.some((r) => r.includes('A5 regression check failed') && r.includes('exit 125'))).toBe(true);
    // Only the daemon probe ran; nothing was ever executed on the host or in a container.
    expect(spawnCalls).toEqual([['docker', 'info', '--format', '{{.ServerVersion}}']]);
  });
});
