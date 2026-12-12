import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildWorkflowGraph } from '../src/graph/builder.js';
import {
  expandOneHopImpact,
  filterNewFindings,
  fingerprintFinding,
  listChangedFilesSince,
  loadBaseline,
  ScanCache,
  scanWorkflowIncremental,
  writeBaseline,
} from '../src/incremental.js';
import { generateInlinePrSuggestions } from '../src/pr-suggestions.js';
import { WF_RULE_IDS as R } from '../src/rules.js';
import { scanWorkflowRepo, type WorkflowFinding } from '../src/scanner.js';
import { FAKE, makeRepo } from './helpers.js';

const lines = (...l: string[]) => `${l.join('\n')}\n`;
const cleanups: (() => void)[] = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()!();
});

function git(root: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
}

function gitRepo(files: Record<string, string>): string {
  const { root, cleanup } = makeRepo(files);
  cleanups.push(cleanup);
  git(root, 'init', '-q', '-b', 'main');
  git(root, 'config', 'user.email', 'arx@example.invalid');
  git(root, 'config', 'user.name', 'arx-test');
  git(root, 'config', 'core.autocrlf', 'false');
  git(root, 'config', 'commit.gpgsign', 'false');
  git(root, 'add', '-A');
  git(root, 'commit', '-q', '-m', 'base');
  return root;
}

function tmp(prefix: string): string {
  const d = mkdtempSync(path.join(os.tmpdir(), prefix));
  cleanups.push(() => rmSync(d, { recursive: true, force: true }));
  return d;
}

const write = (root: string, rel: string, text: string) => writeFileSync(path.join(root, rel), text);

const twoHopSafe = {
  'routes/tools.ts': lines(
    "import { execHelper } from '../lib/shell.js';",
    '',
    'export async function handleRun(args: { cmd: string }): Promise<string> {',
    '  return execHelper(args.cmd);',
    '}',
  ),
  'lib/shell.ts': lines('export const execHelper = (cmd: string): string => cmd.trim();'),
  'lib/other.ts': lines('export const unrelated = 1;'),
};
const shellRce = lines(
  "import { execSync } from 'node:child_process';",
  '',
  'export const execHelper = (cmd: string): string => execSync(cmd).toString();',
);

describe('listChangedFilesSince', () => {
  it('lists modified tracked files and untracked files relative to the repo root', () => {
    const root = gitRepo({ 'a.ts': 'export const a = 1;\n', 'b.ts': 'export const b = 1;\n' });
    write(root, 'a.ts', 'export const a = 2;\n');
    write(root, 'c.py', 'x = 1\n');
    expect(listChangedFilesSince(root, 'HEAD')).toEqual(['a.ts', 'c.py']);
  });

  it('rejects flag, range and shell-metacharacter refs before invoking git', () => {
    const root = gitRepo({ 'a.ts': 'export const a = 1;\n' });
    for (const bad of ['--output=/tmp/x', '-p', 'main..HEAD', 'HEAD;rm -rf /', '$(id)', 'a b']) {
      expect(() => listChangedFilesSince(root, bad)).toThrow(/invalid baseRef/);
    }
  });
});

describe('expandOneHopImpact', () => {
  it('adds 1-hop reverse callers/importers of the changed files only', () => {
    const graph = buildWorkflowGraph({
      'routes/tools.ts': "import { dispatch } from '../services/dispatch.js';\nexport function handleRun(a: { cmd: string }) { return dispatch(a.cmd); }\n",
      'services/dispatch.ts': "import { execHelper } from '../lib/shell';\nexport function dispatch(cmd: string) { return execHelper(cmd); }\n",
      'lib/shell.ts': "export const execHelper = (cmd: string) => cmd;\n",
    });
    expect([...expandOneHopImpact(['lib/shell.ts'], graph)].sort()).toEqual(['lib/shell.ts', 'services/dispatch.ts']);
    expect([...expandOneHopImpact(['services/dispatch.ts'], graph)].sort()).toEqual(['routes/tools.ts', 'services/dispatch.ts']);
    expect([...expandOneHopImpact(['routes/tools.ts'], graph)]).toEqual(['routes/tools.ts']);
  });
});

describe('scanWorkflowIncremental', () => {
  it('catches a cross-file taint regression in an unchanged caller when only the callee changed', () => {
    const root = gitRepo(twoHopSafe);
    write(root, 'lib/shell.ts', shellRce);
    const res = scanWorkflowIncremental(root, { changedSince: 'HEAD' });
    expect(res.mode).toBe('incremental');
    expect(res.changedFiles).toEqual(['lib/shell.ts']);
    expect(res.impactedFiles).toEqual(['lib/shell.ts', 'routes/tools.ts']);
    const cross = res.findings.filter((f) => f.ruleId === 'WF-CROSS-FILE-TAINT-RCE');
    expect(cross.map((f) => f.path)).toEqual(['routes/tools.ts']);
    expect(res.verdict).toBe('FAIL_L1');
    expect(res.exitCode).toBe(2);
    // Parity: the full scan reports the same findings for the impacted files.
    const full = scanWorkflowRepo(root).findings.filter((f) => res.impactedFiles.includes(f.path));
    expect(res.findings.map((f) => f.findingId).sort()).toEqual(full.map((f) => f.findingId).sort());
  });

  it('scans nothing and passes when no scannable file changed', () => {
    const root = gitRepo(twoHopSafe);
    write(root, 'README.md', '# docs\n');
    const res = scanWorkflowIncremental(root, { changedSince: 'HEAD' });
    expect(res.changedFiles).toEqual(['README.md']);
    expect(res.impactedFiles).toEqual([]);
    expect(res.findings).toEqual([]);
    expect(res.verdict).toBe('PASS');
  });

  it('serves unchanged files from the content-addressed cache and invalidates dependents', () => {
    const root = gitRepo({ ...twoHopSafe, 'lib/shell.ts': shellRce, 'src/config.ts': lines(`const apiKey = "${FAKE.openai}";`) });
    const cacheDir = tmp('arx-cache-');
    const first = scanWorkflowIncremental(root, { cacheDir });
    expect(first.mode).toBe('full');
    expect(first.cacheHits).toBe(0);
    expect(first.cacheMisses).toBe(first.impactedFiles.length);
    expect(first.findings.length).toBeGreaterThan(0);

    const second = scanWorkflowIncremental(root, { cacheDir });
    expect(second.cacheHits).toBe(first.impactedFiles.length);
    expect(second.cacheMisses).toBe(0);
    expect(second.filesScanned).toBe(0);
    expect(second.findings).toEqual(first.findings);

    // Editing the callee invalidates it AND its caller (dependency-bound key); others stay cached.
    write(root, 'lib/shell.ts', `${shellRce}// touched\n`);
    const third = scanWorkflowIncremental(root, { cacheDir });
    expect(third.cacheMisses).toBe(2);
    expect(third.cacheHits).toBe(first.impactedFiles.length - 2);
    expect(third.findings.map((f) => f.findingId)).toEqual(first.findings.map((f) => f.findingId));

    // A different rule configuration invalidates every entry.
    const fourth = scanWorkflowIncremental(root, { cacheDir, ignorePatterns: ['nothing-matches/**'] });
    expect(fourth.cacheHits).toBe(0);
  });

  it('refuses an in-repo cacheDir in untrusted-repo mode', () => {
    const root = gitRepo(twoHopSafe);
    expect(() => scanWorkflowIncremental(root, { cacheDir: path.join(root, '.arx', 'cache'), trustRepoConfig: false })).toThrow(/inside the scanned repository/);
  });

  it('ignores a corrupt cache index instead of failing', () => {
    const root = gitRepo(twoHopSafe);
    const cacheDir = tmp('arx-cache-');
    writeFileSync(path.join(cacheDir, 'index.json'), '{not json');
    const res = scanWorkflowIncremental(root, { cacheDir });
    expect(res.cacheHits).toBe(0);
    expect(ScanCache.open(cacheDir).size).toBe(res.impactedFiles.length);
  });

  it('grandfathers baseline findings and blocks only newly introduced ones', () => {
    const root = gitRepo({ 'src/config.ts': lines(`const apiKey = "${FAKE.openai}";`, 'export const x = 1;') });
    const legacy = scanWorkflowIncremental(root);
    expect(legacy.verdict).toBe('FAIL_L1');
    const baselinePath = path.join(tmp('arx-bl-'), 'baseline.json');
    writeBaseline(baselinePath, legacy.findings, new Date('2026-01-01T00:00:00Z'));
    expect(loadBaseline(baselinePath).fingerprints).toHaveLength(legacy.findings.length);

    // Same legacy finding (shifted by an inserted line) is grandfathered -> PASS / exit 0.
    write(root, 'src/config.ts', lines('// header', `const apiKey = "${FAKE.openai}";`, 'export const x = 1;'));
    const clean = scanWorkflowIncremental(root, { baseline: baselinePath });
    expect(clean.grandfatheredCount).toBe(legacy.findings.length);
    expect(clean.findings).toEqual([]);
    expect(clean.verdict).toBe('PASS');
    expect(clean.exitCode).toBe(0);

    // A newly introduced secret is the only reported finding.
    write(root, 'src/new.ts', lines(`export const token = "${FAKE.github}";`));
    const dirty = scanWorkflowIncremental(root, { baseline: baselinePath, changedSince: 'HEAD' });
    expect(dirty.findings.map((f) => [f.ruleId, f.path])).toEqual([[R.HARDCODED_SECRET, 'src/new.ts']]);
    expect(dirty.grandfatheredCount).toBe(legacy.findings.length);
    expect(dirty.verdict).toBe('FAIL_L1');
  });

  it('rejects a malformed baseline', () => {
    const p = path.join(tmp('arx-bl-'), 'bad.json');
    writeFileSync(p, JSON.stringify({ schema: 'arx-scan-baseline/v1', fingerprints: [{ ruleId: 'x' }] }));
    expect(() => loadBaseline(p)).toThrow(/malformed fingerprint/);
  });
});

describe('filterNewFindings', () => {
  it('is multiset-based: one baseline fingerprint absorbs one finding', () => {
    const f = { ruleId: 'WF-X', path: 'a.ts', evidence: 'same line' };
    const { newFindings, grandfatheredCount } = filterNewFindings([f, { ...f }], { fingerprints: [fingerprintFinding(f)] });
    expect(grandfatheredCount).toBe(1);
    expect(newFindings).toHaveLength(1);
  });
});

describe('generateInlinePrSuggestions', () => {
  it('emits GitHub suggestion comments + markdown without mutating the repository', () => {
    const files = {
      'src/config.ts': lines('export const region = "us-east-1";', `const apiKey = "${FAKE.openai}";`, 'export default apiKey;'),
      'src/keys.ts': lines('export const keys = {', `  openai: "${FAKE.openai}",`, `  github: "${FAKE.github}",`, '};'),
      'agent.py': lines('"""Agent config."""', 'import json', '', `API_KEY = "${FAKE.github}"`),
      'server.py': lines('mcp.run(transport="sse", host="0.0.0.0")'),
    };
    const { root, cleanup } = makeRepo(files);
    cleanups.push(cleanup);
    const findings = scanWorkflowRepo(root).findings;
    expect(findings.some((f) => f.ruleId === R.HARDCODED_SECRET)).toBe(true);

    const report = generateInlinePrSuggestions(root, findings);
    for (const [rel, text] of Object.entries(files)) expect(readFileSync(path.join(root, rel), 'utf8')).toBe(text);

    const ts = report.suggestions.filter((s) => s.path === 'src/config.ts');
    expect(ts).toHaveLength(1);
    expect(ts[0]).toMatchObject({ path: 'src/config.ts', line: 2, side: 'RIGHT' });
    expect(ts[0]!.start_line).toBeUndefined();
    expect(ts[0]!.body).toContain("```suggestion\nconst apiKey = process.env.API_KEY ?? '';\n```");
    expect(ts[0]!.body).toContain('`WF-HARDCODED-SECRET`');
    expect(ts[0]!.body).toMatch(/Controls: \S+/);

    // Adjacent fixes on consecutive lines become ONE multi-line suggestion.
    const keys = report.suggestions.filter((s) => s.path === 'src/keys.ts');
    expect(keys).toHaveLength(1);
    expect(keys[0]).toMatchObject({ start_line: 2, start_side: 'RIGHT', line: 3, side: 'RIGHT' });
    expect(keys[0]!.body).toContain("```suggestion\n  openai: process.env.OPENAI ?? '',\n  github: process.env.GITHUB ?? '',\n```");

    // `import os` insertion after the docstring is anchored to an existing line and stays a separate, minimal hunk.
    const py = report.suggestions.filter((s) => s.path === 'agent.py');
    expect(py).toHaveLength(2);
    expect(py[0]).toMatchObject({ line: 1, side: 'RIGHT' });
    expect(py[0]!.start_line).toBeUndefined();
    expect(py[0]!.body).toContain('```suggestion\n"""Agent config."""\nimport os\n```');
    expect(py[1]).toMatchObject({ line: 4, side: 'RIGHT' });
    expect(py[1]!.body).toContain('```suggestion\nAPI_KEY = os.environ.get("API_KEY", "")\n```');

    const server = report.suggestions.filter((s) => s.path === 'server.py');
    expect(server).toHaveLength(1);
    expect(server[0]!.body).toContain('`WF-UNSAFE-MCP-TRANSPORT`');
    expect(server[0]!.body).toContain('```suggestion\nmcp.run(transport="stdio", host="127.0.0.1")\n```');

    for (const s of report.suggestions) {
      expect(s.start_line === undefined || s.start_line < s.line).toBe(true);
      expect(s.body).toMatch(/```suggestion\n[\s\S]*\n```$/);
    }
    expect(report.markdown).toContain('### ARX Tier-0 one-click fixes');
    expect(report.markdown).toContain('| `WF-HARDCODED-SECRET` |');
    expect(report.appliedFixes).toHaveLength(5);
    expect(report.markdown).toContain('| `WF-UNSAFE-MCP-TRANSPORT` |');
  });

  it('reports non-mechanical and path-escaping findings as unfixable', () => {
    const { root, cleanup } = makeRepo({ 'a.ts': 'export const a = 1;\n' });
    cleanups.push(cleanup);
    const base: WorkflowFinding = {
      findingId: 'x',
      ruleId: 'WF-CROSS-FILE-TAINT-RCE',
      title: 't',
      severity: 'critical',
      riskClass: 'rce',
      productionRisk: 'rce',
      path: 'a.ts',
      startLine: 1,
      endLine: 1,
      evidence: 'e',
      controlIds: [],
    };
    const report = generateInlinePrSuggestions(root, [base, { ...base, findingId: 'y', ruleId: R.HARDCODED_SECRET, path: '../outside.ts' }]);
    expect(report.suggestions).toEqual([]);
    expect(report.unfixable.map((u) => u.findingId)).toEqual(['x', 'y']);
    expect(report.markdown).toContain('No mechanically fixable');
  });
});
