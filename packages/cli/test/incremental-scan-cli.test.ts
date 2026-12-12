/**
 * CLI wiring for the v1.6.0 scale engine: `arx scan --code --changed-since / --cache-dir /
 * --baseline / --write-baseline / --emit-suggestions`, driven through `runCli`.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/index.js';

/** Fake credentials assembled at runtime so no secret-shaped literal lives in this repo. */
const FAKE_OPENAI = 'sk-' + 'test'.repeat(6) + 'FAKE';
const FAKE_GITHUB = 'ghp_' + 'A1'.repeat(18);

const temps: string[] = [];
afterEach(() => {
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

function tmp(prefix: string): string {
  const d = mkdtempSync(path.join(tmpdir(), prefix));
  temps.push(d);
  return d;
}

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
}

function gitRepo(files: Record<string, string>): string {
  const dir = tmp('arx-inc-cli-');
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    writeFileSync(path.join(dir, rel), text);
  }
  git(dir, 'init', '-q', '-b', 'main');
  git(dir, 'config', 'user.email', 'test@arx.local');
  git(dir, 'config', 'user.name', 'ARX Test');
  git(dir, 'config', 'commit.gpgsign', 'false');
  git(dir, 'config', 'core.autocrlf', 'false');
  git(dir, 'add', '.');
  git(dir, 'commit', '-q', '-m', 'base');
  return dir;
}

function captureIo(cwd: string) {
  let stdout = '';
  let stderr = '';
  const io: CliIo = {
    cwd,
    stdout: { write: (s) => void (stdout += s) },
    stderr: { write: (s) => void (stderr += s) },
  };
  return { io, stdout: () => stdout, stderr: () => stderr };
}

interface IncJson {
  verdict: 'PASS' | 'FAIL_L1';
  exitCode: number;
  mode: 'incremental' | 'full';
  changedFiles: string[];
  impactedFiles: string[];
  cacheHits: number;
  cacheMisses: number;
  grandfatheredCount: number;
  findings: { ruleId: string; path: string }[];
}

async function scanJson(cwd: string, ...args: string[]): Promise<{ code: number; json: IncJson; stderr: string }> {
  const cap = captureIo(cwd);
  const code = await runCli(['scan', '--code', '.', '--json', ...args], cap.io);
  return { code, json: cap.stdout() ? (JSON.parse(cap.stdout()) as IncJson) : ({} as IncJson), stderr: cap.stderr() };
}

const legacy = {
  'src/config.ts': `const apiKey = "${FAKE_OPENAI}";\nexport default apiKey;\n`,
  'src/ok.ts': 'export const ok = 1;\n',
};

describe('arx scan --code scale-engine flags', () => {
  it('--write-baseline then --baseline: legacy findings are grandfathered (exit 0), new ones block (exit 2)', async () => {
    const repo = gitRepo(legacy);
    const baseline = path.join(tmp('arx-bl-'), 'baseline.json');

    const first = await scanJson(repo, '--write-baseline', baseline);
    expect(first.code).toBe(2);
    expect(existsSync(baseline)).toBe(true);
    expect(JSON.parse(readFileSync(baseline, 'utf8')).schema).toBe('arx-scan-baseline/v1');

    const clean = await scanJson(repo, '--baseline', baseline);
    expect(clean.code).toBe(0);
    expect(clean.json.verdict).toBe('PASS');
    expect(clean.json.findings).toEqual([]);
    expect(clean.json.grandfatheredCount).toBe(1);

    writeFileSync(path.join(repo, 'src/new.ts'), `export const token = "${FAKE_GITHUB}";\n`);
    const pr = await scanJson(repo, '--baseline', baseline, '--changed-since', 'main');
    expect(pr.code).toBe(2);
    expect(pr.json.mode).toBe('incremental');
    expect(pr.json.changedFiles).toEqual(['src/new.ts']);
    expect(pr.json.impactedFiles).toEqual(['src/new.ts']);
    expect(pr.json.findings.map((f) => [f.ruleId, f.path])).toEqual([['WF-HARDCODED-SECRET', 'src/new.ts']]);
  });

  it('--cache-dir reports cache hits on the second run', async () => {
    const repo = gitRepo(legacy);
    const cacheDir = tmp('arx-cache-');
    const a = await scanJson(repo, '--cache-dir', cacheDir);
    expect(a.json.cacheMisses).toBe(2);
    expect(a.json.cacheHits).toBe(0);
    const b = await scanJson(repo, '--cache-dir', cacheDir);
    expect(b.json.cacheHits).toBe(2);
    expect(b.json.cacheMisses).toBe(0);
    expect(b.json.findings).toEqual(a.json.findings);
    expect(b.code).toBe(2);
  });

  it('--emit-suggestions writes GitHub review-comment JSON (or markdown for .md) without touching the repo', async () => {
    const repo = gitRepo(legacy);
    const out = tmp('arx-sug-');
    const jsonPath = path.join(out, 'suggestions.json');
    const mdPath = path.join(out, 'suggestions.md');
    await scanJson(repo, '--emit-suggestions', jsonPath);
    const cap = captureIo(repo);
    await runCli(['scan', '--code', '.', '--emit-suggestions', mdPath], cap.io);

    const report = JSON.parse(readFileSync(jsonPath, 'utf8')) as { suggestions: { path: string; line: number; side: string; body: string }[] };
    expect(report.suggestions).toHaveLength(1);
    expect(report.suggestions[0]).toMatchObject({ path: 'src/config.ts', line: 1, side: 'RIGHT' });
    expect(report.suggestions[0]!.body).toContain("```suggestion\nconst apiKey = process.env.API_KEY ?? '';\n```");
    expect(readFileSync(mdPath, 'utf8')).toContain('### ARX Tier-0 one-click fixes');
    expect(readFileSync(path.join(repo, 'src/config.ts'), 'utf8')).toBe(legacy['src/config.ts']);
    expect(git(repo, 'status', '--porcelain')).toBe('');
  });

  it('prints incremental metrics in the human table and rejects unsafe combinations', async () => {
    const repo = gitRepo(legacy);
    writeFileSync(path.join(repo, 'src/ok.ts'), 'export const ok = 2;\n');
    const cap = captureIo(repo);
    const code = await runCli(['scan', '--code', '.', '--changed-since', 'HEAD'], cap.io);
    expect(code).toBe(0);
    expect(cap.stdout()).toContain('incremental scan: 1 changed, 1 impacted file(s)');

    const bad = captureIo(repo);
    expect(await runCli(['scan', '--code', '.', '--changed-since', '--upload-pack=x'], bad.io)).not.toBe(0);
    const combo = captureIo(repo);
    expect(await runCli(['scan', '--code', '.', '--changed-since', 'HEAD', '--write-baseline', path.join(tmp('x-'), 'b.json')], combo.io)).not.toBe(0);
    expect(combo.stderr()).toContain('--write-baseline');
  });
});
