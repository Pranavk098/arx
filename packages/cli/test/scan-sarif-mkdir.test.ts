/**
 * H3-MINI-FIX — `arx scan` must create the parent directories of its output artifacts
 * (`--sarif`, `--out`, `--graph`, `--emit-suggestions`, `--emit-cedar`): on a fresh repo
 * the target folder (e.g. `.arx/`) usually does not exist yet, and the write used to fail
 * with ENOENT.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli, type CliIo } from '../src/index.js';

const temps: string[] = [];
afterEach(() => {
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

/** A fresh repo with one clean source file and no `.arx/` folder. */
function freshRepo(): string {
  const dir = mkdtempSync(path.join(tmpdir(), 'arx-sarif-mkdir-'));
  temps.push(dir);
  mkdirSync(path.join(dir, 'src'), { recursive: true });
  writeFileSync(path.join(dir, 'src', 'app.ts'), 'export const answer = 42;\n');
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

describe('arx scan --code creates missing output folders', () => {
  it('writes --sarif and --out into a nested .arx/ folder that does not exist yet', async () => {
    const repo = freshRepo();
    expect(existsSync(path.join(repo, '.arx'))).toBe(false);

    const cap = captureIo(repo);
    const code = await runCli(
      ['scan', '--code', '.', '--sarif', '.arx/nested/code-gate.sarif', '--out', '.arx/nested/out.json', '--json'],
      cap.io,
    );

    expect(cap.stderr()).toBe('');
    expect(code).toBe(0);

    const sarif = JSON.parse(readFileSync(path.join(repo, '.arx', 'nested', 'code-gate.sarif'), 'utf8')) as {
      version: string;
      runs: unknown[];
    };
    expect(sarif.version).toBe('2.1.0');
    expect(Array.isArray(sarif.runs)).toBe(true);

    const report = JSON.parse(readFileSync(path.join(repo, '.arx', 'nested', 'out.json'), 'utf8')) as {
      verdict: string;
      filesScanned: number;
    };
    expect(report.verdict).toBe('PASS');
    expect(report.filesScanned).toBeGreaterThan(0);
  });

  it('creates the parent folders of --graph, --emit-suggestions and --emit-cedar too', async () => {
    const repo = freshRepo();

    const cap = captureIo(repo);
    const code = await runCli(
      [
        'scan',
        '--code',
        '.',
        '--graph',
        '.arx/deep/graph.json',
        '--emit-suggestions',
        '.arx/deep/suggestions.json',
        '--emit-cedar',
        '.arx/deep/policy.cedar',
        '--json',
      ],
      cap.io,
    );

    expect(cap.stderr()).toBe('');
    expect(code).toBe(0);
    expect(existsSync(path.join(repo, '.arx', 'deep', 'graph.json'))).toBe(true);
    expect(existsSync(path.join(repo, '.arx', 'deep', 'suggestions.json'))).toBe(true);
    expect(existsSync(path.join(repo, '.arx', 'deep', 'policy.cedar'))).toBe(true);
    expect(readFileSync(path.join(repo, '.arx', 'deep', 'policy.cedar'), 'utf8')).toContain('permit');
  });
});
