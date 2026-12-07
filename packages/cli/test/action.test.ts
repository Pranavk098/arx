import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const ACTION_DIR = path.join(REPO_ROOT, '.github', 'actions', 'verify-action');

const FORBIDDEN = ['HIPAA-certified', 'SOC 2 certified', 'SOC2 certified', 'guaranteed compliant', 'legally certified'];
const I3_PATHS = ['.agents/**', '.claude/**', 'AGENTS.md', 'CLAUDE.md', 'mcp.json', 'skillforge.yaml', 'policies/**'];

function read(name: string): string {
  const full = path.join(ACTION_DIR, name);
  expect(existsSync(full)).toBe(true);
  return readFileSync(full, 'utf8');
}

describe('.github/actions/verify-action', () => {
  it('ships action.yml, example-workflow.yml and README.md', () => {
    expect(existsSync(path.join(ACTION_DIR, 'action.yml'))).toBe(true);
    expect(existsSync(path.join(ACTION_DIR, 'example-workflow.yml'))).toBe(true);
    expect(existsSync(path.join(ACTION_DIR, 'README.md'))).toBe(true);
  });

  it('action.yml is a composite action with the required inputs and outputs', () => {
    const yml = read('action.yml');
    expect(yml).toMatch(/using:\s*composite/);
    expect(yml).toContain('paths:');
    expect(yml).toContain('policy-pack:');
    expect(yml).toContain('owasp-agentic-soc2');
    expect(yml).toContain('mode:');
    expect(yml).toContain('harness:');
    expect(yml).toContain('fail-on-warning:');
    expect(yml).toContain('comment-pr:');
    expect(yml).toContain('working-directory:');
    expect(yml).toContain('verdict');
    expect(yml).toContain('exit-code');
    expect(yml).toContain('summary-markdown-path');
    expect(yml).toContain('json-report-path');
  });

  it('references Node 24', () => {
    expect(read('action.yml')).toMatch(/node-version:\s*\n\s*description[\s\S]*?default:\s*'24'/);
    expect(read('action.yml')).toContain("default: '24'");
    expect(read('example-workflow.yml')).toContain("node-version: '24'");
  });

  it('example-workflow enforces the I-3 Capability/Policy PR-only paths filter', () => {
    const yml = read('example-workflow.yml');
    for (const p of I3_PATHS) expect(yml).toContain(p);
    // The gate is scoped to pull_request.paths only — never application code.
    expect(yml).toMatch(/pull_request:\s*\n\s*paths:/);
  });

  it.each(['action.yml', 'example-workflow.yml', 'README.md'])('%s contains zero forbidden warranty strings', (name) => {
    const text = read(name);
    for (const phrase of FORBIDDEN) expect(text).not.toContain(phrase);
  });
});
