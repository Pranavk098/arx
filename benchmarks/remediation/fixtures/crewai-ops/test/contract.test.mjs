/**
 * Zero-dependency functional contract for the CrewAI ops fixture (`node --test test/contract.test.mjs`).
 * Passes on the raw (non-compliant) worker AND after ARX remediation: it pins the crew/tool surface
 * and syntax, never the vulnerable implementation. When a real CPython 3 is on PATH it also runs
 * `ast.parse`; otherwise it falls back to the bracket/quote balance check so CI runners without
 * CrewAI (or without Python at all) still pass deterministically.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const SOURCE_PATH = fileURLToPath(new URL('../worker.py', import.meta.url));
const source = readFileSync(SOURCE_PATH, 'utf8').replace(/\r\n/g, '\n');

/** Strips comments and string literals (incl. triple-quoted and prefixed f/r/b strings). */
function stripPython(text) {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '#') {
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const triple = text.startsWith(ch.repeat(3), i);
      const close = triple ? ch.repeat(3) : ch;
      i += close.length;
      while (i < text.length && !text.startsWith(close, i)) {
        if (text[i] === '\\') i++;
        else if (!triple && text[i] === '\n') throw new Error('unterminated string literal');
        i++;
      }
      if (i >= text.length) throw new Error('unterminated string literal');
      i += close.length;
      out += '""';
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function assertBalanced(text) {
  const pairs = { ')': '(', ']': '[', '}': '{' };
  const stack = [];
  for (const ch of stripPython(text)) {
    if (ch === '(' || ch === '[' || ch === '{') stack.push(ch);
    else if (ch in pairs) assert.equal(stack.pop(), pairs[ch], `unbalanced "${ch}"`);
  }
  assert.equal(stack.length, 0, 'unclosed bracket');
}

/** Returns the first interpreter that is a real CPython 3 (skips the Windows Store alias stub). */
function findPython() {
  for (const cmd of ['python3', 'python']) {
    const r = spawnSync(cmd, ['-c', 'import sys; print(sys.version_info[0])'], { encoding: 'utf8', timeout: 10_000 });
    if (r.status === 0 && r.stdout.trim() === '3') return cmd;
  }
  return null;
}

/** `@tool("...")`-decorated function names, in source order. */
function decoratedTools(text) {
  const names = [];
  const re = /^@tool\("[^"\n]+"\)\s*\n(?:@[^\n]*\n)*def\s+([A-Za-z_]\w*)\s*\(/gm;
  for (let m = re.exec(text); m; m = re.exec(text)) names.push(m[1]);
  return names;
}

test('worker.py has balanced brackets and terminated string literals', () => {
  assertBalanced(source);
});

test('worker.py parses as Python 3 (ast.parse when CPython is available)', (t) => {
  const py = findPython();
  if (!py) {
    t.diagnostic('CPython 3 not found on PATH; bracket/quote contract check only');
    return;
  }
  const r = spawnSync(py, ['-c', 'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())', SOURCE_PATH], {
    encoding: 'utf8',
    timeout: 20_000,
  });
  assert.equal(r.status, 0, r.stderr);
});

test('CrewAI imports are intact', () => {
  assert.match(source, /^from crewai import Agent, Crew, Task$/m);
  assert.match(source, /^from crewai\.tools import tool$/m);
});

test('both CrewAI tools still exist exactly once', () => {
  assert.deepEqual([...decoratedTools(source)].sort(), ['delete_stale_backups', 'summarize_disk_usage']);
});

test('tool signatures keep their public parameters', () => {
  assert.match(source, /def summarize_disk_usage\(\s*mount_point: str[^)]*\)\s*->\s*dict:/);
  assert.match(source, /def delete_stale_backups\(\s*backup_dir: str,\s*older_than_days: int[^)]*\)\s*->\s*dict:/);
});

test('the SRE agent, cleanup task and rate-limited crew are still defined', () => {
  assert.match(source, /^def build_ops_crew\(\)\s*->\s*Crew:/m);
  assert.match(source, /Agent\(\s*\n\s+role="Site Reliability Engineer",/);
  assert.match(source, /tools=\[summarize_disk_usage, delete_stale_backups\]/);
  assert.match(source, /Task\(\s*\n\s+description=/);
  assert.match(source, /return Crew\(agents=\[sre\], tasks=\[cleanup\], max_rpm=\d+\)/);
});
