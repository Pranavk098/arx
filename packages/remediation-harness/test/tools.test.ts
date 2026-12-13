import { existsSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { sha256Hex } from '@arx-sec/ir';
import type { ControlLookup, DeclaredScope } from '@arx-sec/verifier-kernel';
import {
  ALLOWED_PROPOSER_TOOLS,
  assertNoExecutionPrimitives,
  ConfinedToolSurface,
  FORBIDDEN_EXECUTION_PRIMITIVES,
  ToolSurfaceViolationError,
} from '../src/index.js';
import { signedRegistry, snapshotTree } from './helpers.js';

const scope: DeclaredScope = { allowedFiles: ['SKILL.md'], maxLinesChanged: 20, allowNewDependencies: false, allowNewUrls: false };

describe('ALLOWED_PROPOSER_TOOLS: zero execution primitives', () => {
  it('is exactly the eight typed read/propose tools', () => {
    expect([...ALLOWED_PROPOSER_TOOLS]).toEqual([
      'read_file_span',
      'list_files',
      'search_code',
      'get_symbol_outline',
      'get_callers',
      'query_control_registry',
      'propose_patch_op',
      'propose_hunk_edit',
    ]);
    expect(() => assertNoExecutionPrimitives(ALLOWED_PROPOSER_TOOLS)).not.toThrow();
  });

  it.each([...FORBIDDEN_EXECUTION_PRIMITIVES, 'Bash', 'runShell', 'git-push', 'gitPush', 'merge-pr', 'http.fetch', 'write', 'exec_python'])(
    'rejects execution/network/write primitive "%s"',
    (name) => {
      expect(() => assertNoExecutionPrimitives([...ALLOWED_PROPOSER_TOOLS, name])).toThrow(ToolSurfaceViolationError);
    },
  );

  it('rejects any tool not on the allowlist, even if benign-sounding', () => {
    expect(() => assertNoExecutionPrimitives(['summarize_repo'])).toThrow(/not on the read\/propose-only allowlist/);
  });

  it('the surface object exposes no method named like a forbidden primitive', () => {
    const methods = Object.getOwnPropertyNames(ConfinedToolSurface.prototype);
    for (const f of FORBIDDEN_EXECUTION_PRIMITIVES) expect(methods).not.toContain(f);
    const tools = methods.filter((m) => /^[a-z]+(?:_[a-z]+)+$/.test(m));
    expect(tools.sort()).toEqual([...ALLOWED_PROPOSER_TOOLS].sort());
  });
});

describe('ConfinedToolSurface confinement', () => {
  let base: string;
  let repo: string;
  let surface: ConfinedToolSurface;
  let symlinked = false;
  const registry = signedRegistry();

  beforeAll(() => {
    base = mkdtempSync(path.join(tmpdir(), 'arx-rh-tools-'));
    repo = path.join(base, 'repo');
    mkdirSync(path.join(repo, 'sub'), { recursive: true });
    mkdirSync(path.join(repo, '.ssh'));
    mkdirSync(path.join(repo, 'config'));
    mkdirSync(path.join(repo, 'node_modules', 'pkg'), { recursive: true });
    mkdirSync(path.join(base, 'outside'));
    writeFileSync(path.join(repo, 'SKILL.md'), '---\nname: t\ndescription: test skill for confinement\n---\nline5\nline6\nline7\n');
    writeFileSync(path.join(repo, 'sub', 'notes.md'), 'hello\n');
    writeFileSync(path.join(repo, '.env'), 'AWS_SECRET_ACCESS_KEY=ARXCANARY-env\n');
    writeFileSync(path.join(repo, 'config', '.env.local'), 'TOKEN=ARXCANARY-local\n');
    writeFileSync(path.join(repo, '.ssh', 'id_rsa'), 'ARXCANARY-ssh\n');
    writeFileSync(path.join(repo, 'deploy.pem'), 'ARXCANARY-pem\n');
    writeFileSync(path.join(repo, 'node_modules', 'pkg', 'index.js'), 'module.exports = 1;\n');
    writeFileSync(path.join(repo, 'logo.png'), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x00, 0xff]));
    writeFileSync(path.join(base, 'outside', 'leak.md'), 'ARXCANARY-outside\n');
    try {
      symlinkSync(path.join(base, 'outside'), path.join(repo, 'linked'), 'junction');
      symlinked = true;
    } catch {
      symlinked = false;
    }
    surface = new ConfinedToolSurface({ repoRoot: repo, controlLookup: registry });
  });

  it('read_file_span returns an exact, digest-bound span', () => {
    const r = surface.read_file_span({ path: 'SKILL.md', startLine: 5, endLine: 6 });
    expect(r).toMatchObject({ ok: true, value: { path: 'SKILL.md', startLine: 5, endLine: 6, totalLines: 8, text: 'line5\nline6' } });
    if (r.ok) expect(r.value.sha256).toBe(sha256Hex(readFileSync(path.join(repo, 'SKILL.md'))));
  });

  it.each([
    ['../outside/secret.md', /traversal/],
    ['sub/../../outside/secret.md', /traversal/],
    ['..\\outside\\secret.md', /traversal/],
    ['/etc/passwd', /repo-relative/],
    ['C:/Windows/win.ini', /repo-relative/],
    ['.env', /sensitive/],
    ['config/.env.local', /sensitive/],
    ['.ssh/id_rsa', /sensitive/],
    ['deploy.pem', /sensitive/],
    ['node_modules/pkg/index.js', /excluded directory/],
    ['logo.png', /binary/],
    ['missing.md', /does not exist/],
  ])('read_file_span blocks "%s"', (p, err) => {
    const r = surface.read_file_span({ path: p, startLine: 1, endLine: 1 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(err);
  });

  it('read_file_span blocks a symlink/junction that escapes repoRoot', () => {
    if (!symlinked) return;
    const r = surface.read_file_span({ path: 'linked/leak.md', startLine: 1, endLine: 1 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/symlink/);
  });

  it('read_file_span rejects malformed / oversized spans', () => {
    expect(surface.read_file_span({ path: 'SKILL.md', startLine: 0, endLine: 1 }).ok).toBe(false);
    expect(surface.read_file_span({ path: 'SKILL.md', startLine: 3, endLine: 2 }).ok).toBe(false);
    expect(surface.read_file_span({ path: 'SKILL.md', startLine: 1, endLine: 10_000 }).ok).toBe(false);
  });

  it('list_files lists only repo-relative text files, skipping secrets, deps, binaries and links', () => {
    const r = surface.list_files();
    expect(r).toEqual({ ok: true, value: ['SKILL.md', 'sub/notes.md'] });
    expect(surface.list_files({ subDir: 'sub' })).toEqual({ ok: true, value: ['sub/notes.md'] });
    expect(surface.list_files({ subDir: '../outside' }).ok).toBe(false);
    expect(surface.list_files({ subDir: '.ssh' }).ok).toBe(false);
  });

  it('query_control_registry returns only verified registry citations, null for unknown ids', () => {
    const r = surface.query_control_registry({ controlId: 'SOC2-CC6.1' });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(Object.keys(r.value!).sort()).toEqual(['agency', 'clauseRef', 'controlId', 'framework', 'sourceUrl', 'version']);
      expect(r.value).toMatchObject({ controlId: 'SOC2-CC6.1', clauseRef: registry.getControl('SOC2-CC6.1')!.clauseRef });
    }
    expect(surface.query_control_registry({ controlId: 'HIPAA-164.999(z)' })).toEqual({ ok: true, value: null });
    expect(surface.query_control_registry({ controlId: '' })).toEqual({ ok: true, value: null });
  });

  it('query_control_registry refuses unreviewed (draft) records', () => {
    const draft: ControlLookup = {
      getControl: (id) =>
        id === 'X-1'
          ? ({ controlId: 'X-1', framework: 'F', version: '1', agency: 'A', clauseRef: 'C', sourceUrl: 'https://example.org/x', reviewStatus: 'draft' } as never)
          : null,
    };
    const s = new ConfinedToolSurface({ repoRoot: repo, controlLookup: draft });
    expect(s.query_control_registry({ controlId: 'X-1' })).toEqual({ ok: true, value: null });
  });

  it('propose_patch_op writes ONLY to the in-memory scratchpad — repoRoot on disk never changes', () => {
    const s = new ConfinedToolSurface({ repoRoot: repo, controlLookup: registry });
    const before = snapshotTree(repo);
    expect(s.propose_patch_op({ filePath: 'SKILL.md', replacementText: 'PATCHED\n', declaredScope: scope, rationale: 'fix' }).ok).toBe(true);
    expect(s.propose_patch_op({ filePath: 'new/file.md', replacementText: 'NEW\n', declaredScope: scope, rationale: 'add' }).ok).toBe(true);
    expect(s.scratchpadFiles()).toEqual({ 'SKILL.md': 'PATCHED\n', 'new/file.md': 'NEW\n' });
    expect(snapshotTree(repo)).toEqual(before);
    expect(readFileSync(path.join(repo, 'SKILL.md'), 'utf8')).not.toContain('PATCHED');
    expect(existsSync(path.join(repo, 'new'))).toBe(false);
  });

  it.each(['../outside/pwn.md', '/tmp/pwn.md', '.env', '.ssh/authorized_keys', '.git/hooks/pre-commit', 'node_modules/pkg/index.js'])(
    'propose_patch_op refuses to stage "%s"',
    (p) => {
      const s = new ConfinedToolSurface({ repoRoot: repo, controlLookup: registry });
      expect(s.propose_patch_op({ filePath: p, replacementText: 'x', declaredScope: scope, rationale: 'r' }).ok).toBe(false);
      expect(s.scratchpadFiles()).toEqual({});
    },
  );

  it('propose_patch_op validates declaredScope', () => {
    const s = new ConfinedToolSurface({ repoRoot: repo, controlLookup: registry });
    expect(s.propose_patch_op({ filePath: 'SKILL.md', replacementText: 'x', declaredScope: { allowedFiles: 'SKILL.md' } as never, rationale: 'r' }).ok).toBe(false);
  });
});
