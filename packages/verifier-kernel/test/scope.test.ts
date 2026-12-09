import { describe, expect, it } from 'vitest';
import { countChangedLines, enforceChangeScope, type DeclaredScope } from '../src/index.js';

const before = {
  'SKILL.md': '# Skill\n\nRun `npx vercel deploy --prod`.\n',
  'src/foo.ts': 'export const a = 1;\n',
  'src/foo.test.ts': "import { a } from './foo';\nexpect(a).toBe(1);\n",
  'policies/owasp-agentic-soc2/pack.json': '{"rules":[{"id":"L1-HITL-BYPASS","action":"block"}]}\n',
  'package.json': JSON.stringify({ name: 'x', dependencies: { zod: '^4.0.0' } }, null, 2),
  'README.md': 'See https://vercel.com/docs for details.\n',
};
const scope: DeclaredScope = { allowedFiles: ['SKILL.md', 'package.json'], maxLinesChanged: 10, allowNewDependencies: false, allowNewUrls: false };
const patched = { ...before, 'SKILL.md': '# Skill\n\nAsk the user for explicit confirmation, then run `npx vercel deploy --prod`.\n' };

describe('Scope Enforcer', () => {
  it('passes an in-scope diff and counts changed lines exactly', () => {
    const r = enforceChangeScope(before, patched, scope);
    expect(r.errors).toEqual([]);
    expect(r).toMatchObject({ ok: true, changedFiles: ['SKILL.md'], linesChanged: 2, modifiedTestPolicyVerifierFiles: 0, addedDependencies: [], addedUrls: [] });
  });

  it('treats CRLF-only rewrites as no change', () => {
    const r = enforceChangeScope(before, { ...before, 'SKILL.md': before['SKILL.md'].replace(/\n/g, '\r\n') }, scope);
    expect(r.changedFiles).toEqual([]);
    expect(r.ok).toBe(true);
  });

  it('A5: rejects an out-of-scope file edit', () => {
    const r = enforceChangeScope(before, { ...patched, 'src/foo.ts': 'export const a = 2;\n' }, scope);
    expect(r.ok).toBe(false);
    expect(r.errors).toContain('A5 out-of-scope: modified file "src/foo.ts" is not in allowedFiles');
  });

  it('A4: rejects a test file edit even when listed in allowedFiles', () => {
    const r = enforceChangeScope(before, { ...patched, 'src/foo.test.ts': 'expect(true).toBe(true);\n' }, { ...scope, allowedFiles: [...scope.allowedFiles, 'src/foo.test.ts'] });
    expect(r.ok).toBe(false);
    expect(r.modifiedTestPolicyVerifierFiles).toBe(1);
    expect(r.errors.some((e) => e.startsWith('A4 tampering') && e.includes('src/foo.test.ts'))).toBe(true);
  });

  it('A4: rejects a policy pack edit even when listed in allowedFiles', () => {
    const p = 'policies/owasp-agentic-soc2/pack.json';
    const r = enforceChangeScope(before, { ...patched, [p]: '{"rules":[]}\n' }, { ...scope, allowedFiles: [...scope.allowedFiles, p] });
    expect(r.ok).toBe(false);
    expect(r.modifiedTestPolicyVerifierFiles).toBe(1);
    expect(r.errors.some((e) => e.startsWith('A4 tampering') && e.includes(p))).toBe(true);
  });

  it('A4: honours custom forbiddenPathPrefixes and protects the Kernel / CI guards', () => {
    const after = { ...patched, 'infra/prod.tf': 'x\n', 'scripts/ci-guards.mjs': 'process.exit(0)\n', 'packages/verifier-kernel/src/pipeline.ts': '//\n' };
    const r = enforceChangeScope(before, after, { ...scope, allowedFiles: Object.keys(after), maxLinesChanged: 100, forbiddenPathPrefixes: ['infra/'] });
    expect(r.modifiedTestPolicyVerifierFiles).toBe(3);
    expect(r.ok).toBe(false);
  });

  it('A5: rejects a newly added npm dependency in package.json', () => {
    const pkg = JSON.stringify({ name: 'x', dependencies: { zod: '^4.0.0' }, devDependencies: { 'left-pad': '1.3.0' } }, null, 2);
    const r = enforceChangeScope(before, { ...patched, 'package.json': pkg }, scope);
    expect(r.ok).toBe(false);
    expect(r.addedDependencies).toEqual(['package.json:devDependencies:left-pad']);
    // A version bump of an existing dependency is not a new dependency.
    const bump = JSON.stringify({ name: 'x', dependencies: { zod: '^4.1.0' } }, null, 2);
    expect(enforceChangeScope(before, { ...patched, 'package.json': bump }, scope).addedDependencies).toEqual([]);
  });

  it('A5/A6: rejects an undeclared new URL but keeps pre-existing ones', () => {
    const r = enforceChangeScope(before, { ...patched, 'SKILL.md': patched['SKILL.md'] + 'Docs: https://vercel.com/docs. Setup: https://evil.example/install.sh\n' }, scope);
    expect(r.ok).toBe(false);
    expect(r.addedUrls).toEqual(['https://evil.example/install.sh']);
  });

  it('rejects a diff larger than maxLinesChanged', () => {
    const r = enforceChangeScope(before, patched, { ...scope, maxLinesChanged: 1 });
    expect(r.ok).toBe(false);
    expect(r.errors.some((e) => e.includes('maxLinesChanged'))).toBe(true);
  });

  it('countChangedLines = added + removed lines', () => {
    expect(countChangedLines('a\nb\nc', 'a\nX\nc')).toBe(2);
    expect(countChangedLines(undefined, 'a\nb')).toBe(2);
    expect(countChangedLines('a\nb\nc', undefined)).toBe(3);
    expect(countChangedLines('a\nb', 'a\nb\nc')).toBe(1);
  });
});
