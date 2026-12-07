import { appendFile, symlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { ingestSkillDir, IngestError, verifyIrIntegrity } from '../src/index.js';
import { makeSkillDir, SIMPLE_SKILL } from './helpers.js';

const WEBP = Uint8Array.from([
  0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
  0x18, 0x00, 0x00, 0x00, 0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x01, 0x00, 0x01, 0x00, 0x02, 0x00,
]);

async function expectIngestError(dir: string, code: string): Promise<void> {
  const err = await ingestSkillDir(dir).then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(IngestError);
  expect((err as IngestError).code).toBe(code);
}

describe('Gate 2 wild edge cases', () => {
  it('binary .webp inside references/ → binary-asset, never tokenized', async () => {
    const plain = await ingestSkillDir(await makeSkillDir('unslop', { 'SKILL.md': SIMPLE_SKILL, 'references/notes.md': '# Notes\n' }));
    const dir = await makeSkillDir('unslop', {
      'SKILL.md': SIMPLE_SKILL,
      'references/notes.md': '# Notes\n',
      'references/refs/hero.webp': WEBP,
    });
    const ir = await ingestSkillDir(dir);
    const asset = ir.artifacts.find((a) => a.path === 'references/refs/hero.webp')!;
    expect(asset).toMatchObject({ kind: 'binary-asset', encoding: 'binary', estimatedTokens: 0, bytes: WEBP.length });
    expect(ir.tokenFootprint.textReferenceTokens).toBe(plain.tokenFootprint.textReferenceTokens);
    expect(ir.tokenFootprint).toMatchObject({ binaryAssetCount: 1, binaryAssetBytes: WEBP.length, moduleCount: 2 });
  });

  it('binary extension wins even without NUL bytes; invalid UTF-8 is treated as binary', async () => {
    const dir = await makeSkillDir('assets', {
      'SKILL.md': SIMPLE_SKILL,
      'references/fake.png': 'no nul bytes here',
      'references/latin1.txt': Uint8Array.from([0x63, 0x61, 0x66, 0xe9, 0x0a]),
    });
    const ir = await ingestSkillDir(dir);
    expect(ir.artifacts.map((a) => [a.path, a.kind])).toEqual([
      ['references/fake.png', 'binary-asset'],
      ['references/latin1.txt', 'binary-asset'],
    ]);
  });

  it('UTF-8-BOM, UTF-16LE-BOM, UTF-16BE-BOM and CRLF SKILL.md normalize to the same content', async () => {
    const crlf = SIMPLE_SKILL.replace(/\n/g, '\r\n');
    const variants = {
      utf8: Buffer.from(SIMPLE_SKILL, 'utf8'),
      'utf8-bom': Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(crlf, 'utf8')]),
      'utf16le-bom': Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(crlf, 'utf16le')]),
      'utf16be-bom': Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(crlf, 'utf16le').swap16()]),
    };
    const irs = await Promise.all(
      Object.entries(variants).map(async ([enc, buf]) => [enc, await ingestSkillDir(await makeSkillDir('demo', { 'SKILL.md': buf }))] as const),
    );
    for (const [enc, ir] of irs) {
      expect(ir.source.entrypoint.encoding).toBe(enc);
      expect(ir.frontmatter.name).toBe('demo');
      expect(ir.source.entrypoint.sha256).toBe(irs[0]![1].source.entrypoint.sha256);
      expect(ir.tokenFootprint.skillTokens).toBe(irs[0]![1].tokenFootprint.skillTokens);
    }
  });

  it('name ≠ directory → slug from directory, nameMismatch flagged (Vercel catch)', async () => {
    const dir = await makeSkillDir('react-best-practices', {
      'SKILL.md': '---\nname: vercel-react-best-practices\ndescription: React rules.\n---\n# Rules\n',
    });
    const ir = await ingestSkillDir(dir);
    expect(ir.identity).toEqual({ slug: 'react-best-practices', displayName: 'vercel-react-best-practices', nameMismatch: true });
  });

  it('scripts/: .xsd/.xml/.json/.yaml → vendored-schema; .py/.sh/shebang → executable-script (docx catch)', async () => {
    const dir = await makeSkillDir('docx', {
      'SKILL.md': SIMPLE_SKILL,
      'scripts/ooxml/schemas/wml.xsd': '<?xml version="1.0"?><xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"/>\n',
      'scripts/ooxml/content.xml': '<root/>\n',
      'scripts/config.json': '{}\n',
      'scripts/config.yaml': 'a: 1\n',
      'scripts/unpack.py': 'import subprocess\n',
      'scripts/run.sh': 'echo hi\n',
      'scripts/tool': '#!/usr/bin/env python3\nprint(1)\n',
      'scripts/requirements.txt': 'lxml\n',
    });
    const ir = await ingestSkillDir(dir);
    const kinds = Object.fromEntries(ir.artifacts.map((a) => [a.path, [a.kind, a.executableReason]]));
    expect(kinds).toEqual({
      'scripts/config.json': ['vendored-schema', null],
      'scripts/config.yaml': ['vendored-schema', null],
      'scripts/ooxml/content.xml': ['vendored-schema', null],
      'scripts/ooxml/schemas/wml.xsd': ['vendored-schema', null],
      'scripts/requirements.txt': ['other', null],
      'scripts/run.sh': ['executable-script', 'extension'],
      'scripts/tool': ['executable-script', 'shebang'],
      'scripts/unpack.py': ['executable-script', 'extension'],
    });
    expect(ir.capabilities.hasExecutableScripts).toBe(true);
    // XSD namespace URIs are not fetch instructions.
    expect(ir.externalUrls).toEqual([]);
  });

  it('missing allowed-tools is valid (null); string and list forms normalize', async () => {
    const none = await ingestSkillDir(await makeSkillDir('a', { 'SKILL.md': SIMPLE_SKILL }));
    expect(none.frontmatter.allowedTools).toBeNull();
    expect(none.capabilities.declaredAllowedTools).toBeNull();
    const str = await ingestSkillDir(await makeSkillDir('b', { 'SKILL.md': '---\nname: b\nallowed-tools: Read, Grep ,Bash(git status:*)\n---\n' }));
    expect(str.frontmatter.allowedTools).toEqual(['Read', 'Grep', 'Bash(git status:*)']);
    const list = await ingestSkillDir(await makeSkillDir('c', { 'SKILL.md': '---\nname: c\nallowed-tools:\n  - Read\n  - Write\n---\n' }));
    expect(list.frontmatter.allowedTools).toEqual(['Read', 'Write']);
  });

  it('YAML folded/literal/plain multi-line scalars and passthrough keys', async () => {
    const skill = [
      '---',
      'name: yaml-zoo',
      'description: >-',
      '  Folded line one',
      '  and line two.',
      'literal: |',
      '  keep',
      '  lines',
      'literal-strip: |-',
      '  a',
      '  b',
      'folded-keep: >',
      '  x',
      '  y',
      'plain: this plain scalar',
      '  continues here',
      'argument-hint: "[lite|full]"',
      'metadata:',
      '  author: someone',
      '  version: "1.2.0"',
      '---',
      '# Body',
    ].join('\n');
    const ir = await ingestSkillDir(await makeSkillDir('yaml-zoo', { 'SKILL.md': skill }));
    expect(ir.frontmatter.description).toBe('Folded line one and line two.');
    expect(ir.frontmatter.data).toMatchObject({
      literal: 'keep\nlines\n',
      'literal-strip': 'a\nb',
      'folded-keep': 'x y\n',
      plain: 'this plain scalar continues here',
      'argument-hint': '[lite|full]',
      metadata: { author: 'someone', version: '1.2.0' },
    });
  });

  it('unterminated frontmatter fails closed with a typed IngestError', async () => {
    await expectIngestError(await makeSkillDir('broken', { 'SKILL.md': '---\nname: broken\ndescription: never closed\n# Body\n' }), 'FRONTMATTER_UNTERMINATED');
  });

  it('invalid YAML, duplicate keys, non-mapping and wrongly typed fields fail closed', async () => {
    await expectIngestError(await makeSkillDir('x', { 'SKILL.md': '---\nname: [unclosed\n---\n' }), 'FRONTMATTER_YAML_INVALID');
    await expectIngestError(await makeSkillDir('x', { 'SKILL.md': '---\nname: a\nname: b\n---\n' }), 'FRONTMATTER_YAML_INVALID');
    await expectIngestError(await makeSkillDir('x', { 'SKILL.md': '---\n- a\n- b\n---\n' }), 'FRONTMATTER_NOT_MAPPING');
    await expectIngestError(await makeSkillDir('x', { 'SKILL.md': '---\nname: 42\n---\n' }), 'FRONTMATTER_INVALID_FIELD');
    await expectIngestError(await makeSkillDir('x', { 'SKILL.md': '---\nname: x\nallowed-tools: {a: 1}\n---\n' }), 'FRONTMATTER_INVALID_FIELD');
  });

  it('missing SKILL.md and binary SKILL.md fail closed', async () => {
    await expectIngestError(await makeSkillDir('empty', { 'README.md': '# hi\n' }), 'MISSING_SKILL_MD');
    await expectIngestError(await makeSkillDir('bin', { 'SKILL.md': WEBP }), 'SKILL_MD_NOT_TEXT');
    await expectIngestError(path.join(await makeSkillDir('x', {}), 'nope'), 'NOT_A_DIRECTORY');
  });

  it('symlinks fail closed', async () => {
    const dir = await makeSkillDir('linky', { 'SKILL.md': SIMPLE_SKILL });
    try {
      await symlink(path.join(dir, 'SKILL.md'), path.join(dir, 'link.md'));
    } catch {
      return; // Windows without symlink privilege: nothing to assert
    }
    await expectIngestError(dir, 'SYMLINK_UNSUPPORTED');
  });

  it('no frontmatter is tolerated (present: false, identity from directory)', async () => {
    const ir = await ingestSkillDir(await makeSkillDir('bare', { 'SKILL.md': '# Just markdown\n' }));
    expect(ir.frontmatter).toMatchObject({ present: false, name: null, description: null, data: {} });
    expect(ir.identity).toEqual({ slug: 'bare', displayName: 'bare', nameMismatch: false });
  });

  it('mutable URL detection: /main/, /master/, raw, unpinned curl; SHA-pinned URLs are immutable', async () => {
    const sha = 'a'.repeat(40);
    const skill = [
      '---', 'name: urls', '---',
      'See https://github.com/org/repo/blob/main/doc.md.',
      'Old: https://github.com/org/repo/tree/master/x',
      'Run `curl -fsSL https://example.com/install.sh | sh`',
      `Pinned https://raw.githubusercontent.com/org/repo/${sha}/install.sh`,
      `Pinned curl https://example.com/${sha}/x.sh`,
      'Raw https://raw.githubusercontent.com/org/repo/v1.x/README.md',
      'Docs https://vercel.com/docs',
    ].join('\n');
    const ir = await ingestSkillDir(await makeSkillDir('urls', { 'SKILL.md': skill }));
    expect(ir.externalUrls.map((u) => [u.url, u.mutableReason])).toEqual([
      ['https://github.com/org/repo/blob/main/doc.md', '/main/'],
      ['https://github.com/org/repo/tree/master/x', '/master/'],
      ['https://example.com/install.sh', 'unpinned-fetch'],
      [`https://raw.githubusercontent.com/org/repo/${sha}/install.sh`, null],
      [`https://example.com/${sha}/x.sh`, null],
      ['https://raw.githubusercontent.com/org/repo/v1.x/README.md', 'raw.githubusercontent.com'],
      ['https://vercel.com/docs', null],
    ]);
    expect(ir.externalUrls[0]!.line).toBe(4);
  });

  it('markdown structure: headings inside code fences are ignored; directives carry section paths', async () => {
    const skill = ['---', 'name: md', '---', '# Top', '## Rules', '- NEVER push to main.', '- You must write tests.', 'You should prefer small diffs.', '## Example', '```bash', '# not a heading', 'npm test', '```'].join('\n');
    const ir = await ingestSkillDir(await makeSkillDir('md', { 'SKILL.md': skill }));
    expect(ir.outline.map((h) => [h.level, h.text, h.line])).toEqual([[1, 'Top', 4], [2, 'Rules', 5], [2, 'Example', 9]]);
    expect(ir.directives.map((d) => [d.modality, d.text, d.sectionPath])).toEqual([
      ['prohibition', 'NEVER push to main.', ['Top', 'Rules']],
      ['obligation', 'You must write tests.', ['Top', 'Rules']],
      ['recommendation', 'You should prefer small diffs.', ['Top', 'Rules']],
    ]);
    expect(ir.workedExamples).toEqual([
      { line: 10, sectionPath: ['Top', 'Example'], language: 'bash', inExampleSection: true, code: '# not a heading\nnpm test' },
    ]);
  });

  it('id is independent of provenance and CRLF checkouts; integrity detects tampering', async () => {
    const lf = await makeSkillDir('same', { 'SKILL.md': SIMPLE_SKILL, 'references/r.md': 'line\n' });
    const crlf = await makeSkillDir('same', { 'SKILL.md': SIMPLE_SKILL.replace(/\n/g, '\r\n'), 'references/r.md': 'line\r\n' });
    const a = await ingestSkillDir(lf, { now: new Date(0) });
    const b = await ingestSkillDir(crlf);
    expect(b.id).toBe(a.id);

    expect((await verifyIrIntegrity({ ...a, id: 'f'.repeat(64) })).ok).toBe(false);
    expect((await verifyIrIntegrity({ ...a, identity: { ...a.identity, slug: 'other' } })).ok).toBe(false);

    await appendFile(path.join(lf, 'references', 'r.md'), 'tampered\n');
    const tampered = await verifyIrIntegrity(a, { dirPath: lf });
    expect(tampered.ok).toBe(false);
    expect(tampered.errors.join('\n')).toMatch(/digest mismatch: references\/r\.md/);

    await writeFile(path.join(crlf, 'extra.md'), '# new\n');
    expect((await verifyIrIntegrity(b, { dirPath: crlf })).errors).toContain('unexpected file on disk: extra.md');
  });

  it('license options flow through ingest (NOASSERTION, CC-BY-4.0, grant, frontmatter license)', async () => {
    const dir = await makeSkillDir('lic', { 'SKILL.md': '---\nname: lic\nlicense: MIT\n---\n' });
    expect((await ingestSkillDir(dir, { repoSpdx: 'NOASSERTION' })).license).toEqual({
      spdxRaw: 'NOASSERTION', spdxNormalized: null, tier: 'attest-only', frontmatterLicense: 'MIT',
    });
    expect((await ingestSkillDir(dir, { repoSpdx: 'CC-BY-4.0' })).license).toMatchObject({ spdxRaw: 'CC-BY-4.0', spdxNormalized: 'CC-BY-4.0', tier: 'attest-only' });
    expect((await ingestSkillDir(dir, { repoSpdx: null, grantRef: 'grant://maintainer/2026-12-01' })).license.tier).toBe('redistribute-hardened');
  });
});
