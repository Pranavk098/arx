/** `skillforge harden <dir>` — OP-3 + OP-4 + mandatory M6 audit -> overlay patch artifacts. */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { emitRedistributableCopy, hardenSkill, LicenseDistributionError, type HardenSkillResult } from '@skillforge/hardener';
import { ingestSkillDir } from '@skillforge/ir';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

export async function hardenCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      out: { type: 'string' },
      'vendor-map': { type: 'string' },
      redistribute: { type: 'boolean' },
      license: { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  if (positionals.length !== 1) return fail(io, 'harden requires exactly one <dir>');

  const skillDir = resolvePath(io.cwd, positionals[0]!);
  // The CLI has no repo-metadata source for SPDX (frontmatter `license:` is non-authoritative),
  // so redistribution requires the caller to assert the repository license explicitly.
  const ir = await ingestSkillDir(skillDir, { repoSpdx: values.license ?? null });
  const snapshots: Record<string, string> = values['vendor-map']
    ? (JSON.parse(readFileSync(resolvePath(io.cwd, values['vendor-map']), 'utf8')) as Record<string, string>)
    : {};
  const distribution = values.redistribute ? ('redistribute-hardened' as const) : undefined;

  let result: HardenSkillResult;
  try {
    result = await hardenSkill({ ir, skillDir, snapshots, ...(distribution ? { distribution } : {}) });
  } catch (e) {
    if (e instanceof LicenseDistributionError) {
      io.stderr.write(
        `hardening blocked: ${e.message}\n` +
          `License tier "${e.tier}" forbids redistributing hardened bytes. Emit the client-side overlay patch instead (omit --redistribute).\n`,
      );
      return 5;
    }
    throw e;
  }

  const outDir = values.out ? resolvePath(io.cwd, values.out) : path.join(io.cwd, '.skillforge', 'out', ir.identity.slug);
  mkdirSync(outDir, { recursive: true });
  writeFileSync(path.join(outDir, 'skill.patch.json'), `${JSON.stringify(result.clientPatch, null, 2)}\n`);
  writeFileSync(path.join(outDir, 'skill.diff.md'), result.semanticDiff);
  writeFileSync(path.join(outDir, 'hardening-patch.json'), `${JSON.stringify(result.patch, null, 2)}\n`);

  const artifacts = ['skill.patch.json', 'skill.diff.md', 'hardening-patch.json'];
  if (distribution) {
    const copy = emitRedistributableCopy(ir, result.hardenedFiles);
    for (const f of copy.files) {
      const full = path.join(outDir, 'redist', ...f.path.split('/'));
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, f.content);
      artifacts.push(path.join('redist', ...f.path.split('/')));
    }
  }

  if (values.json) {
    io.stdout.write(`${JSON.stringify({ slug: ir.identity.slug, outDir, artifacts, patch: result.patch }, null, 2)}\n`);
  } else {
    io.stdout.write(`hardened ${ir.identity.slug}\n`);
    for (const a of artifacts) io.stdout.write(`  ${a}\n`);
  }
  return 0;
}
