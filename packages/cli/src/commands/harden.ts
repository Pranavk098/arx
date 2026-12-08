/**
 * `skillforge harden <dir>` — OP-3 + OP-4 + mandatory M6 audit -> overlay patch artifacts.
 *
 * `--fetch-urls` fetches every mutable remote reference live (https only, SSRF-guarded, 10 s /
 * 1 MiB caps, UTF-8 text only), feeds the snapshots to OP-3 (so the M6 audit sees every fetched
 * byte) and writes `vendor-map.json` next to `skill.patch.json` for `apply-patch --vendor-map`.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { emitRedistributableCopy, hardenSkill, LicenseDistributionError, PostHardenRejectError, type HardenSkillResult } from '@skillforge/hardener';
import { ingestSkillDir } from '@skillforge/ir';
import type { CliIo, ExitCode } from '../io.js';
import { fetchVendorSnapshots, VendorFetchError } from '../fetch-vendor.js';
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
      'fetch-urls': { type: 'boolean' },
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
  if (values['fetch-urls']) {
    const missing = [...new Set(ir.externalUrls.filter((u) => u.mutableRemoteFetch).map((u) => u.url))].filter((u) => !(u in snapshots));
    try {
      Object.assign(snapshots, await fetchVendorSnapshots(missing, { fetchImpl: io.fetch, resolveHost: io.resolveHost }));
    } catch (e) {
      if (e instanceof VendorFetchError) {
        io.stderr.write(`hardening blocked: fetch refused for ${e.message}\n`);
        return 5;
      }
      throw e;
    }
  }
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
    if (e instanceof PostHardenRejectError) {
      // M6 rejected the hardened artifact (e.g. a fetched snapshot carries a payload): emit nothing.
      io.stderr.write(`hardening blocked: ${e.message}
`);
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
  if (values['fetch-urls']) {
    const sorted = Object.fromEntries(Object.entries(snapshots).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
    writeFileSync(path.join(outDir, 'vendor-map.json'), `${JSON.stringify(sorted, null, 2)}\n`);
    artifacts.push('vendor-map.json');
  }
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
