/** `skillforge compile <dir...>` — compile SKILLCLASH conflict clusters client-side. */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { compileConflictCluster } from '@skillforge/hardener';
import { runStaticGate } from '@skillforge/static-gate';
import type { CliIo, ExitCode } from '../io.js';
import { loadConfig } from '../config.js';
import { fail, ingestDirs, noSkillsMessage, resolvePath, resolvePolicy, resolveSkillDirs } from './shared.js';

export async function compileCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: { out: { type: 'string' }, json: { type: 'boolean' }, discover: { type: 'boolean' } },
    allowPositionals: true,
  });
  const { config } = loadConfig(io.cwd);
  const dirs = resolveSkillDirs(positionals, { cwd: io.cwd, discover: values.discover, discoveryRoots: config.discoveryRoots });
  if (dirs.length === 0) return fail(io, noSkillsMessage('compile', config.discoveryRoots));

  const { irs, roots } = await ingestDirs(dirs, io.cwd);
  const gate = runStaticGate(irs, { roots, policyPack: resolvePolicy(io.cwd, config.policyPack), allowHosts: config.allowHosts });
  const res = await compileConflictCluster({ irs, conflicts: gate.conflicts, roots });

  const outDir = values.out ? resolvePath(io.cwd, values.out) : path.join(io.cwd, '.skillforge', 'out');
  const written: string[] = [];
  for (const c of res.clusters) {
    const dir = path.join(outDir, c.moduleSlug);
    for (const [rel, content] of Object.entries(c.files)) {
      const full = path.join(dir, ...rel.split('/'));
      mkdirSync(path.dirname(full), { recursive: true });
      writeFileSync(full, content);
      written.push(full);
    }
    const patchFile = path.join(dir, 'hardening-patch.json');
    writeFileSync(patchFile, `${JSON.stringify(c.patch, null, 2)}\n`);
    written.push(patchFile);
  }

  const summary = {
    clusters: res.clusters.map((c) => ({
      moduleSlug: c.moduleSlug,
      members: c.members,
      axes: c.axes,
      localCompileOnly: c.localCompileOnly,
      licenseTier: c.licenseTier,
    })),
    standalone: res.standalone,
    oversized: res.oversized,
    written,
  };

  if (values.json) {
    io.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  } else {
    io.stdout.write(`compiled ${res.clusters.length} cluster(s), ${res.standalone.length} standalone, ${res.oversized.length} oversized\n`);
    for (const c of res.clusters) {
      io.stdout.write(`  cluster ${c.moduleSlug}: [${c.members.join(', ')}]${c.localCompileOnly ? ' (localCompileOnly)' : ''}\n`);
    }
    for (const s of res.standalone) io.stdout.write(`  standalone: ${s} (left untouched)\n`);
  }
  return 0;
}
