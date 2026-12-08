/** `skillforge activate <dir...> --harness <claude|opencode>` — explicit-invocation activation index. */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { generateActivationConfig, HARNESS_TARGETS, type ActivationHarness } from '@skillforge/hardener';
import type { CliIo, ExitCode } from '../io.js';
import { loadConfig } from '../config.js';
import { fail, ingestDirs, noSkillsMessage, resolvePath, resolveSkillDirs } from './shared.js';

export async function activateCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      harness: { type: 'string' },
      recall: { type: 'string' },
      out: { type: 'string' },
      json: { type: 'boolean' },
      discover: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  const { config } = loadConfig(io.cwd);
  const dirs = resolveSkillDirs(positionals, { cwd: io.cwd, discover: values.discover, discoveryRoots: config.discoveryRoots });
  if (dirs.length === 0) return fail(io, noSkillsMessage('activate', config.discoveryRoots));
  const harnessArg = values.harness ?? config.harness;
  if (harnessArg !== 'claude' && harnessArg !== 'opencode') {
    return fail(io, 'activate requires --harness <claude|opencode> (or harness: in skillforge.yaml)');
  }
  const harness: ActivationHarness = harnessArg;

  const recall = values.recall === undefined ? undefined : Number(values.recall);
  if (values.recall !== undefined && !Number.isFinite(recall)) return fail(io, '--recall must be a number');

  const { irs } = await ingestDirs(dirs, io.cwd);
  const recallMap = recall === undefined ? undefined : Object.fromEntries(irs.map((ir) => [ir.identity.slug, recall]));
  const cfg = await generateActivationConfig({ irs, harness, recall: recallMap });

  const outFile = values.out ? resolvePath(io.cwd, values.out) : path.join(io.cwd, HARNESS_TARGETS[harness].path);
  for (const f of cfg.files) {
    mkdirSync(path.dirname(outFile), { recursive: true });
    writeFileSync(outFile, f.content);
  }

  if (values.json) {
    io.stdout.write(`${JSON.stringify(cfg, null, 2)}\n`);
  } else {
    io.stdout.write(`activation index (${cfg.harness} ${cfg.harnessVersion}) -> ${outFile}\n`);
    io.stdout.write(`  ${cfg.entries.length} skill(s) indexed (explicit-invocation-only)\n`);
    for (const e of cfg.entries) io.stdout.write(`  ${e.slug} -> ${e.invoke}\n`);
  }
  return 0;
}
