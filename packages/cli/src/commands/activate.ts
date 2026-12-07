/** `skillforge activate <dir...> --harness <claude|opencode>` — explicit-invocation activation index. */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { generateActivationConfig, HARNESS_TARGETS, type ActivationHarness } from '@skillforge/hardener';
import type { CliIo, ExitCode } from '../io.js';
import { fail, ingestDirs, resolvePath } from './shared.js';

export async function activateCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      harness: { type: 'string' },
      recall: { type: 'string' },
      out: { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  if (positionals.length === 0) return fail(io, 'activate requires at least one <dir>');
  if (values.harness !== 'claude' && values.harness !== 'opencode') {
    return fail(io, 'activate requires --harness <claude|opencode>');
  }
  const harness: ActivationHarness = values.harness;

  const recall = values.recall === undefined ? undefined : Number(values.recall);
  if (values.recall !== undefined && !Number.isFinite(recall)) return fail(io, '--recall must be a number');

  const { irs } = await ingestDirs(positionals, io.cwd);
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
