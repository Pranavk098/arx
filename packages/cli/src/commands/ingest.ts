/** `skillforge ingest <dir...>` — canonical CapabilityIR ingestion. */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import type { CapabilityIR } from '@skillforge/ir';
import type { CliIo, ExitCode } from '../io.js';
import { loadConfig } from '../config.js';
import { fail, ingestDirs, noSkillsMessage, resolvePath, resolveSkillDirs } from './shared.js';

function summary(irs: CapabilityIR[]): string {
  const lines = irs.map((ir) => {
    const slug = ir.identity.slug;
    const tier = ir.license.tier;
    const tokens = ir.tokenFootprint.skillTokens;
    return `${slug}\tlicense=${tier}\ttokens=${tokens}\tir=${ir.id}`;
  });
  return `${lines.join('\n')}\n`;
}

export async function ingestCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: { json: { type: 'boolean' }, out: { type: 'string' }, discover: { type: 'boolean' } },
    allowPositionals: true,
  });
  const { config } = loadConfig(io.cwd);
  const dirs = resolveSkillDirs(positionals, { cwd: io.cwd, discover: values.discover, discoveryRoots: config.discoveryRoots });
  if (dirs.length === 0) return fail(io, noSkillsMessage('ingest', config.discoveryRoots));

  const { irs } = await ingestDirs(dirs, io.cwd);

  if (values.out) {
    const out = resolvePath(io.cwd, values.out);
    mkdirSync(path.dirname(out), { recursive: true });
    writeFileSync(out, `${JSON.stringify(irs, null, 2)}\n`);
  }

  if (values.json) io.stdout.write(`${JSON.stringify(irs, null, 2)}\n`);
  else io.stdout.write(summary(irs));
  return 0;
}
