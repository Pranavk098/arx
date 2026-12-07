/** `skillforge ingest <dir...>` — canonical CapabilityIR ingestion. */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import type { CapabilityIR } from '@skillforge/ir';
import type { CliIo, ExitCode } from '../io.js';
import { fail, ingestDirs, resolvePath } from './shared.js';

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
    options: { json: { type: 'boolean' }, out: { type: 'string' } },
    allowPositionals: true,
  });
  if (positionals.length === 0) return fail(io, 'ingest requires at least one <dir>');

  const { irs } = await ingestDirs(positionals, io.cwd);

  if (values.out) {
    const out = resolvePath(io.cwd, values.out);
    mkdirSync(path.dirname(out), { recursive: true });
    writeFileSync(out, `${JSON.stringify(irs, null, 2)}\n`);
  }

  if (values.json) io.stdout.write(`${JSON.stringify(irs, null, 2)}\n`);
  else io.stdout.write(summary(irs));
  return 0;
}
