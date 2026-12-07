/** `skillforge diff <patch-file>` — render the human-readable semantic rationale. */
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { renderSemanticDiff, type ClientOverlayPatch } from '@skillforge/hardener';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

export async function diffCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { positionals } = parseArgs({ args, options: {}, allowPositionals: true });
  if (positionals.length !== 1) return fail(io, 'diff requires exactly one <patch-file>');

  const patch = JSON.parse(readFileSync(resolvePath(io.cwd, positionals[0]!), 'utf8')) as ClientOverlayPatch;
  io.stdout.write(renderSemanticDiff(patch));
  return 0;
}
