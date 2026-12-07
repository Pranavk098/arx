/** Command router for the `skillforge` CLI. */
import type { CliIo, ExitCode } from '../io.js';
import { activateCommand } from './activate.js';
import { applyPatchCommand } from './apply-patch.js';
import { attestCommand } from './attest.js';
import { compileCommand } from './compile.js';
import { diffCommand } from './diff.js';
import { evalCommand } from './eval.js';
import { hardenCommand } from './harden.js';
import { ingestCommand } from './ingest.js';
import { scanCommand } from './scan.js';
import { verifyCommand } from './verify.js';

export interface Command {
  run: (args: string[], io: CliIo) => Promise<ExitCode>;
}

export const COMMANDS: Record<string, Command> = {
  ingest: { run: ingestCommand },
  scan: { run: scanCommand },
  harden: { run: hardenCommand },
  'apply-patch': { run: applyPatchCommand },
  compile: { run: compileCommand },
  activate: { run: activateCommand },
  diff: { run: diffCommand },
  eval: { run: evalCommand },
  attest: { run: attestCommand },
  verify: { run: verifyCommand },
};
