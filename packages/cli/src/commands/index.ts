/**
 * Command router for the `arx` CLI.
 *
 * `eval` is loaded lazily: it pulls in `@arx-sec/eval-engine` → `node:sqlite`, whose import
 * prints an ExperimentalWarning. Every other command (and `--help`) must stay silent on stderr.
 */
import type { CliIo, ExitCode } from '../io.js';
import { activateCommand } from './activate.js';
import { applyPatchCommand } from './apply-patch.js';
import { attestCommand } from './attest.js';
import { compileCommand } from './compile.js';
import { controlsCommand } from './controls.js';
import { diffCommand } from './diff.js';
import { doctorCommand } from './doctor.js';
import { fixCommand } from './fix.js';
import { hardenCommand } from './harden.js';
import { hookCommand } from './hook.js';
import { ingestCommand } from './ingest.js';
import { initCommand } from './init.js';
import { mcpCommand } from './mcp.js';
import { oscalCommand } from './oscal.js';
import { proxyCommand } from './proxy.js';
import { scanCommand } from './scan.js';
import { scopeCommand } from './scope.js';
import { skillCommand } from './skill.js';
import { snapshotCommand } from './snapshot.js';
import { verifyCommand } from './verify.js';

export interface Command {
  run: (args: string[], io: CliIo) => Promise<ExitCode>;
}

export const COMMANDS: Record<string, Command> = {
  init: { run: initCommand },
  ingest: { run: ingestCommand },
  scan: { run: scanCommand },
  harden: { run: hardenCommand },
  'apply-patch': { run: applyPatchCommand },
  compile: { run: compileCommand },
  activate: { run: activateCommand },
  diff: { run: diffCommand },
  eval: { run: async (args, io) => (await import('./eval.js')).evalCommand(args, io) },
  attest: { run: attestCommand },
  verify: { run: verifyCommand },
  mcp: { run: mcpCommand },
  skill: { run: skillCommand },
  hook: { run: hookCommand },
  controls: { run: controlsCommand },
  oscal: { run: oscalCommand },
  fix: { run: fixCommand },
  doctor: { run: doctorCommand },
  proxy: { run: proxyCommand },
  scope: { run: scopeCommand },
  snapshot: { run: snapshotCommand },
};
