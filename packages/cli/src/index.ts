/**
 * `@arx-sec/cli` entrypoint: the pure `runCli(argv, io?)` runner.
 *
 * `io` injects `{ stdout, stderr, cwd, env, runTurn }` so Vitest drives every subcommand
 * in-process (and `node dist/bin.js` wires the same runner to the real process). Exit codes
 * are frozen: 0 pass · 1 runtime/usage · 2 L1 · 3 escape · 4 regression · 5 hardening/attest · 10 evidence.
 */
import { auditPackCommand } from './commands/audit-pack.js';
import { COMMANDS } from './commands/index.js';
import { runCommand } from './commands/run.js';
import { defaultIo, type CliIo, type ExitCode } from './io.js';
import { HELP_TEXT, VERSION } from './usage.js';

export type { CliIo, ExitCode } from './io.js';
export { renderPrComment, renderScanTable } from './format.js';
export { COMMANDS } from './commands/index.js';
export { HELP_TEXT, VERSION } from './usage.js';

// `audit-pack` (v1.6.0): registered here so the shared command table stays untouched.
COMMANDS['audit-pack'] = { run: auditPackCommand };
// `run --os-sandbox` (v1.7.0, #9 / B2): OS-level Ring-3 sandbox launcher.
COMMANDS.run = { run: runCommand };

export async function runCli(argv: string[], io: CliIo = defaultIo()): Promise<ExitCode> {
  const first = argv[0];
  if (first === undefined || first === 'help' || first === '--help' || first === '-h') {
    io.stdout.write(HELP_TEXT);
    return 0;
  }
  if (first === '--version' || first === '-v') {
    io.stdout.write(`arx ${VERSION}\n`);
    return 0;
  }

  const command = COMMANDS[first];
  if (!command) {
    io.stderr.write(`error: unknown command "${first}"\n\n${HELP_TEXT}`);
    return 1;
  }

  try {
    return await command.run(argv.slice(1), io);
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    io.stderr.write(`error: ${message}\n`);
    return 1;
  }
}
