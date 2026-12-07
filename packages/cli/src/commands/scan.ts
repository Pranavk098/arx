/** `skillforge scan <dir...>` — L1 deterministic static gate (exit 0 PASS / 2 FAIL_L1). */
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { generateSarifReport } from '@skillforge/attest';
import { runStaticGate } from '@skillforge/static-gate';
import { renderPrComment, renderScanTable } from '../format.js';
import type { CliIo, ExitCode } from '../io.js';
import { fail, ingestDirs, resolvePath } from './shared.js';

export async function scanCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      policy: { type: 'string' },
      'allow-host': { type: 'string', multiple: true },
      json: { type: 'boolean' },
      markdown: { type: 'boolean' },
      sarif: { type: 'string' },
      out: { type: 'string' },
    },
    allowPositionals: true,
  });
  if (positionals.length === 0) return fail(io, 'scan requires at least one <dir>');

  const { irs, roots } = await ingestDirs(positionals, io.cwd);
  const result = runStaticGate(irs, { roots, policyPack: values.policy, allowHosts: values['allow-host'] });

  if (values.sarif) {
    const sarif = generateSarifReport(result, irs);
    writeFileSync(resolvePath(io.cwd, values.sarif), `${JSON.stringify(sarif, null, 2)}\n`);
  }

  const text = values.json ? `${JSON.stringify(result, null, 2)}\n` : values.markdown ? renderPrComment(result, irs) : renderScanTable(result, irs);

  if (values.out) writeFileSync(resolvePath(io.cwd, values.out), text);
  else io.stdout.write(text);

  return result.exitCode;
}
