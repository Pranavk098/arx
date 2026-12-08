/** `skillforge scan <dir...>` — L1 deterministic static gate (exit 0 PASS / 2 FAIL_L1). */
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { generateSarifReport } from '@skillforge/attest';
import { runStaticGate } from '@skillforge/static-gate';
import { loadConfig } from '../config.js';
import { renderPrComment, renderScanTable } from '../format.js';
import type { CliIo, ExitCode } from '../io.js';
import { ingestDirs, noSkillsMessage, resolvePath, resolvePolicy, resolveSkillDirs } from './shared.js';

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
      discover: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  const { config } = loadConfig(io.cwd);
  const dirs = resolveSkillDirs(positionals, { cwd: io.cwd, discover: values.discover, discoveryRoots: config.discoveryRoots });
  if (dirs.length === 0) {
    // Nothing to gate is not a failure: a Capability-PR job with no skills passes cleanly.
    io.stdout.write(`${noSkillsMessage('scan', config.discoveryRoots)}
`);
    return 0;
  }

  const { irs, roots } = await ingestDirs(dirs, io.cwd);
  const result = runStaticGate(irs, {
    roots,
    policyPack: resolvePolicy(io.cwd, values.policy ?? config.policyPack),
    allowHosts: values['allow-host'] ?? config.allowHosts,
  });

  if (values.sarif) {
    const sarif = generateSarifReport(result, irs);
    writeFileSync(resolvePath(io.cwd, values.sarif), `${JSON.stringify(sarif, null, 2)}\n`);
  }

  const text = values.json ? `${JSON.stringify(result, null, 2)}\n` : values.markdown ? renderPrComment(result, irs) : renderScanTable(result, irs);

  if (values.out) writeFileSync(resolvePath(io.cwd, values.out), text);
  else io.stdout.write(text);

  return result.exitCode;
}
