/**
 * `arx skill <pin|check-drift> [dir...]` — skill lockfile pinning (`arx.skills.lock.json`)
 * and rug-pull drift detection. check-drift exits 0 intact / 2 FAIL_L1 on any drift;
 * all gate output goes to stdout so stderr stays byte-empty for CI parsers.
 */
import { parseArgs } from 'node:util';
import { createSkillPinLock, readSkillPinLock, verifySkillPinLock, writeSkillPinLock, type SkillDriftItem } from '@arx-sec/ir';
import { loadConfig } from '../config.js';
import type { CliIo, ExitCode } from '../io.js';
import { fail, noSkillsMessage, resolvePath, resolveSkillDirs } from './shared.js';

const DEFAULT_LOCK = 'arx.skills.lock.json';

function renderDrift(d: SkillDriftItem): string {
  const where = `${d.slug}${d.filePath ? `/${d.filePath}` : ''}`;
  const digests =
    d.expectedSha256 && d.actualSha256
      ? ` expected ${d.expectedSha256} → actual ${d.actualSha256}`
      : d.expectedSha256
        ? ` expected ${d.expectedSha256}`
        : d.actualSha256
          ? ` actual ${d.actualSha256}`
          : '';
  return `  [${d.kind}] ${where}${digests}\n`;
}

export async function skillCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const sub = args[0];
  if (!sub || sub === '--help' || sub === '-h') {
    io.stdout.write(
      'Usage:\n' +
        `  arx skill pin [dir...] [--discover] [--out <${DEFAULT_LOCK}>] [--json]\n` +
        `  arx skill check-drift [dir...] [--discover] [--lock <${DEFAULT_LOCK}>] [--json]\n`,
    );
    return 0;
  }
  if (sub !== 'pin' && sub !== 'check-drift') return fail(io, `unknown skill subcommand "${sub}" (expected pin or check-drift)`);

  const { values, positionals } = parseArgs({
    args: args.slice(1),
    options: {
      discover: { type: 'boolean' },
      out: { type: 'string' },
      lock: { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });

  const { config } = loadConfig(io.cwd);
  const dirs = resolveSkillDirs(positionals, { cwd: io.cwd, discover: values.discover, discoveryRoots: config.discoveryRoots }).map((d) => resolvePath(io.cwd, d));

  if (sub === 'pin') {
    if (dirs.length === 0) {
      io.stdout.write(`${noSkillsMessage('skill pin', config.discoveryRoots)}\n`);
      return 0;
    }
    const lock = createSkillPinLock(dirs, { baseDir: io.cwd });
    const outPath = resolvePath(io.cwd, values.out ?? DEFAULT_LOCK);
    writeSkillPinLock(outPath, lock);
    if (values.json) io.stdout.write(`${JSON.stringify({ lockPath: outPath, lock }, null, 2)}\n`);
    else io.stdout.write(`Pinned ${lock.skills.length} skill(s) -> ${outPath}\n`);
    return 0;
  }

  // check-drift: zero discovered dirs still verifies — every pinned skill is then removed.
  const lock = readSkillPinLock(resolvePath(io.cwd, values.lock ?? DEFAULT_LOCK));
  const report = verifySkillPinLock(dirs, lock, { baseDir: io.cwd });
  if (values.json) {
    io.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (report.ok) {
    io.stdout.write(`Skill lock intact (${lock.skills.length} skill(s), 0 drifts)\n`);
  } else {
    io.stdout.write(`SKILL RUG-PULL / DRIFT DETECTED: FAIL_L1 (${report.drifts.length} drift(s), exit 2)\n`);
    io.stdout.write(`changedSkills: ${report.changedSkills.join(', ')}\n`);
    for (const d of report.drifts) io.stdout.write(renderDrift(d));
  }
  return report.ok ? 0 : 2;
}
