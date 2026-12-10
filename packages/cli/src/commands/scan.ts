/** `arx scan <dir...>` — L1 deterministic static gate & `--code` workflow scanner (exit 0 PASS / 2 FAIL_L1). */
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { generateSarifReport } from '@arx-sec/attest';
import { runStaticGate } from '@arx-sec/static-gate';
import { scanWorkflowRepo, type WorkflowScanResult } from '@arx-sec/workflow-scanner';
import { loadConfig } from '../config.js';
import { renderPrComment, renderScanTable } from '../format.js';
import type { CliIo, ExitCode } from '../io.js';
import { fail, ingestDirs, noSkillsMessage, resolvePath, resolvePolicy, resolveSkillDirs } from './shared.js';

function renderCodeTable(res: WorkflowScanResult): string {
  const lines: string[] = [
    `ARX Code & Workflow Scan — ${res.verdict} (${res.filesScanned} file(s), ${res.findings.length} grounded finding(s), ${res.droppedProofs.length} dropped, ${res.elapsedMs}ms)`,
  ];
  if (res.findings.length === 0) {
    lines.push('  No WF-* findings detected.');
    return `${lines.join('\n')}\n`;
  }
  for (const f of res.findings) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.path}:${f.startLine} (${f.riskClass}) [${f.controlIds.join(', ')}]`);
    lines.push(`    ${f.evidence}`);
  }
  return `${lines.join('\n')}\n`;
}

function buildWorkflowSarif(res: WorkflowScanResult): Record<string, unknown> {
  const level = (sev: string) => (sev === 'critical' || sev === 'high' ? 'error' : sev === 'medium' ? 'warning' : 'note');
  const ruleMap = new Map<string, { id: string; name: string; shortDescription: { text: string } }>();
  for (const f of res.findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, { id: f.ruleId, name: f.ruleId, shortDescription: { text: f.title } });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ARX Workflow Scanner',
            informationUri: 'https://github.com/Pranavk098/arx',
            rules: [...ruleMap.values()],
          },
        },
        results: res.findings.map((f) => ({
          ruleId: f.ruleId,
          level: level(f.severity),
          message: { text: `${f.title}: ${f.evidence}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.path },
                region: { startLine: f.startLine, endLine: f.endLine },
              },
            },
          ],
          properties: { riskClass: f.riskClass, controlIds: f.controlIds, findingId: f.findingId },
        })),
      },
    ],
  };
}

export async function scanCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      code: { type: 'boolean' },
      'include-tests': { type: 'boolean' },
      ignore: { type: 'string', multiple: true },
      'no-arxignore': { type: 'boolean' },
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

  if (values.code) {
    if (positionals.length > 1) return fail(io, 'scan --code accepts at most one <dir>');
    const targetDir = resolvePath(io.cwd, positionals[0] ?? '.');
    const codeRes = scanWorkflowRepo(targetDir, {
      includeTests: Boolean(values['include-tests']),
      ...(values.ignore && values.ignore.length > 0 ? { ignorePatterns: values.ignore } : {}),
      ...(values['no-arxignore'] ? { respectArxignore: false } : {}),
    });
    if (values.sarif) {
      writeFileSync(resolvePath(io.cwd, values.sarif), `${JSON.stringify(buildWorkflowSarif(codeRes), null, 2)}\n`);
    }
    const text = values.json ? `${JSON.stringify(codeRes, null, 2)}\n` : renderCodeTable(codeRes);
    if (values.out) writeFileSync(resolvePath(io.cwd, values.out), text);
    else io.stdout.write(text);
    return codeRes.exitCode;
  }

  const { config } = loadConfig(io.cwd);
  const dirs = resolveSkillDirs(positionals, { cwd: io.cwd, discover: values.discover, discoveryRoots: config.discoveryRoots });
  if (dirs.length === 0) {
    // Nothing to gate is not a failure: a Capability-PR job with no skills passes cleanly.
    io.stdout.write(`${noSkillsMessage('scan', config.discoveryRoots)}\n`);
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
