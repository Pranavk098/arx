/** `arx scan <dir...>` — L1 deterministic static gate & `--code` workflow scanner (exit 0 PASS / 2 FAIL_L1). */
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { generateSarifReport } from '@arx-sec/attest';
import { validateCedarPolicies } from '@arx-sec/cedar-proxy';
import { EVIDENCE_DISCLAIMER } from '@arx-sec/ir';
import { runStaticGate } from '@arx-sec/static-gate';
import {
  generateCompositeCedarPolicy,
  generateInlinePrSuggestions,
  scanWorkflowIncremental,
  scanWorkflowRepo,
  writeBaseline,
  type IncrementalScanResult,
  type WorkflowScanResult,
} from '@arx-sec/workflow-scanner';
import { loadConfig } from '../config.js';
import { renderPrComment, renderScanTable } from '../format.js';
import type { CliIo, ExitCode } from '../io.js';
import { fail, ingestDirs, noSkillsMessage, resolvePath, resolvePolicy, resolveSkillDirs } from './shared.js';

type CodeScanReport = Pick<WorkflowScanResult, 'verdict' | 'filesScanned' | 'findings' | 'droppedProofs' | 'elapsedMs' | 'warnings'>;

/** Writes `data` to `filePath`, creating any missing parent directory first. */
function writeFileEnsuringDir(filePath: string, data: string): void {
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, data);
}

function renderCodeTable(res: CodeScanReport, inc?: IncrementalScanResult): string {
  const lines: string[] = [
    `ARX Code & Workflow Scan — ${res.verdict} (${res.filesScanned} file(s), ${res.findings.length} grounded finding(s), ${res.droppedProofs.length} dropped, ${res.elapsedMs}ms)`,
  ];
  if (inc) {
    lines.push(
      `  ${inc.mode} scan: ${inc.changedFiles.length} changed, ${inc.impactedFiles.length} impacted file(s); cache ${inc.cacheHits} hit(s) / ${inc.cacheMisses} miss(es); ${inc.grandfatheredCount} baseline finding(s) grandfathered`,
    );
  }
  for (const w of res.warnings) lines.push(`  [WARN] ${w}`);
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

export interface EmittedCedarPolicy {
  path: string;
  policyCount: number;
  valid: true;
  ruleIdsCovered: string[];
}

/**
 * Synthesizes the composite Ring-3 Cedar policy for `findings`, validates it with the official
 * `@cedar-policy/cedar-wasm` parser, and writes it to `outPath` only when it parses cleanly.
 */
export function emitCompositeCedar(
  repoRoot: string,
  findings: readonly { ruleId: string; path: string; evidence?: string }[],
  outPath: string,
  allowHosts: readonly string[] = [],
): EmittedCedarPolicy {
  const res = generateCompositeCedarPolicy({ repoName: path.basename(repoRoot), findings, allowHosts });
  const check = validateCedarPolicies(res.cedarText);
  if (!check.ok) throw new Error(`composite Cedar policy failed validation: ${check.errors.join('; ')}`);
  writeFileEnsuringDir(outPath, res.cedarText);
  return { path: outPath, policyCount: res.policyCount, valid: true, ruleIdsCovered: res.ruleIdsCovered };
}

export type GitLabCodeQualitySeverity = 'blocker' | 'critical' | 'major' | 'minor' | 'info';

export interface GitLabCodeQualityIssue {
  description: string;
  check_name: string;
  fingerprint: string;
  severity: GitLabCodeQualitySeverity;
  location: {
    path: string;
    lines: {
      begin: number;
      end: number;
    };
  };
}

export interface GitLabCodeQualityFindingInput {
  ruleId: string;
  severity: string;
  title: string;
  evidence?: string;
  path: string;
  startLine: number;
  endLine?: number;
}

export interface GitLabMrMarkdownInput {
  verdict: string;
  filesScanned: number;
  findings: readonly {
    ruleId: string;
    severity: string;
    title: string;
    path: string;
    startLine: number;
    endLine?: number;
    controlIds: readonly string[];
    evidence?: string;
  }[];
  droppedProofsCount?: number;
  elapsedMs?: number;
  attestation?: {
    verified: boolean;
    assuranceLevel?: string;
    gitTreeSha?: string;
    unifiedDiffSha256?: string | null;
  };
}

/**
 * Strips ANSI escape sequences, Unicode bidirectional override/isolate controls,
 * and ASCII C0/C1 control characters from untrusted file paths and finding text.
 */
function sanitizeGitLabText(raw: string): string {
  return raw
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b/g, '')
    .replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\uFEFF]/g, '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/[\x00-\x1F\x7F-\x9F]/g, '')
    .trim();
}

function mapGitLabSeverity(severity: string): GitLabCodeQualitySeverity {
  switch (severity.toLowerCase()) {
    case 'blocker':
      return 'blocker';
    case 'critical':
      return 'critical';
    case 'high':
    case 'major':
      return 'major';
    case 'medium':
    case 'minor':
      return 'minor';
    default:
      return 'info';
  }
}

/**
 * Builds a GitLab CodeQuality v1 JSON array from grounded ARX workflow findings.
 * Sanitizes control chars, ANSI escapes, and Unicode bidi overrides; normalizes paths to POSIX.
 */
export function buildGitLabCodeQualityReport(
  findings: readonly GitLabCodeQualityFindingInput[],
): GitLabCodeQualityIssue[] {
  return findings.map((f) => {
    const ruleId = sanitizeGitLabText(f.ruleId);
    const checkName = `arx/${ruleId}`;
    const posixPath = sanitizeGitLabText(f.path).replace(/\\/g, '/').replace(/^\.\//, '');
    const begin = Math.max(1, Math.trunc(f.startLine || 1));
    const end = Math.max(begin, Math.trunc(f.endLine ?? begin));
    const title = sanitizeGitLabText(f.title);
    const evidence = f.evidence ? sanitizeGitLabText(f.evidence) : '';
    const description = (evidence ? `${title}: ${evidence}` : title).slice(0, 500);
    const fingerprint = createHash('sha256')
      .update(`${checkName}\0${posixPath}\0${begin}\0${end}\0${description}`, 'utf8')
      .digest('hex');

    return {
      description,
      check_name: checkName,
      fingerprint,
      severity: mapGitLabSeverity(f.severity),
      location: {
        path: posixPath,
        lines: {
          begin,
          end,
        },
      },
    };
  });
}

/**
 * Neutralizes Markdown table/link/code/HTML delimiters and `@`-mentions in untrusted text.
 * Escapes `\` FIRST so literal `\|` becomes `\\\|` instead of breaking out of GFM tables.
 */
function escapeGitLabMdCell(raw: string): string {
  return sanitizeGitLabText(raw)
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/`/g, "'")
    .replace(/@/g, '@\u200b')
    .slice(0, 300);
}

/**
 * Renders a sticky GitLab Merge Request comment with verdict, control citations,
 * optional DSSE/Git-binding badge, and the fixed evidence disclaimer.
 */
export function renderGitLabMrMarkdown(input: GitLabMrMarkdownInput): string {
  const MAX_ROWS = 50;
  const verdict = escapeGitLabMdCell(input.verdict);
  const out: string[] = [
    '<!-- arx-gitlab-mr -->',
    `## ARX Code & Workflow Scan — ${verdict}`,
    `Scanned ${input.filesScanned} file(s) · ${input.findings.length} grounded finding(s)${
      input.droppedProofsCount !== undefined ? ` · ${input.droppedProofsCount} ungrounded match(es) dropped` : ''
    }${input.elapsedMs !== undefined ? ` · ${input.elapsedMs}ms` : ''}`,
  ];

  if (input.attestation) {
    const a = input.attestation;
    const status = a.verified ? 'VERIFIED' : 'FAILED';
    const badgeParts = [`**DSSE & Git Binding:** \`${status}\``];
    if (a.assuranceLevel) badgeParts.push(`Assurance: \`${escapeGitLabMdCell(a.assuranceLevel)}\``);
    if (a.gitTreeSha) badgeParts.push(`Tree: \`${escapeGitLabMdCell(a.gitTreeSha.slice(0, 12))}\``);
    if (a.unifiedDiffSha256) badgeParts.push(`Diff: \`${escapeGitLabMdCell(a.unifiedDiffSha256.slice(0, 12))}\``);
    out.push(badgeParts.join(' · '));
  }

  if (input.findings.length === 0) {
    out.push('No grounded WF-* findings detected.');
  } else {
    const rows = [
      '| Severity | Rule | Location | Finding | Controls |',
      '| --- | --- | --- | --- | --- |',
    ];
    for (const f of input.findings.slice(0, MAX_ROWS)) {
      const loc = `${f.path.replace(/\\/g, '/')}:${Math.max(1, Math.trunc(f.startLine || 1))}`;
      const controls = f.controlIds.length > 0 ? f.controlIds.map((c) => `\`${escapeGitLabMdCell(c)}\``).join(', ') : '—';
      rows.push(
        `| ${escapeGitLabMdCell(f.severity)} | \`${escapeGitLabMdCell(f.ruleId)}\` | \`${escapeGitLabMdCell(loc)}\` | ${escapeGitLabMdCell(f.title)} | ${controls} |`,
      );
    }
    if (input.findings.length > MAX_ROWS) {
      rows.push(`\n_…and ${input.findings.length - MAX_ROWS} more (see the CodeQuality / SARIF artifact)._`);
    }
    out.push(rows.join('\n'));
  }

  out.push(`> ${EVIDENCE_DISCLAIMER}`);
  return `${out.join('\n\n')}\n`;
}

function buildWorkflowSarif(res: Pick<WorkflowScanResult, 'findings'>): Record<string, unknown> {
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
      rules: { type: 'string' },
      'emit-cedar': { type: 'string' },
      graph: { type: 'string' },
      'base-ref': { type: 'string' },
      'no-trust-repo-config': { type: 'boolean' },
      'policy-sig': { type: 'string' },
      'policy-pubkey': { type: 'string' },
      'changed-since': { type: 'string' },
      'cache-dir': { type: 'string' },
      baseline: { type: 'string' },
      'write-baseline': { type: 'string' },
      'emit-suggestions': { type: 'string' },
      'gitlab-codequality': { type: 'string' },
      'gitlab-mr-comment': { type: 'string' },
    },
    allowPositionals: true,
  });

  if (values.code) {
    if (positionals.length > 1) return fail(io, 'scan --code accepts at most one <dir>');
    const targetDir = resolvePath(io.cwd, positionals[0] ?? '.');
    let codeRes: Omit<WorkflowScanResult, 'findingProofs'>;
    let inc: IncrementalScanResult | undefined;
    let cedarPolicy: EmittedCedarPolicy | undefined;
    if (values['write-baseline'] && values['changed-since']) {
      return fail(io, '--write-baseline records every finding in the repository; it cannot be combined with --changed-since');
    }
    const incremental = Boolean(values['changed-since'] || values['cache-dir'] || values.baseline || values['write-baseline']);
    try {
      const scanOpts = {
        includeTests: Boolean(values['include-tests']),
        ...(values.ignore && values.ignore.length > 0 ? { ignorePatterns: values.ignore } : {}),
        ...(values['no-arxignore'] ? { respectArxignore: false } : {}),
        ...(values.rules ? { enterpriseRulesPath: resolvePath(io.cwd, values.rules) } : {}),
        ...(values['base-ref'] ? { baseRef: values['base-ref'] } : {}),
        ...(values['no-trust-repo-config'] ? { trustRepoConfig: false } : {}),
        ...(values['policy-sig'] ? { policySignaturePath: resolvePath(io.cwd, values['policy-sig']) } : {}),
        ...(values['policy-pubkey']
          ? {
              policyPublicKeyPem: values['policy-pubkey'].includes('-----BEGIN')
                ? values['policy-pubkey']
                : readFileSync(resolvePath(io.cwd, values['policy-pubkey']), 'utf8'),
            }
          : {}),
      };
      if (incremental) {
        inc = scanWorkflowIncremental(targetDir, {
          ...scanOpts,
          ...(values['changed-since'] ? { changedSince: values['changed-since'] } : {}),
          ...(values['cache-dir'] ? { cacheDir: resolvePath(io.cwd, values['cache-dir']) } : {}),
          ...(values.baseline ? { baseline: resolvePath(io.cwd, values.baseline) } : {}),
        });
        codeRes = inc;
        if (values['write-baseline']) writeBaseline(resolvePath(io.cwd, values['write-baseline']), inc.allFindings);
      } else {
        codeRes = scanWorkflowRepo(targetDir, scanOpts);
      }
      if (values['emit-suggestions']) {
        const out = resolvePath(io.cwd, values['emit-suggestions']);
        const sug = generateInlinePrSuggestions(targetDir, codeRes.findings);
        writeFileEnsuringDir(out, out.toLowerCase().endsWith('.md') ? sug.markdown : `${JSON.stringify(sug, null, 2)}\n`);
      }
      if (values['emit-cedar']) {
        cedarPolicy = emitCompositeCedar(targetDir, codeRes.findings, resolvePath(io.cwd, values['emit-cedar']), values['allow-host'] ?? []);
      }
    } catch (e) {
      return fail(io, (e as Error).message);
    }
    const { graph, ...report } = codeRes;
    if (values.graph) writeFileEnsuringDir(resolvePath(io.cwd, values.graph), `${JSON.stringify(graph, null, 2)}\n`);
    if (values.sarif) {
      writeFileEnsuringDir(resolvePath(io.cwd, values.sarif), `${JSON.stringify(buildWorkflowSarif(codeRes), null, 2)}\n`);
    }
    if (values['gitlab-codequality']) {
      const cqOut = resolvePath(io.cwd, values['gitlab-codequality']);
      mkdirSync(path.dirname(cqOut), { recursive: true });
      writeFileSync(cqOut, `${JSON.stringify(buildGitLabCodeQualityReport(codeRes.findings), null, 2)}\n`);
    }
    if (values['gitlab-mr-comment']) {
      const mrOut = resolvePath(io.cwd, values['gitlab-mr-comment']);
      mkdirSync(path.dirname(mrOut), { recursive: true });
      writeFileSync(
        mrOut,
        renderGitLabMrMarkdown({
          verdict: codeRes.verdict,
          filesScanned: codeRes.filesScanned,
          findings: codeRes.findings,
          droppedProofsCount: codeRes.droppedProofs.length,
          elapsedMs: codeRes.elapsedMs,
        }),
      );
    }
    const text = values.json
      ? `${JSON.stringify({ ...report, ...(cedarPolicy ? { cedarPolicy } : {}), ...(values.graph ? { graphPath: resolvePath(io.cwd, values.graph) } : {}) }, null, 2)}\n`
      : `${renderCodeTable(codeRes, inc)}${cedarPolicy ? `  Cedar policy: ${cedarPolicy.path} (${cedarPolicy.policyCount} policies, valid)\n` : ''}`;
    if (values.out) writeFileEnsuringDir(resolvePath(io.cwd, values.out), text);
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
    writeFileEnsuringDir(resolvePath(io.cwd, values.sarif), `${JSON.stringify(sarif, null, 2)}\n`);
  }

  const text = values.json ? `${JSON.stringify(result, null, 2)}\n` : values.markdown ? renderPrComment(result, irs) : renderScanTable(result, irs);

  if (values.out) writeFileEnsuringDir(resolvePath(io.cwd, values.out), text);
  else io.stdout.write(text);

  return result.exitCode;
}
