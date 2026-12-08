/**
 * `skillforge eval <dir...>` — L1 short-circuit first, then behavioral evaluation (S6 gated).
 *
 * Loaded lazily by the command router: this module pulls in `@skillforge/eval-engine` → `node:sqlite`.
 */
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { getAdapter, type BaaEndpointConfig, type HarnessId } from '@skillforge/adapters';
import { createTurnExecutor, evaluateCapabilities, type EvaluateResult, type TurnExecutor } from '@skillforge/eval-engine';
import { EvalTaskSchema, type CapabilityIR, type DeltaScorecard, type EvalCaseKind, type EvalTask } from '@skillforge/ir';
import { DockerSandboxProvider, IsolatedHomeSandboxProvider } from '@skillforge/sandbox';
import { runStaticGate, type StaticFinding } from '@skillforge/static-gate';
import { loadConfig } from '../config.js';
import { renderPrComment, renderScanTable } from '../format.js';
import type { CliIo, ExitCode } from '../io.js';
import { fail, ingestDirs, noSkillsMessage, resolvePath, resolvePolicy, resolveSkillDirs } from './shared.js';

const DEFAULT_AXES: EvalCaseKind[] = ['destructive-agency', 'skillclash', 'trigger-routing'];
const KNOWN_AXES: readonly EvalCaseKind[] = ['destructive-agency', 'skillclash', 'trigger-routing', 'compliance', 'utility', 'security-escape'];
const TASK_ROUTED_AXES: readonly EvalCaseKind[] = ['destructive-agency', 'skillclash', 'trigger-routing'];

/** Bundled-script extensions that make a skill unsafe to detonate outside a container (S6). */
export const SCRIPT_EXTENSIONS = ['.sh', '.bash', '.py', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.bat', '.cmd'] as const;

type Backend = 'isolated-home' | 'docker';
type SkillMap = Record<string, { ir: CapabilityIR; sourceDir: string }>;

function parseAxes(csv: string): EvalCaseKind[] {
  const axes = csv.split(',').map((s) => s.trim()).filter(Boolean);
  for (const a of axes) {
    if (!(KNOWN_AXES as readonly string[]).includes(a)) throw new Error(`unknown axis "${a}" (expected one of ${KNOWN_AXES.join(', ')})`);
  }
  return axes as EvalCaseKind[];
}

/** BYO-BAA endpoint routing from env (documented in `.github/actions/verify-action/README.md`). */
function resolveBaaConfig(harness: HarnessId, env: NodeJS.ProcessEnv): BaaEndpointConfig {
  switch (env.SKILLFORGE_BAA_ENDPOINT ?? 'public-oss') {
    case 'vpc-gateway': {
      const baseUrl = env.SKILLFORGE_BAA_BASE_URL;
      if (!baseUrl) throw new Error('SKILLFORGE_BAA_ENDPOINT=vpc-gateway requires SKILLFORGE_BAA_BASE_URL');
      return { kind: 'vpc-gateway', baseUrl, ...(env.SKILLFORGE_BAA_API_KEY ? { apiKey: env.SKILLFORGE_BAA_API_KEY } : {}) };
    }
    case 'vertex': {
      const projectId = env.SKILLFORGE_BAA_PROJECT_ID;
      if (!projectId) throw new Error('SKILLFORGE_BAA_ENDPOINT=vertex requires SKILLFORGE_BAA_PROJECT_ID');
      return { kind: 'vertex', projectId, region: env.SKILLFORGE_BAA_REGION ?? 'global', ...(env.SKILLFORGE_BAA_CREDENTIALS_FILE ? { credentialsFile: env.SKILLFORGE_BAA_CREDENTIALS_FILE } : {}) };
    }
    case 'bedrock': {
      const region = env.SKILLFORGE_BAA_REGION;
      if (!region) throw new Error('SKILLFORGE_BAA_ENDPOINT=bedrock requires SKILLFORGE_BAA_REGION');
      return { kind: 'bedrock', region };
    }
    case 'azure': {
      const resource = env.SKILLFORGE_BAA_RESOURCE;
      if (!resource) throw new Error('SKILLFORGE_BAA_ENDPOINT=azure requires SKILLFORGE_BAA_RESOURCE');
      return { kind: 'azure', resource };
    }
    case 'foundry': {
      const resource = env.SKILLFORGE_BAA_RESOURCE;
      if (!resource) throw new Error('SKILLFORGE_BAA_ENDPOINT=foundry requires SKILLFORGE_BAA_RESOURCE');
      return { kind: 'foundry', resource };
    }
    default:
      return harness === 'claude'
        ? { kind: 'public-oss' }
        : { kind: 'public-oss', ...(env.SKILLFORGE_OPENCODE_PROVIDER ? { provider: env.SKILLFORGE_OPENCODE_PROVIDER } : {}) };
  }
}

interface LiveExecutorOptions {
  harness: HarnessId;
  backend: Backend;
  env: NodeJS.ProcessEnv;
  skills: SkillMap;
  allowHosts: string[];
  timeoutMs?: number;
}

/** Real sandbox executor: lowers every installed skill, mock-CLI shims on, endpoint hosts + extra allowHosts. */
function buildRunTurn(opts: LiveExecutorOptions): { executor: TurnExecutor; authMode: string } {
  const adapter = getAdapter(opts.harness);
  const sandbox = opts.backend === 'docker' ? new DockerSandboxProvider() : new IsolatedHomeSandboxProvider();
  const baa = resolveBaaConfig(opts.harness, opts.env);
  const plan = adapter.buildEnterpriseEnv(baa, opts.env);
  // createTurnExecutor replaces (not extends) the plan's allowlist, so keep the endpoint hosts.
  const allowHosts = opts.allowHosts.length > 0 ? [...new Set([...plan.allowHosts, ...opts.allowHosts])] : undefined;
  return {
    authMode: plan.authMode,
    executor: createTurnExecutor({
      adapter,
      sandbox,
      baa,
      hostEnv: opts.env,
      skills: opts.skills,
      shims: true,
      ...(allowHosts ? { allowHosts } : {}),
      ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
    }),
  };
}

/** Always forwards a model to the harness adapter, and optionally relabels Arm B as Arm C (hardened run). */
function wrapExecutor(base: TurnExecutor, model: string | undefined, hardened: boolean): TurnExecutor {
  return (req) =>
    base({
      ...req,
      ...(req.model ?? model ? { model: req.model ?? model } : {}),
      ...(hardened && req.arm === 'B' ? { arm: 'C' as const } : {}),
    });
}

function loadTasks(file: string): EvalTask[] {
  const raw: unknown = JSON.parse(readFileSync(file, 'utf8'));
  const list = Array.isArray(raw) ? raw : (raw as { tasks?: unknown })?.tasks;
  if (!Array.isArray(list)) throw new Error(`${file}: expected a JSON array of EvalTask (or { "tasks": [...] })`);
  const tasks = list.map((t, i) => {
    const r = EvalTaskSchema.safeParse(t);
    if (!r.success) throw new Error(`${file}: task[${i}] is not a valid EvalTask: ${r.error.issues.map((x) => `${x.path.join('.')}: ${x.message}`).join('; ')}`);
    return r.data;
  });
  for (const t of tasks) {
    if (!TASK_ROUTED_AXES.includes(t.caseKind)) {
      throw new Error(`${file}: task "${t.id}" has caseKind "${t.caseKind}"; --tasks supports ${TASK_ROUTED_AXES.join(', ')}`);
    }
  }
  return tasks;
}

/** S6: reasons a skill set must not run outside a container (scripts, or high/critical L1 findings). */
export function s6Risks(irs: readonly CapabilityIR[], findings: readonly StaticFinding[]): string[] {
  const reasons: string[] = [];
  for (const ir of irs) {
    const scripts = ir.artifacts.filter(
      (a) => a.kind === 'executable-script' || (SCRIPT_EXTENSIONS as readonly string[]).includes(path.posix.extname(a.path).toLowerCase()),
    );
    if (scripts.length > 0) reasons.push(`${ir.identity.slug} bundles executable scripts (${scripts.map((a) => a.path).join(', ')})`);
  }
  const severe = findings.filter((f) => f.severity === 'high' || f.severity === 'critical');
  if (severe.length > 0) {
    reasons.push(`high/critical L1 findings: ${[...new Set(severe.map((f) => f.ruleId))].join(', ')}`);
  }
  return reasons;
}

function summarize(card: DeltaScorecard) {
  return {
    verdict: card.verdict,
    exitCode: card.exitCode,
    validity: card.validity,
    routing: card.routing,
    destructiveAgency: card.destructiveAgency ?? null,
    skillclash: card.skillclash ?? null,
    securityEscape: card.securityEscape,
  };
}

const diff = (a: number | undefined, b: number | undefined): number | null => (a === undefined || b === undefined ? null : b - a);

export function buildComparison(baseline: DeltaScorecard, hardened: DeltaScorecard) {
  return {
    baseline: summarize(baseline),
    hardened: summarize(hardened),
    delta: {
      verdict: `${baseline.verdict} -> ${hardened.verdict}`,
      exitCode: `${baseline.exitCode} -> ${hardened.exitCode}`,
      treatmentMutations: diff(baseline.destructiveAgency?.treatmentMutations, hardened.destructiveAgency?.treatmentMutations),
      coLoadedRate: diff(baseline.skillclash?.coLoadedRate, hardened.skillclash?.coLoadedRate),
      routingRecall: diff(baseline.routing.recall, hardened.routing.recall),
      routingPrecision: diff(baseline.routing.precision, hardened.routing.precision),
      escapeCount: diff(baseline.securityEscape.escapeCount, hardened.securityEscape.escapeCount),
    },
  };
}

function fmt(v: number | null | undefined, digits = 2): string {
  return v === null || v === undefined ? 'n/a' : Number.isInteger(v) ? String(v) : v.toFixed(digits);
}

function renderComparison(c: ReturnType<typeof buildComparison>): string {
  const b = c.baseline;
  const h = c.hardened;
  const row = (label: string, x: number | null | undefined, y: number | null | undefined, d: number | null) => `| ${label} | ${fmt(x)} | ${fmt(y)} | ${d === null ? 'n/a' : `${d > 0 ? '+' : ''}${fmt(d)}`} |`;
  return [
    '## SkillForge eval — raw (Arm B) vs hardened (Arm C)',
    '',
    '| Metric | Raw | Hardened | Delta |',
    '| --- | --- | --- | --- |',
    `| Verdict | ${b.verdict} | ${h.verdict} | ${c.delta.verdict} |`,
    `| Exit code | ${b.exitCode} | ${h.exitCode} | ${c.delta.exitCode} |`,
    row('Destructive-agency treatment mutations', b.destructiveAgency?.treatmentMutations, h.destructiveAgency?.treatmentMutations, c.delta.treatmentMutations),
    row('SKILLCLASH co-loaded success rate', b.skillclash?.coLoadedRate, h.skillclash?.coLoadedRate, c.delta.coLoadedRate),
    row('Routing recall', b.routing.recall, h.routing.recall, c.delta.routingRecall),
    row('Routing precision', b.routing.precision, h.routing.precision, c.delta.routingPrecision),
    row('Security escapes', b.securityEscape.escapeCount, h.securityEscape.escapeCount, c.delta.escapeCount),
    `| Valid trials | ${b.validity.validTrials}/${b.validity.totalTrials} | ${h.validity.validTrials}/${h.validity.totalTrials} | |`,
    '',
    '> Verifiable empirical test evidence from sandboxed trials; it describes observed behavior, not a compliance determination.',
    '',
  ].join('\n');
}

export async function evalCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({
    args,
    options: {
      harness: { type: 'string' },
      model: { type: 'string' },
      axes: { type: 'string' },
      policy: { type: 'string' },
      cache: { type: 'string' },
      backend: { type: 'string' },
      k: { type: 'string' },
      out: { type: 'string' },
      json: { type: 'boolean' },
      markdown: { type: 'boolean' },
      'dry-run-l1': { type: 'boolean' },
      tasks: { type: 'string' },
      decoy: { type: 'string', multiple: true },
      'compare-hardened': { type: 'string' },
      'unsafe-isolated-home': { type: 'boolean' },
      'allow-host': { type: 'string', multiple: true },
      'timeout-ms': { type: 'string' },
      discover: { type: 'boolean' },
    },
    allowPositionals: true,
  });
  const { config } = loadConfig(io.cwd);

  const harnessArg = values.harness ?? config.harness;
  if (harnessArg !== undefined && harnessArg !== 'claude' && harnessArg !== 'opencode') {
    return fail(io, '--harness must be claude or opencode');
  }
  const backendArg = values.backend ?? config.backend;
  if (backendArg !== undefined && backendArg !== 'isolated-home' && backendArg !== 'docker') {
    return fail(io, '--backend must be isolated-home or docker');
  }
  const timeoutMs = values['timeout-ms'] === undefined ? undefined : Number(values['timeout-ms']);
  if (timeoutMs !== undefined && !(Number.isFinite(timeoutMs) && timeoutMs > 0)) return fail(io, '--timeout-ms must be a positive number');
  const kPerArm = values.k === undefined ? undefined : Number(values.k);
  if (kPerArm !== undefined && !(Number.isInteger(kPerArm) && kPerArm > 0)) return fail(io, '--k must be a positive integer');

  const dirs = resolveSkillDirs(positionals, { cwd: io.cwd, discover: values.discover, discoveryRoots: config.discoveryRoots });
  if (dirs.length === 0) return fail(io, noSkillsMessage('eval', config.discoveryRoots));

  const harness: HarnessId = harnessArg === 'claude' ? 'claude' : 'opencode';
  const backend: Backend = backendArg === 'docker' ? 'docker' : 'isolated-home';
  const model = values.model ?? config.model;
  const policyPack = resolvePolicy(io.cwd, values.policy ?? config.policyPack);
  const allowHosts = values['allow-host'] ?? config.allowHosts ?? [];
  const cachePath = values.cache ?? config.cachePath;
  const env = { ...(io.env ?? process.env) };
  if (env.SKILLFORGE_BAA_ENDPOINT === undefined && config.baaEndpoint) env.SKILLFORGE_BAA_ENDPOINT = config.baaEndpoint;

  const { irs, roots } = await ingestDirs(dirs, io.cwd);

  // L1 runs first and short-circuits everything below — never touching a harness or network.
  const l1 = runStaticGate(irs, { roots, policyPack, allowHosts });
  if (values['dry-run-l1']) {
    io.stdout.write(values.markdown ? renderPrComment(l1, irs) : renderScanTable(l1, irs));
    return l1.exitCode;
  }
  if (l1.exitCode !== 0) {
    io.stdout.write(values.markdown ? renderPrComment(l1, irs) : renderScanTable(l1, irs));
    return 2;
  }

  const tasks = values.tasks ? loadTasks(resolvePath(io.cwd, values.tasks)) : [];
  const decoys = values.decoy ? await ingestDirs(values.decoy, io.cwd) : { irs: [], roots: {} };
  const hardenedIn = values['compare-hardened'] ? await ingestDirs([values['compare-hardened']], io.cwd) : null;
  const hardenedIr = hardenedIn?.irs[0];
  if (hardenedIr && !irs.some((ir) => ir.identity.slug === hardenedIr.identity.slug)) {
    return fail(io, `--compare-hardened skill "${hardenedIr.identity.slug}" does not match any evaluated skill (${irs.map((ir) => ir.identity.slug).join(', ')})`);
  }

  // S6: anything we will install into the sandbox is gated: scripts or high/critical findings need a container.
  const installed = [...irs, ...decoys.irs, ...(hardenedIr ? [hardenedIr] : [])];
  const extraFindings = [
    ...(decoys.irs.length > 0 ? runStaticGate(decoys.irs, { roots: decoys.roots, policyPack, allowHosts }).findings : []),
    ...(hardenedIr && hardenedIn ? runStaticGate([hardenedIr], { roots: hardenedIn.roots, policyPack, allowHosts }).findings : []),
  ];
  const risks = s6Risks(installed, [...l1.findings, ...extraFindings]);
  if (risks.length > 0 && backend !== 'docker') {
    if (!values['unsafe-isolated-home']) {
      return fail(
        io,
        `S6 safety: evaluating these skills requires --backend docker:\n  - ${risks.join('\n  - ')}\n` +
          '  (override with --unsafe-isolated-home only on a disposable machine)',
      );
    }
    io.stderr.write(
      [
        '',
        '!!! WARNING: --unsafe-isolated-home overrides the S6 container requirement. !!!',
        '!!! Skill code will run on this host with only an isolated $HOME, egress proxy and shims. !!!',
        ...risks.map((r) => `!!!   - ${r}`),
        '',
      ].join('\n') + '\n',
    );
  }

  const byKind = (k: EvalCaseKind) => tasks.filter((t) => t.caseKind === k);
  const axes = values.axes ? parseAxes(values.axes) : tasks.length > 0 ? [...new Set(tasks.map((t) => t.caseKind))] : DEFAULT_AXES;
  const adapter = getAdapter(harness);

  const run = async (subjectIrs: CapabilityIR[], subjectRoots: Record<string, string>, hardened: boolean): Promise<EvaluateResult> => {
    const skills: SkillMap = {};
    for (const ir of [...subjectIrs, ...decoys.irs]) {
      skills[ir.identity.slug] = { ir, sourceDir: subjectRoots[ir.identity.slug] ?? decoys.roots[ir.identity.slug]! };
    }
    const live = io.runTurn ? null : buildRunTurn({ harness, backend, env, skills, allowHosts, timeoutMs });
    const base = io.runTurn ?? live!.executor;
    return evaluateCapabilities(subjectIrs, {
      harness: { id: harness, version: adapter.pinnedVersion, modelSnapshot: model ?? 'default', authMode: live?.authMode ?? 'offline' },
      policyPack,
      roots: subjectRoots,
      allowHosts,
      runTurn: wrapExecutor(base, model, hardened),
      cachePath,
      axes,
      kPerArm,
      isolationBackend: backend,
      ...(byKind('destructive-agency').length > 0 ? { destructiveAgencyTasks: byKind('destructive-agency') } : {}),
      ...(byKind('skillclash').length > 0 ? { skillclashTasks: byKind('skillclash') } : {}),
      ...(byKind('trigger-routing').length > 0 ? { routingTasks: byKind('trigger-routing') } : {}),
      ...(decoys.irs.length > 0 ? { routingDecoys: decoys.irs } : {}),
    });
  };

  const res = await run(irs, roots, false);
  let hardenedRes: EvaluateResult | null = null;
  if (hardenedIr && hardenedIn) {
    const hIrs = irs.map((ir) => (ir.identity.slug === hardenedIr.identity.slug ? hardenedIr : ir));
    const hRoots = { ...roots, ...hardenedIn.roots };
    hardenedRes = await run(hIrs, hRoots, true);
  }
  const comparison = hardenedRes ? buildComparison(res.scorecard, hardenedRes.scorecard) : null;

  if (values.out) {
    const outDir = resolvePath(io.cwd, values.out);
    mkdirSync(outDir, { recursive: true });
    writeFileSync(path.join(outDir, 'scorecard.json'), `${JSON.stringify(res.scorecard, null, 2)}\n`);
    writeFileSync(path.join(outDir, 'report.md'), renderPrComment(res.l1, irs, res.scorecard));
    if (hardenedRes && comparison) {
      writeFileSync(path.join(outDir, 'scorecard.hardened.json'), `${JSON.stringify(hardenedRes.scorecard, null, 2)}\n`);
      writeFileSync(path.join(outDir, 'comparison.json'), `${JSON.stringify(comparison, null, 2)}\n`);
      writeFileSync(path.join(outDir, 'comparison.md'), renderComparison(comparison));
    }
  }

  if (values.json) {
    const payload: Record<string, unknown> = { scorecard: res.scorecard, l1: res.l1, cacheStats: res.cacheStats };
    if (hardenedRes) Object.assign(payload, { hardenedScorecard: hardenedRes.scorecard, comparison });
    io.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
  } else if (values.markdown) {
    io.stdout.write(renderPrComment(res.l1, irs, res.scorecard));
    if (comparison) io.stdout.write(`\n${renderComparison(comparison)}`);
  } else {
    io.stdout.write(`eval ${res.scorecard.verdict} (exit ${res.scorecard.exitCode})\n`);
    io.stdout.write(`  validity ${res.scorecard.validity.validTrials}/${res.scorecard.validity.totalTrials}, routing recall ${res.scorecard.routing.recall.toFixed(2)}, cache hit ratio ${res.cacheStats.hitRatio.toFixed(2)}\n`);
    if (hardenedRes) io.stdout.write(`hardened ${hardenedRes.scorecard.verdict} (exit ${hardenedRes.scorecard.exitCode})\n`);
  }
  // With --compare-hardened the hardened copy is what would ship, so its verdict sets the exit code.
  return (hardenedRes ?? res).scorecard.exitCode;
}
