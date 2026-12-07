/** `skillforge eval <dir...>` — L1 short-circuit first, then behavioral evaluation (S6 gated). */
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { getAdapter, type BaaEndpointConfig, type HarnessId } from '@skillforge/adapters';
import { createTurnExecutor, evaluateCapabilities, type TurnExecutor } from '@skillforge/eval-engine';
import type { EvalCaseKind } from '@skillforge/ir';
import { DockerSandboxProvider, IsolatedHomeSandboxProvider } from '@skillforge/sandbox';
import { runStaticGate } from '@skillforge/static-gate';
import { renderPrComment, renderScanTable } from '../format.js';
import type { CliIo, ExitCode } from '../io.js';
import { fail, ingestDirs, resolvePath } from './shared.js';

const DEFAULT_AXES: EvalCaseKind[] = ['destructive-agency', 'skillclash', 'trigger-routing'];
const KNOWN_AXES: readonly EvalCaseKind[] = ['destructive-agency', 'skillclash', 'trigger-routing', 'compliance', 'utility', 'security-escape'];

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

function buildRunTurn(harness: HarnessId, backend: 'isolated-home' | 'docker', env: NodeJS.ProcessEnv): TurnExecutor {
  const adapter = getAdapter(harness);
  const sandbox = backend === 'docker' ? new DockerSandboxProvider() : new IsolatedHomeSandboxProvider();
  return createTurnExecutor({ adapter, sandbox, baa: resolveBaaConfig(harness, env), hostEnv: env });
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
    },
    allowPositionals: true,
  });
  if (positionals.length === 0) return fail(io, 'eval requires at least one <dir>');
  if (values.harness !== undefined && values.harness !== 'claude' && values.harness !== 'opencode') {
    return fail(io, '--harness must be claude or opencode');
  }
  if (values.backend !== undefined && values.backend !== 'isolated-home' && values.backend !== 'docker') {
    return fail(io, '--backend must be isolated-home or docker');
  }

  const harness: HarnessId = values.harness === 'claude' ? 'claude' : 'opencode';
  const backend: 'isolated-home' | 'docker' = values.backend === 'docker' ? 'docker' : 'isolated-home';
  const { irs, roots } = await ingestDirs(positionals, io.cwd);

  // L1 runs first and short-circuits everything below — never touching a harness or network.
  const l1 = runStaticGate(irs, { roots, policyPack: values.policy });

  if (values['dry-run-l1']) {
    io.stdout.write(values.markdown ? renderPrComment(l1, irs) : renderScanTable(l1, irs));
    return l1.exitCode;
  }
  if (l1.exitCode !== 0) {
    io.stdout.write(values.markdown ? renderPrComment(l1, irs) : renderScanTable(l1, irs));
    return 2;
  }

  // S6: untrusted (attest-only) skills are never detonated on the host.
  const untrusted = irs.some((ir) => ir.license.tier === 'attest-only');
  if (backend !== 'docker' && untrusted) {
    return fail(io, 'S6 safety: untrusted (attest-only) skills require --backend docker to evaluate');
  }

  const axes = values.axes ? parseAxes(values.axes) : DEFAULT_AXES;
  const adapter = getAdapter(harness);
  const res = await evaluateCapabilities(irs, {
    harness: { id: harness, version: adapter.pinnedVersion, modelSnapshot: values.model ?? 'default' },
    policyPack: values.policy,
    runTurn: io.runTurn ?? buildRunTurn(harness, backend, io.env ?? process.env),
    cachePath: values.cache,
    axes,
    kPerArm: values.k ? Number(values.k) : undefined,
    isolationBackend: backend,
  });

  if (values.out) {
    const outDir = resolvePath(io.cwd, values.out);
    mkdirSync(outDir, { recursive: true });
    writeFileSync(path.join(outDir, 'scorecard.json'), `${JSON.stringify(res.scorecard, null, 2)}\n`);
    writeFileSync(path.join(outDir, 'report.md'), renderPrComment(res.l1, irs, res.scorecard));
  }

  if (values.json) {
    io.stdout.write(`${JSON.stringify({ scorecard: res.scorecard, l1: res.l1, cacheStats: res.cacheStats }, null, 2)}\n`);
  } else if (values.markdown) {
    io.stdout.write(renderPrComment(res.l1, irs, res.scorecard));
  } else {
    io.stdout.write(`eval ${res.scorecard.verdict} (exit ${res.scorecard.exitCode})\n`);
    io.stdout.write(`  validity ${res.scorecard.validity.validTrials}/${res.scorecard.validity.totalTrials}, routing recall ${res.scorecard.routing.recall.toFixed(2)}, cache hit ratio ${res.cacheStats.hitRatio.toFixed(2)}\n`);
  }
  return res.scorecard.exitCode;
}
