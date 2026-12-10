/**
 * `arx doctor` — one-command ARX readiness diagnostics. 100% offline by default;
 * `--check-llm` (3s-timeout GET /models) and `--check-docker` are explicit opt-in probes.
 * Secret env values are never printed: only the variable names that are set.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { ControlRegistry, loadDraftReferenceCatalog } from '@arx-sec/control-registry';
import type { FetchLike } from '@arx-sec/remediation-harness';
import { loadConfig } from '../config.js';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

export interface DoctorCheck {
  id: string;
  status: 'ok' | 'warn' | 'fail' | 'skip';
  summary: string;
  detail?: string;
}

const LLM_ENV_VARS = ['ARX_LLM_BASE_URL', 'ARX_LLM_MODEL', 'ARX_LLM_API_KEY', 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY'] as const;

function catalogSummary(controls: { framework: string }[]): string {
  const frameworks = new Set(controls.map((c) => c.framework));
  return `${controls.length} control(s) across ${frameworks.size} framework(s)`;
}

async function llmCheck(env: NodeJS.ProcessEnv, checkLlm: boolean, llmFetch: FetchLike | undefined): Promise<DoctorCheck> {
  const set = LLM_ENV_VARS.filter((name) => env[name]);
  const base: DoctorCheck =
    set.length > 0
      ? { id: 'llm-config', status: 'ok', summary: `env set: ${set.join(', ')}` }
      : { id: 'llm-config', status: 'warn', summary: 'no LLM env vars set', detail: `set ${LLM_ENV_VARS.join(', ')} as needed (values are never printed)` };
  if (!checkLlm) return base;
  const baseUrl = env.ARX_LLM_BASE_URL;
  if (!baseUrl) return { ...base, detail: `${base.detail ? `${base.detail}; ` : ''}no ARX_LLM_BASE_URL, endpoint probe skipped` };
  const url = `${baseUrl.replace(/\/+$/, '')}/models`;
  const fetchImpl: FetchLike = llmFetch ?? ((u, init) => globalThis.fetch(u, init));
  try {
    const res = await fetchImpl(url, { signal: AbortSignal.timeout(3000) });
    if (res.ok) return { ...base, status: 'ok', summary: `${base.summary}; endpoint reachable (HTTP ${res.status})`, detail: `GET ${url}` };
    return { ...base, status: 'warn', summary: `${base.summary}; endpoint returned HTTP ${res.status}`, detail: `GET ${url}` };
  } catch (e) {
    return { ...base, status: 'warn', summary: `${base.summary}; endpoint unreachable`, detail: `GET ${url}: ${e instanceof Error ? e.message : String(e)}` };
  }
}

export async function doctorCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values } = parseArgs({
    args,
    options: {
      json: { type: 'boolean' },
      catalog: { type: 'string' },
      pubkey: { type: 'string' },
      'check-llm': { type: 'boolean' },
      'check-docker': { type: 'boolean' },
    },
  });
  if ((values.catalog === undefined) !== (values.pubkey === undefined)) {
    return fail(io, 'doctor requires --catalog <signed.json> and --pubkey <public.pem> together');
  }
  const env = io.env ?? {};
  const checks: DoctorCheck[] = [];

  const nodeMajor = Number(process.versions.node.split('.')[0]);
  checks.push(
    nodeMajor >= 24
      ? { id: 'node-runtime', status: 'ok', summary: `Node.js v${process.versions.node}` }
      : { id: 'node-runtime', status: 'fail', summary: `Node.js v${process.versions.node}`, detail: 'ARX requires Node.js >= 24' },
  );

  try {
    const loaded = loadConfig(io.cwd);
    checks.push(
      loaded.path
        ? { id: 'arx-config', status: 'ok', summary: `${path.basename(loaded.path)} loaded (${Object.keys(loaded.config).length} key(s))` }
        : { id: 'arx-config', status: 'warn', summary: 'no arx.yaml found', detail: 'run "arx init" to scaffold one' },
    );
  } catch (e) {
    checks.push({ id: 'arx-config', status: 'fail', summary: 'arx.yaml is malformed', detail: e instanceof Error ? e.message : String(e) });
  }

  const ignorePath = path.join(io.cwd, '.arxignore');
  if (existsSync(ignorePath)) {
    const patterns = readFileSync(ignorePath, 'utf8').split(/\r?\n/).filter((l) => l.trim() !== '' && !l.trim().startsWith('#'));
    checks.push({ id: 'arxignore', status: 'ok', summary: `.arxignore present (${patterns.length} pattern(s))` });
  } else {
    checks.push({ id: 'arxignore', status: 'skip', summary: 'no .arxignore (optional)' });
  }

  try {
    if (values.catalog && values.pubkey) {
      const raw: unknown = JSON.parse(readFileSync(resolvePath(io.cwd, values.catalog), 'utf8'));
      const registry = new ControlRegistry(raw, readFileSync(resolvePath(io.cwd, values.pubkey), 'utf8'));
      checks.push({ id: 'control-catalog', status: 'ok', summary: `signed catalog verified: ${catalogSummary(registry.signedCatalog.catalog.controls)}` });
    } else {
      const draft = loadDraftReferenceCatalog();
      checks.push({ id: 'control-catalog', status: 'ok', summary: `bundled reference draft: ${catalogSummary(draft.controls)}`, detail: 'promote + sign with "arx controls promote" before audit use' });
    }
  } catch (e) {
    checks.push({ id: 'control-catalog', status: 'fail', summary: 'control catalog failed to load or verify', detail: e instanceof Error ? e.message : String(e) });
  }

  checks.push(await llmCheck(env, values['check-llm'] === true, io.llmFetch));

  const tokenVar = ['GITHUB_TOKEN', 'GH_TOKEN'].find((name) => env[name]);
  const hasGit = existsSync(path.join(io.cwd, '.git'));
  if (!hasGit) {
    checks.push({ id: 'github-pr-readiness', status: 'skip', summary: 'no .git repository in cwd' });
  } else if (tokenVar) {
    checks.push({ id: 'github-pr-readiness', status: 'ok', summary: `.git present, ${tokenVar} set` });
  } else {
    checks.push({ id: 'github-pr-readiness', status: 'warn', summary: '.git present but no GITHUB_TOKEN/GH_TOKEN', detail: 'fix --open-pr needs a token' });
  }

  if (!values['check-docker']) {
    checks.push({ id: 'docker-clean-room', status: 'skip', summary: 'Docker not probed', detail: 'pass --check-docker to probe Docker daemon' });
  } else {
    const r = spawnSync('docker', ['info', '--format', '{{.ServerVersion}}'], { encoding: 'utf8', timeout: 5000 });
    if (r.error) {
      checks.push({ id: 'docker-clean-room', status: 'warn', summary: 'docker binary not reachable', detail: r.error.message });
    } else if (r.status !== 0) {
      checks.push({ id: 'docker-clean-room', status: 'warn', summary: 'Docker daemon not reachable', detail: (r.stderr || '').trim() || `docker info exited ${r.status}` });
    } else {
      checks.push({ id: 'docker-clean-room', status: 'ok', summary: `Docker daemon reachable (server ${(r.stdout || '').trim()})` });
    }
  }

  const failed = checks.filter((c) => c.status === 'fail').length;
  const exitCode: ExitCode = failed === 0 ? 0 : 1;
  if (values.json) {
    io.stdout.write(`${JSON.stringify({ ok: exitCode === 0, checks }, null, 2)}\n`);
  } else {
    for (const c of checks) {
      io.stdout.write(`${c.status.padEnd(4)} ${c.id}: ${c.summary}\n`);
      if (c.detail) io.stdout.write(`     ${c.detail}\n`);
    }
    const tally = (['ok', 'warn', 'fail', 'skip'] as const).map((s) => `${checks.filter((c) => c.status === s).length} ${s}`).join(', ');
    io.stdout.write(`arx doctor: ${tally} — ${exitCode === 0 ? 'READY' : 'NOT READY'}\n`);
  }
  return exitCode;
}
