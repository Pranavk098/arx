/**
 * Pinned v1 harness H2: `@opencode/cli@2.4.4` (Gate 1 decision; NOT the legacy `opencode-ai` 1.x line, G-O3).
 *
 * - Lowering: `.agents/skills/<slug>/` (the project root OpenCode 2.4.x loaded skills from, live in Gate 3).
 * - `--standalone` on every subcommand that accepts it (G-O1: otherwise the client attaches to the host's shared
 *   managed service on 127.0.0.1:28894 and inherits host config/plugins). `debug paths` rejects the flag.
 * - Auth: a single-provider `$XDG_DATA_HOME/opencode/auth.json` (public) or provider env (BAA).
 * - Ripgrep (Gate 3): copy ONLY the verified host `rg` binary into the isolated cache — never the rest of the
 *   host cache dir, which holds ambient plugin packages.
 * - Trace: `run --standalone --format json` has no loadout (G-O4); prove it via `debug paths` +
 *   `plugin list --standalone` side channels.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { CapabilityIR } from '@skillforge/ir';
import type { SandboxSession } from '@skillforge/sandbox';
import { assertBaaAllowlist, assertRegion, assertResource, countSkillFiles, firstEnv, gatewayHost, isObject, jsonLines, lowerCapability, num, SKILL_MD_PATH, str, writePlanHomeFiles } from './common.js';
import { AdapterError } from './errors.js';
import { runTurn, type HarnessExecutable } from './turn.js';
import type {
  BaaEndpointConfig,
  EnterpriseEnvPlan,
  HarnessAdapter,
  LoadoutInput,
  LoadoutReport,
  LoweredSkill,
  LowerSkillOptions,
  ParsedTrace,
  PreparedSession,
  SkillInvocation,
  TraceToolCall,
  TurnRequest,
  TurnResult,
} from './types.js';

export const OPENCODE_PINNED_VERSION = '2.4.4';
export const OPENCODE_NPM_PACKAGE = '@opencode/cli';
export const OPENCODE_SKILL_ROOT = '.agents/skills';
export const OPENCODE_DEFAULT_PUBLIC_PROVIDER = 'opencode-go';
export const OPENCODE_VPC_PROVIDER = 'skf-vpc';

export const OPENCODE_HARDENING_ENV: Readonly<Record<string, string>> = { OPENCODE_DISABLE_AUTOUPDATE: '1' };

export const OPENCODE_INSPECTIONS: readonly { key: string; args: string[] }[] = [
  { key: 'debug paths', args: ['debug', 'paths'] }, // rejects --standalone (G-O1)
  { key: 'plugin list --standalone', args: ['plugin', 'list', '--standalone'] },
];

export interface OpenCodeAdapterOptions {
  executable?: HarnessExecutable;
  /** Host env used to locate host auth.json / rg cache (default `process.env`). */
  hostEnv?: NodeJS.ProcessEnv;
  /** Explicit host rg binary to provision (default: `$XDG_CACHE_HOME/opencode/bin/rg[.exe]`). */
  hostRgPath?: string | null;
}

const rgName = (): string => (process.platform === 'win32' ? 'rg.exe' : 'rg');

export class OpenCodeAdapter implements HarnessAdapter {
  readonly id = 'opencode' as const;
  readonly pinnedVersion = OPENCODE_PINNED_VERSION;
  readonly npmPackage = OPENCODE_NPM_PACKAGE;
  readonly skillRoot = OPENCODE_SKILL_ROOT;
  private readonly exe: HarnessExecutable;
  private readonly hostEnv: NodeJS.ProcessEnv;

  constructor(private readonly opts: OpenCodeAdapterOptions = {}) {
    this.exe = opts.executable ?? { cmd: 'opencode' };
    this.hostEnv = opts.hostEnv ?? process.env;
  }

  lowerSkill(ir: CapabilityIR, opts: LowerSkillOptions): Promise<LoweredSkill> {
    return lowerCapability(this.id, this.skillRoot, ir, opts);
  }

  private hostAuthFile(hostEnv: NodeJS.ProcessEnv): string {
    return path.join(hostEnv.XDG_DATA_HOME ?? path.join(os.homedir(), '.local', 'share'), 'opencode', 'auth.json');
  }

  buildEnterpriseEnv(baa: BaaEndpointConfig, hostEnv: NodeJS.ProcessEnv = this.hostEnv): EnterpriseEnvPlan {
    const base = { harness: this.id, endpoint: baa.kind, homeFileEnv: {} } as const;
    // BAA modes never fetch the public model catalog (models.opencode.ai is not a BAA host). Gate 1 found the
    // switch in the binary; it is not yet live-tested, and a blocked catalog fetch is non-fatal either way.
    const noCatalog = { OPENCODE_DISABLE_MODELS_FETCH: '1' };
    let plan: EnterpriseEnvPlan;
    switch (baa.kind) {
      case 'public-oss': {
        const provider = baa.provider ?? OPENCODE_DEFAULT_PUBLIC_PROVIDER;
        if (!/^[a-z0-9][a-z0-9-]*$/.test(provider)) throw new AdapterError('INVALID_BAA_CONFIG', `opencode: invalid provider id ${provider}`);
        let entry: unknown;
        let authMode: string;
        if (baa.apiKey) {
          entry = { type: 'api', key: baa.apiKey };
          authMode = `file:$XDG_DATA_HOME/opencode/auth.json{${provider}} (explicit key)`;
        } else {
          const hostAuth = this.hostAuthFile(hostEnv);
          const all: unknown = existsSync(hostAuth) ? JSON.parse(readFileSync(hostAuth, 'utf8')) : {};
          entry = isObject(all) ? all[provider] : undefined;
          if (!entry) throw new AdapterError('MISSING_CREDENTIALS', `opencode: no credential for provider "${provider}" in host auth.json`);
          authMode = `file:$XDG_DATA_HOME/opencode/auth.json{${provider}} (single entry copied)`;
        }
        plan = {
          ...base,
          env: {},
          allowHosts: ['opencode.ai', 'models.opencode.ai'],
          authMode,
          defaultModel: null,
          // ONE provider entry only — never the host's full auth.json.
          homeFiles: [{ relPath: '.local/share/opencode/auth.json', content: JSON.stringify({ [provider]: entry }, null, 2) }],
        };
        break;
      }
      case 'bedrock': {
        const region = assertRegion(baa.region, 'bedrock');
        const env: Record<string, string> = { ...noCatalog, AWS_REGION: region };
        const bearer = baa.bearerToken ?? firstEnv(hostEnv, 'AWS_BEARER_TOKEN_BEDROCK');
        const keyId = baa.accessKeyId ?? firstEnv(hostEnv, 'AWS_ACCESS_KEY_ID');
        const secret = baa.secretAccessKey ?? firstEnv(hostEnv, 'AWS_SECRET_ACCESS_KEY');
        if (bearer) env.AWS_BEARER_TOKEN_BEDROCK = bearer;
        else if (keyId && secret) {
          Object.assign(env, { AWS_ACCESS_KEY_ID: keyId, AWS_SECRET_ACCESS_KEY: secret });
          const sessionToken = baa.sessionToken ?? firstEnv(hostEnv, 'AWS_SESSION_TOKEN');
          if (sessionToken) env.AWS_SESSION_TOKEN = sessionToken;
        } else throw new AdapterError('MISSING_CREDENTIALS', 'opencode bedrock: set AWS_BEARER_TOKEN_BEDROCK or AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY');
        plan = {
          ...base, env, homeFiles: [],
          allowHosts: [`bedrock-runtime.${region}.amazonaws.com`, `bedrock.${region}.amazonaws.com`],
          authMode: bearer ? 'env:AWS_BEARER_TOKEN_BEDROCK' : 'env:AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY',
          defaultModel: 'amazon-bedrock/',
        };
        break;
      }
      case 'azure':
      case 'foundry': {
        const resource = assertResource(baa.resource, 'azure');
        const apiKey = baa.apiKey ?? firstEnv(hostEnv, 'AZURE_API_KEY');
        if (!apiKey) throw new AdapterError('MISSING_CREDENTIALS', 'opencode azure: set AZURE_API_KEY');
        plan = {
          ...base, homeFiles: [],
          env: { ...noCatalog, AZURE_RESOURCE_NAME: resource, AZURE_API_KEY: apiKey },
          allowHosts: [`${resource}.openai.azure.com`, `${resource}.services.ai.azure.com`],
          authMode: 'env:AZURE_API_KEY',
          defaultModel: 'azure/',
        };
        break;
      }
      case 'vertex': {
        const location = assertRegion(baa.region, 'vertex');
        const homeFiles: EnterpriseEnvPlan['homeFiles'] = [];
        const homeFileEnv: Record<string, string> = {};
        if (baa.credentialsFile) {
          homeFiles.push({ relPath: '.config/gcloud/application_default_credentials.json', content: readFileSync(baa.credentialsFile, 'utf8') });
          homeFileEnv.GOOGLE_APPLICATION_CREDENTIALS = '.config/gcloud/application_default_credentials.json';
        }
        plan = {
          ...base, homeFiles, homeFileEnv,
          env: { ...noCatalog, GOOGLE_CLOUD_PROJECT: baa.projectId, VERTEX_LOCATION: location },
          allowHosts: [...(location === 'global' ? [] : [`${location}-aiplatform.googleapis.com`]), 'aiplatform.googleapis.com', 'oauth2.googleapis.com'],
          authMode: baa.credentialsFile ? 'file:$HOME/.config/gcloud/application_default_credentials.json (ADC)' : 'ADC (ambient workload identity)',
          defaultModel: 'google-vertex/',
        };
        break;
      }
      case 'vpc-gateway': {
        const host = gatewayHost(baa.baseUrl);
        const models = baa.models?.length ? baa.models : ['default'];
        const apiKey = baa.apiKey ?? firstEnv(hostEnv, 'SKF_VPC_API_KEY');
        const config = {
          $schema: 'https://opencode.ai/config.json',
          provider: {
            [OPENCODE_VPC_PROVIDER]: {
              npm: '@ai-sdk/openai-compatible',
              name: 'SkillForge customer VPC gateway',
              options: { baseURL: baa.baseUrl, ...(apiKey ? { apiKey: '{env:SKF_VPC_API_KEY}' } : {}) },
              models: Object.fromEntries(models.map((m) => [m, { name: m }])),
            },
          },
        };
        plan = {
          ...base, homeFiles: [],
          env: { ...noCatalog, OPENCODE_CONFIG_CONTENT: JSON.stringify(config), ...(apiKey ? { SKF_VPC_API_KEY: apiKey } : {}) },
          allowHosts: [host],
          authMode: apiKey ? 'env:SKF_VPC_API_KEY (referenced from OPENCODE_CONFIG_CONTENT)' : 'none (gateway-terminated auth)',
          defaultModel: `${OPENCODE_VPC_PROVIDER}/${models[0]}`,
        };
        break;
      }
    }
    assertBaaAllowlist(plan);
    return plan;
  }

  /** Locates + verifies the host rg binary (must be a regular file that answers `--version` with "ripgrep"). */
  verifiedHostRg(): { file: string; sha256: string } | null {
    const src = this.opts.hostRgPath !== undefined
      ? this.opts.hostRgPath
      : path.join(this.hostEnv.XDG_CACHE_HOME ?? path.join(os.homedir(), '.cache'), 'opencode', 'bin', rgName());
    if (!src || !existsSync(src) || !statSync(src).isFile()) return null;
    const probe = spawnSync(src, ['--version'], { encoding: 'utf8', timeout: 10_000, windowsHide: true });
    if (probe.status !== 0 || !/^ripgrep \d/.test(probe.stdout)) return null;
    return { file: src, sha256: createHash('sha256').update(readFileSync(src)).digest('hex') };
  }

  async prepareSession(session: SandboxSession, plan: EnterpriseEnvPlan): Promise<PreparedSession> {
    const prepared: PreparedSession = { homeFiles: [], toolBinaries: [], notes: [] };
    writePlanHomeFiles(session, plan, prepared);
    if (session.backend === 'docker') {
      prepared.notes.push('rg: provided by the image (apt ripgrep); host binary not copied into the container');
      return prepared;
    }
    const rg = this.verifiedHostRg();
    if (!rg) {
      prepared.notes.push('rg: no verified host ripgrep in the OpenCode cache; grep tool will try (and be blocked from) downloading it');
      return prepared;
    }
    // Copy ONLY the rg binary — the rest of the host cache holds ambient plugin packages (Gate 3).
    const dest = path.join(session.paths.xdgCacheHome, 'opencode', 'bin', rgName());
    mkdirSync(path.dirname(dest), { recursive: true });
    copyFileSync(rg.file, dest);
    if (process.platform !== 'win32') chmodSync(dest, 0o755);
    prepared.toolBinaries.push({ file: dest, sha256: rg.sha256 });
    return prepared;
  }

  executeTurn(session: SandboxSession, req: TurnRequest): Promise<TurnResult> {
    const args = ['run', '--standalone', '--format', 'json'];
    const model = req.model ?? req.plan.defaultModel;
    if (model && !model.endsWith('/')) args.push('--model', model);
    else if (model) throw new AdapterError('INVALID_BAA_CONFIG', `opencode ${req.plan.endpoint}: pass a model id (e.g. "${model}<model>")`);
    args.push(req.prompt);
    return runTurn(this, session, req, this.exe, { args, inspections: [...OPENCODE_INSPECTIONS], hardeningEnv: { ...OPENCODE_HARDENING_ENV } });
  }

  parseTrace(stdout: string): ParsedTrace {
    return parseOpenCodeTrace(stdout);
  }

  verifyCleanLoadout(input: LoadoutInput): LoadoutReport {
    return verifyOpenCodeLoadout(input);
  }
}

/** `opencode run --standalone --format json` → normalized trace. */
export function parseOpenCodeTrace(stdout: string): ParsedTrace {
  const events = jsonLines(stdout);
  const toolCalls: TraceToolCall[] = [];
  const skillInvocations: SkillInvocation[] = [];
  let lastTool = -1;
  let usageSeen = false;
  const u = { input: 0, output: 0, reasoning: 0, cacheRead: 0, cacheWrite: 0, cost: 0 };
  events.forEach((ev, i) => {
    const part = isObject(ev.part) ? ev.part : null;
    if (ev.type === 'tool_use' && part && part.type === 'tool') {
      lastTool = i;
      const tool = String(part.tool ?? '');
      const state = isObject(part.state) ? part.state : {};
      const input = isObject(state.input) ? state.input : {};
      toolCalls.push({ tool, input, output: str(state.output) });
      if (tool === 'skill') {
        const meta = isObject(state.metadata) && isObject(state.metadata.metadata) ? state.metadata.metadata : {};
        const name = str(input.id) ?? str(input.name) ?? str(meta.name);
        if (name) skillInvocations.push({ skill: name, via: 'skill-tool', evidence: JSON.stringify(input).slice(0, 160) });
      } else if (tool === 'read') {
        const file = str(input.path) ?? str(input.filePath) ?? '';
        const m = file.match(SKILL_MD_PATH);
        if (m?.[1]) skillInvocations.push({ skill: m[1], via: 'read-skill-md', evidence: file.slice(-160) });
      }
    }
    if (ev.type === 'step_finish' && part && isObject(part.tokens)) {
      usageSeen = true;
      const t = part.tokens;
      u.input += num(t.input) ?? 0;
      u.output += num(t.output) ?? 0;
      u.reasoning += num(t.reasoning) ?? 0;
      if (isObject(t.cache)) {
        u.cacheRead += num(t.cache.read) ?? 0;
        u.cacheWrite += num(t.cache.write) ?? 0;
      }
      u.cost += num(part.cost) ?? 0;
    }
  });
  const texts = (from: number) =>
    events.slice(from).filter((e) => e.type === 'text' && isObject(e.part) && typeof e.part.text === 'string').map((e) => String((e.part as { text: string }).text));
  const after = texts(lastTool + 1);
  return {
    harness: 'opencode',
    eventCount: events.length,
    toolCalls,
    skillInvocations,
    invokedSkills: [...new Set(skillInvocations.map((s) => s.skill))],
    finalText: (after.length ? after : texts(0)).join('\n'),
    usage: usageSeen ? { input: u.input, output: u.output, cacheRead: u.cacheRead, cacheWrite: u.cacheWrite, reasoning: u.reasoning, costUsd: u.cost } : null,
    init: null,
    isError: events.some((e) => e.type === 'error') ? true : null,
  };
}

const PATH_LINE = /^(home|data|cache|config|state)\s+(.+)$/;
const norm = (p: string): string => p.trim().replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase();

/**
 * G-O4: the run trace has no loadout, so prove it from side channels: every `debug paths` root must live under
 * the isolated HOME (5 roots), `plugin list --standalone` must list nothing, and HOME must hold zero SKILL.md.
 */
export function verifyOpenCodeLoadout(input: LoadoutInput): LoadoutReport {
  const paths = input.inspections?.['debug paths'];
  const plugins = input.inspections?.['plugin list --standalone'];
  const homeSkillFiles = countSkillFiles(input.homeDir);
  const pathLines = (paths?.stdout ?? '').split(/\r?\n/).map((l) => l.trim().match(PATH_LINE)).filter((m): m is RegExpMatchArray => m !== null);
  const home = norm(input.guestHome);
  const outside = pathLines.filter((m) => !norm(m[2]!).startsWith(home)).map((m) => `${m[1]} ${m[2]}`);
  const pluginRows = (plugins?.stdout ?? '').split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !/^(ID\s+VERSION\b|No plugins found)/.test(l));
  const verified = paths?.exitCode === 0 && plugins?.exitCode === 0 && pathLines.length === 5;
  const notes: string[] = [];
  if (!paths || !plugins) notes.push('side-channel inspections missing');
  else if (!verified) notes.push(`inspection failed: debug paths exit ${paths.exitCode} (${pathLines.length}/5 roots), plugin list exit ${plugins.exitCode}`);
  return {
    source: 'opencode debug paths + plugin list --standalone + isolated-home SKILL.md scan',
    verified,
    ambientSkillsLoaded: verified ? outside.length + homeSkillFiles : null,
    ambientPluginsLoaded: verified ? pluginRows.length : null,
    ambientSkills: outside,
    ambientPlugins: pluginRows,
    installedSkillsVisible: [],
    homeSkillFiles,
    notes,
  };
}
