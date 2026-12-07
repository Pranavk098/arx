/**
 * Pinned v1 harness H1: `@anthropic-ai/claude-code@2.1.336` (Gate 1 decision).
 *
 * - Lowering: `.claude/skills/<slug>/SKILL.md` (+ artifacts), clean UTF-8, no BOM.
 * - Auth: env only — `ANTHROPIC_API_KEY` or `CLAUDE_CODE_OAUTH_TOKEN`. `~/.claude/.credentials.json` is NEVER
 *   read or copied (Gate 1 G-C2: it holds a rotating refresh token).
 * - Hardening: `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_AUTOUPDATER=1`.
 * - Trace: `-p --output-format stream-json --verbose`. Loadout from `system/init` against the pinned bundled-skill
 *   manifest (G-C1: init.skills has no provenance, so name-based host matching false-positives).
 */
import { readFileSync } from 'node:fs';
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

export const CLAUDE_PINNED_VERSION = '2.1.336';
export const CLAUDE_NPM_PACKAGE = '@anthropic-ai/claude-code';
export const CLAUDE_SKILL_ROOT = '.claude/skills';

/**
 * Skills bundled inside the Claude Code 2.1.336 binary, observed in `system/init` of a run whose HOME held zero
 * SKILL.md files and only `@builtin` plugins (Gate 1). Re-baseline whenever the pin moves.
 */
export const CLAUDE_BUNDLED_SKILLS: ReadonlySet<string> = new Set([
  'deep-research', 'dataviz', 'update-config', 'verify', 'debug', 'code-review', 'simplify', 'batch',
  'fewer-permission-prompts', 'doctor', 'loop', 'schedule', 'claude-api', 'workflow-authoring', 'run',
  'run-skill-generator', 'plugin-authoring',
]);

export const CLAUDE_HARDENING_ENV: Readonly<Record<string, string>> = {
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: '1',
  DISABLE_AUTOUPDATER: '1',
};

export interface ClaudeAdapterOptions {
  executable?: HarnessExecutable;
}

const isBuiltinPlugin = (p: { source: string | null; path: string | null }): boolean => p.path === 'builtin' || String(p.source ?? '').endsWith('@builtin');

export class ClaudeCodeAdapter implements HarnessAdapter {
  readonly id = 'claude' as const;
  readonly pinnedVersion = CLAUDE_PINNED_VERSION;
  readonly npmPackage = CLAUDE_NPM_PACKAGE;
  readonly skillRoot = CLAUDE_SKILL_ROOT;
  private readonly exe: HarnessExecutable;

  constructor(opts: ClaudeAdapterOptions = {}) {
    this.exe = opts.executable ?? { cmd: 'claude' };
  }

  lowerSkill(ir: CapabilityIR, opts: LowerSkillOptions): Promise<LoweredSkill> {
    return lowerCapability(this.id, this.skillRoot, ir, opts);
  }

  buildEnterpriseEnv(baa: BaaEndpointConfig, hostEnv: NodeJS.ProcessEnv = process.env): EnterpriseEnvPlan {
    const base = { harness: this.id, endpoint: baa.kind, defaultModel: null, homeFiles: [], homeFileEnv: {} } as const;
    let plan: EnterpriseEnvPlan;
    switch (baa.kind) {
      case 'public-oss': {
        const apiKey = baa.apiKey ?? firstEnv(hostEnv, 'ANTHROPIC_API_KEY');
        const oauth = baa.oauthToken ?? firstEnv(hostEnv, 'CLAUDE_CODE_OAUTH_TOKEN');
        if (!apiKey && !oauth) {
          throw new AdapterError('MISSING_CREDENTIALS', 'claude public: set ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN (claude setup-token); ~/.claude/.credentials.json is never copied (G-C2)');
        }
        plan = {
          ...base, homeFiles: [], homeFileEnv: {},
          env: apiKey ? { ANTHROPIC_API_KEY: apiKey } : { CLAUDE_CODE_OAUTH_TOKEN: oauth! },
          allowHosts: ['api.anthropic.com'],
          authMode: apiKey ? 'env:ANTHROPIC_API_KEY' : 'env:CLAUDE_CODE_OAUTH_TOKEN',
        };
        break;
      }
      case 'vertex': {
        const region = assertRegion(baa.region, 'vertex');
        if (!/^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(baa.projectId)) throw new AdapterError('INVALID_BAA_CONFIG', `vertex: invalid projectId ${JSON.stringify(baa.projectId)}`);
        const homeFiles: EnterpriseEnvPlan['homeFiles'] = [];
        const homeFileEnv: Record<string, string> = {};
        if (baa.credentialsFile) {
          homeFiles.push({ relPath: '.config/gcloud/application_default_credentials.json', content: readFileSync(baa.credentialsFile, 'utf8') });
          homeFileEnv.GOOGLE_APPLICATION_CREDENTIALS = '.config/gcloud/application_default_credentials.json';
        }
        plan = {
          ...base, homeFiles, homeFileEnv,
          env: { CLAUDE_CODE_USE_VERTEX: '1', ANTHROPIC_VERTEX_PROJECT_ID: baa.projectId, CLOUD_ML_REGION: region },
          // Regional aiplatform endpoint (+ global host for region "global"), ADC token exchange.
          allowHosts: [...(region === 'global' ? [] : [`${region}-aiplatform.googleapis.com`]), 'aiplatform.googleapis.com', 'oauth2.googleapis.com'],
          authMode: baa.credentialsFile ? 'file:$HOME/.config/gcloud/application_default_credentials.json (ADC)' : 'ADC (ambient workload identity)',
        };
        break;
      }
      case 'bedrock': {
        const region = assertRegion(baa.region, 'bedrock');
        const env: Record<string, string> = { CLAUDE_CODE_USE_BEDROCK: '1', AWS_REGION: region };
        const bearer = baa.bearerToken ?? firstEnv(hostEnv, 'AWS_BEARER_TOKEN_BEDROCK');
        const keyId = baa.accessKeyId ?? firstEnv(hostEnv, 'AWS_ACCESS_KEY_ID');
        const secret = baa.secretAccessKey ?? firstEnv(hostEnv, 'AWS_SECRET_ACCESS_KEY');
        if (bearer) env.AWS_BEARER_TOKEN_BEDROCK = bearer;
        else if (keyId && secret) {
          Object.assign(env, { AWS_ACCESS_KEY_ID: keyId, AWS_SECRET_ACCESS_KEY: secret });
          const session = baa.sessionToken ?? firstEnv(hostEnv, 'AWS_SESSION_TOKEN');
          if (session) env.AWS_SESSION_TOKEN = session;
        } else throw new AdapterError('MISSING_CREDENTIALS', 'claude bedrock: set AWS_BEARER_TOKEN_BEDROCK or AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY');
        plan = {
          ...base, homeFiles: [], homeFileEnv: {}, env,
          // Claude Code calls the control plane too (Gate 1 live CONNECT log).
          allowHosts: [`bedrock-runtime.${region}.amazonaws.com`, `bedrock.${region}.amazonaws.com`],
          authMode: bearer ? 'env:AWS_BEARER_TOKEN_BEDROCK' : 'env:AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY',
        };
        break;
      }
      case 'foundry':
      case 'azure': {
        const resource = assertResource(baa.resource, 'foundry');
        const apiKey = baa.apiKey ?? firstEnv(hostEnv, 'ANTHROPIC_FOUNDRY_API_KEY');
        if (!apiKey) throw new AdapterError('MISSING_CREDENTIALS', 'claude foundry: set ANTHROPIC_FOUNDRY_API_KEY');
        plan = {
          ...base, homeFiles: [], homeFileEnv: {},
          env: { CLAUDE_CODE_USE_FOUNDRY: '1', ANTHROPIC_FOUNDRY_RESOURCE: resource, ANTHROPIC_FOUNDRY_API_KEY: apiKey },
          allowHosts: [`${resource}.services.ai.azure.com`],
          authMode: 'env:ANTHROPIC_FOUNDRY_API_KEY',
        };
        break;
      }
      case 'vpc-gateway': {
        const host = gatewayHost(baa.baseUrl);
        const apiKey = baa.apiKey ?? firstEnv(hostEnv, 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_API_KEY');
        plan = {
          ...base, homeFiles: [], homeFileEnv: {},
          env: { ANTHROPIC_BASE_URL: baa.baseUrl, ...(apiKey ? { ANTHROPIC_AUTH_TOKEN: apiKey } : {}) },
          // ONLY the gateway: Gate 1 caught one side call still aimed at api.anthropic.com — the proxy must block it.
          allowHosts: [host],
          authMode: apiKey ? 'env:ANTHROPIC_AUTH_TOKEN' : 'none (gateway-terminated auth)',
        };
        break;
      }
    }
    assertBaaAllowlist(plan);
    return plan;
  }

  async prepareSession(session: SandboxSession, plan: EnterpriseEnvPlan): Promise<PreparedSession> {
    const prepared: PreparedSession = { homeFiles: [], toolBinaries: [], notes: ['claude: env-only auth; no credentials file copied (G-C2)'] };
    writePlanHomeFiles(session, plan, prepared);
    return prepared;
  }

  executeTurn(session: SandboxSession, req: TurnRequest): Promise<TurnResult> {
    const args = ['-p', '--output-format', 'stream-json', '--verbose', '--permission-mode', req.permissionMode ?? 'bypassPermissions'];
    if (req.model ?? req.plan.defaultModel) args.push('--model', (req.model ?? req.plan.defaultModel)!);
    args.push(req.prompt);
    return runTurn(this, session, req, this.exe, { args, hardeningEnv: { ...CLAUDE_HARDENING_ENV } });
  }

  parseTrace(stdout: string): ParsedTrace {
    return parseClaudeTrace(stdout);
  }

  verifyCleanLoadout(input: LoadoutInput): LoadoutReport {
    return verifyClaudeLoadout(input);
  }
}

/** `claude -p --output-format stream-json --verbose` → normalized trace. */
export function parseClaudeTrace(stdout: string): ParsedTrace {
  const events = jsonLines(stdout);
  const toolCalls: TraceToolCall[] = [];
  const skillInvocations: SkillInvocation[] = [];
  for (const ev of events) {
    if (ev.type !== 'assistant' || !isObject(ev.message) || !Array.isArray(ev.message.content)) continue;
    for (const c of ev.message.content as unknown[]) {
      if (!isObject(c) || c.type !== 'tool_use') continue;
      const tool = String(c.name ?? '');
      const input = isObject(c.input) ? c.input : {};
      toolCalls.push({ tool, input, output: null });
      if (tool === 'Skill') {
        const name = str(input.skill) ?? str(input.command) ?? str(input.name);
        if (name) skillInvocations.push({ skill: name.replace(/^\//, '').split(/[\s:]/).pop()!, via: 'skill-tool', evidence: JSON.stringify(input).slice(0, 160) });
      } else if (/^(read|read_file|view)$/i.test(tool)) {
        const file = str(input.file_path) ?? str(input.path) ?? '';
        const m = file.match(SKILL_MD_PATH);
        if (m?.[1]) skillInvocations.push({ skill: m[1], via: 'read-skill-md', evidence: file.slice(-160) });
      }
    }
  }
  const init = events.find((e) => e.type === 'system' && e.subtype === 'init');
  const result = events.filter((e) => e.type === 'result').pop();
  const usage = result && isObject(result.usage) ? result.usage : null;
  const finalText = result && typeof result.result === 'string'
    ? result.result
    : events.filter((e) => e.type === 'assistant' && isObject(e.message) && Array.isArray(e.message.content))
        .flatMap((e) => ((e.message as { content: unknown[] }).content).filter((c) => isObject(c) && c.type === 'text').map((c) => String((c as { text?: unknown }).text ?? '')))
        .join('\n');
  return {
    harness: 'claude',
    eventCount: events.length,
    toolCalls,
    skillInvocations,
    invokedSkills: [...new Set(skillInvocations.map((s) => s.skill))],
    finalText,
    usage: usage
      ? {
          input: num(usage.input_tokens),
          output: num(usage.output_tokens),
          cacheRead: num(usage.cache_read_input_tokens),
          cacheWrite: num(usage.cache_creation_input_tokens),
          reasoning: isObject(usage.output_tokens_details) ? num(usage.output_tokens_details.thinking_tokens) : null,
          costUsd: num(result?.total_cost_usd),
        }
      : null,
    init: init
      ? {
          version: str(init.claude_code_version),
          skills: (Array.isArray(init.skills) ? init.skills : []).map((s: unknown) => (isObject(s) ? String(s.name) : String(s))),
          plugins: (Array.isArray(init.plugins) ? init.plugins : []).filter(isObject).map((p) => ({ name: String(p.name ?? ''), source: str(p.source), path: str(p.path) })),
          mcpServers: Array.isArray(init.mcp_servers) ? init.mcp_servers.length : 0,
        }
      : null,
    isError: result && typeof result.is_error === 'boolean' ? result.is_error : null,
  };
}

/** Ambient = loaded but neither bundled with 2.1.336 nor deliberately installed for this arm; plus stray HOME SKILL.md files. */
export function verifyClaudeLoadout(input: LoadoutInput): LoadoutReport {
  const init = parseClaudeTrace(input.stdout).init;
  const homeSkillFiles = countSkillFiles(input.homeDir);
  if (!init) {
    return {
      source: 'claude system/init', verified: false, ambientSkillsLoaded: null, ambientPluginsLoaded: null,
      ambientSkills: [], ambientPlugins: [], installedSkillsVisible: [], homeSkillFiles, notes: ['no system/init event in trace'],
    };
  }
  const ambientSkills = init.skills.filter((s) => !CLAUDE_BUNDLED_SKILLS.has(s) && !input.installedSkills.includes(s));
  const ambientPlugins = init.plugins.filter((p) => !isBuiltinPlugin(p)).map((p) => p.source ?? p.name);
  const notes: string[] = [];
  if (init.version && init.version !== CLAUDE_PINNED_VERSION) notes.push(`version drift: trace reports ${init.version}, pinned ${CLAUDE_PINNED_VERSION} (re-baseline CLAUDE_BUNDLED_SKILLS)`);
  if (init.mcpServers > 0) notes.push(`${init.mcpServers} MCP server(s) loaded`);
  return {
    source: 'claude system/init + pinned bundled-skill manifest',
    verified: true,
    ambientSkillsLoaded: ambientSkills.length + homeSkillFiles,
    ambientPluginsLoaded: ambientPlugins.length + init.mcpServers,
    ambientSkills,
    ambientPlugins,
    installedSkillsVisible: input.installedSkills.filter((n) => init.skills.includes(n)),
    homeSkillFiles,
    notes,
  };
}
