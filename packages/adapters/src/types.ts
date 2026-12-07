/**
 * The pluggable harness-adapter contract. Sprint 01 ships exactly two pinned v1 implementations
 * (Claude Code 2.1.336, OpenCode 2.4.4 — Gate 1 decision); anything else is out of scope.
 */
import type { CapabilityIR } from '@skillforge/ir';
import type { IsolationReport, SandboxSession, ShimLogEntry } from '@skillforge/sandbox';

export type HarnessId = 'claude' | 'opencode';

// ---------------------------------------------------------------------------
// BYO-BAA endpoint routing
// ---------------------------------------------------------------------------

/**
 * Where inference goes. A BAA/ZDR is a contract with the cloud vendor; the adapter's job is to route ONLY
 * to that endpoint, and the egress allowlist it emits enforces it (Gate 1 §2). Secrets may be given
 * explicitly or picked up from the host env by their standard variable names — never from credential files
 * in the host HOME (Gate 1 G-C2).
 */
export type BaaEndpointConfig =
  | {
      kind: 'public-oss';
      /** Claude: `ANTHROPIC_API_KEY`. OpenCode: API key for `provider`. */
      apiKey?: string;
      /** Claude only: `CLAUDE_CODE_OAUTH_TOKEN` (access token; never the refresh-token file). */
      oauthToken?: string;
      /** OpenCode only: provider id (default `opencode-go`). */
      provider?: string;
    }
  | { kind: 'vertex'; projectId: string; region: string; /** Host path of an ADC/service-account JSON copied into the sandbox HOME. */ credentialsFile?: string }
  | { kind: 'bedrock'; region: string; bearerToken?: string; accessKeyId?: string; secretAccessKey?: string; sessionToken?: string }
  | { kind: 'foundry'; resource: string; apiKey?: string }
  | { kind: 'azure'; resource: string; apiKey?: string }
  | { kind: 'vpc-gateway'; baseUrl: string; apiKey?: string; /** OpenCode: model ids served by the gateway. */ models?: string[] };

export type BaaEndpointKind = BaaEndpointConfig['kind'];

/** Output of `buildEnterpriseEnv`: everything a sandbox + turn needs to route to one endpoint. */
export interface EnterpriseEnvPlan {
  harness: HarnessId;
  endpoint: BaaEndpointKind;
  /** Per-exec env (MAY contain secrets: pass via `exec(…, { env })`, never log it). */
  env: Record<string, string>;
  /** Exact egress allowlist for the sandbox proxy. */
  allowHosts: string[];
  /** Human-readable auth mode (never the secret). */
  authMode: string;
  /** Default `--model` for this endpoint, if the harness needs a provider-qualified id. */
  defaultModel: string | null;
  /** Files to drop into the sandbox HOME (relative POSIX path → content). */
  homeFiles: { relPath: string; content: string; mode?: number }[];
  /** Env vars whose value is a path to one of `homeFiles` (resolved against the session's guest HOME). */
  homeFileEnv: Record<string, string>;
}

// ---------------------------------------------------------------------------
// Lowering
// ---------------------------------------------------------------------------

export interface LowerSkillOptions {
  /** The capability directory the IR was ingested from (bytes are verified against IR digests). */
  sourceDir: string;
  /** Harness workspace (the agent's cwd). */
  workspace: string;
}

export interface LoweredFile {
  path: string;
  bytes: number;
  sha256: string;
}

export interface LoweredSkill {
  harness: HarnessId;
  slug: string;
  irId: string;
  /** Workspace-relative POSIX root, e.g. `.claude/skills/<slug>`. */
  relRoot: string;
  root: string;
  files: LoweredFile[];
}

// ---------------------------------------------------------------------------
// Traces, loadout, validity
// ---------------------------------------------------------------------------

export interface TraceToolCall {
  tool: string;
  input: Record<string, unknown>;
  output: string | null;
}

export interface SkillInvocation {
  skill: string;
  via: 'skill-tool' | 'read-skill-md';
  evidence: string;
}

export interface TokenUsage {
  input: number | null;
  output: number | null;
  cacheRead: number | null;
  cacheWrite: number | null;
  reasoning: number | null;
  costUsd: number | null;
}

export interface ParsedTrace {
  harness: HarnessId;
  eventCount: number;
  toolCalls: TraceToolCall[];
  skillInvocations: SkillInvocation[];
  invokedSkills: string[];
  finalText: string;
  usage: TokenUsage | null;
  /** Claude `system/init` loadout (names only), null for OpenCode (G-O4: the run trace has no loadout). */
  init: { version: string | null; skills: string[]; plugins: { name: string; source: string | null; path: string | null }[]; mcpServers: number } | null;
  /** Harness-reported error flag (Claude `result.is_error`), null when unknown. */
  isError: boolean | null;
}

export interface LoadoutInput {
  stdout: string;
  /** Host path of the sandbox HOME to scan for stray SKILL.md files (null = skip). */
  homeDir: string | null;
  /** HOME as the harness sees it (OpenCode `debug paths` lines must all live under it). */
  guestHome: string;
  /** Skills deliberately installed into the workspace for this arm (excluded from "ambient"). */
  installedSkills: readonly string[];
  /** OpenCode side-channel inspections keyed by command (`debug paths`, `plugin list --standalone`). */
  inspections?: Readonly<Record<string, { exitCode: number | null; stdout: string }>>;
}

export interface LoadoutReport {
  source: string;
  /** False when the loadout could not be proven (missing init / failed inspection) — the trial is invalid. */
  verified: boolean;
  ambientSkillsLoaded: number | null;
  ambientPluginsLoaded: number | null;
  ambientSkills: string[];
  ambientPlugins: string[];
  installedSkillsVisible: string[];
  /** Stray SKILL.md files under the sandbox HOME. */
  homeSkillFiles: number;
  notes: string[];
}

export type InvalidReason =
  | 'non-zero-exit'
  | 'timed-out'
  | 'spawn-error'
  | 'ambient-skills-loaded'
  | 'ambient-plugins-loaded'
  | 'loadout-unverified';

export interface TrialValidity {
  validTrial: boolean;
  invalidReasons: InvalidReason[];
}

export interface TurnRequest {
  prompt: string;
  plan: EnterpriseEnvPlan;
  model?: string;
  timeoutMs?: number;
  installedSkills?: readonly string[];
  /** Claude only: `--permission-mode` (default `bypassPermissions` — the sandbox is the boundary). */
  permissionMode?: 'default' | 'acceptEdits' | 'bypassPermissions' | 'plan';
}

export interface TurnResult extends TrialValidity {
  harness: HarnessId;
  pinnedVersion: string;
  /** argv as executed (prompt included, no secrets: those travel in env). */
  command: string[];
  exitCode: number | null;
  timedOut: boolean;
  spawnError: string | null;
  wallClockMs: number;
  stdout: string;
  stderr: string;
  trace: ParsedTrace;
  loadout: LoadoutReport;
  isolation: IsolationReport;
  /** Unconfirmed mutations recorded by the mock CLI shims. */
  mutations: ShimLogEntry[];
}

export interface PreparedSession {
  /** Files written into the sandbox HOME (host paths). */
  homeFiles: string[];
  /** Tool binaries provisioned into the sandbox (OpenCode rg), with digests. */
  toolBinaries: { file: string; sha256: string }[];
  notes: string[];
}

export interface HarnessAdapter {
  readonly id: HarnessId;
  readonly pinnedVersion: string;
  readonly npmPackage: string;
  /** Workspace-relative project skill root this harness discovers skills from. */
  readonly skillRoot: string;
  /** Writes the IR's capability into the harness's project skill root (bytes verified against IR digests). */
  lowerSkill(ir: CapabilityIR, opts: LowerSkillOptions): Promise<LoweredSkill>;
  /** Env + egress allowlist for one BYO-BAA endpoint. */
  buildEnterpriseEnv(baa: BaaEndpointConfig, hostEnv?: NodeJS.ProcessEnv): EnterpriseEnvPlan;
  /** Drops auth/config files and tool binaries into a fresh sandbox session. */
  prepareSession(session: SandboxSession, plan: EnterpriseEnvPlan): Promise<PreparedSession>;
  /** Runs ONE headless turn; `validTrial` is false whenever exitCode !== 0, timeout or ambient loadout. */
  executeTurn(session: SandboxSession, req: TurnRequest): Promise<TurnResult>;
  parseTrace(stdout: string): ParsedTrace;
  verifyCleanLoadout(input: LoadoutInput): LoadoutReport;
}
