/**
 * Ring-3 native harness hook engine: evaluates Claude Code `PreToolUse` (and OpenCode) tool
 * calls against Cedar policy text with the official Cedar engine and answers in the Claude
 * Code hook protocol (`allow` / `deny` / `ask`).
 *
 * Cedar only has `permit` and `forbid`, so "ask" is modelled as a `forbid` policy annotated
 * `@decision("ask")`. A matched forbid without that annotation is a hard deny and always wins
 * over ask; a call no permit matches is denied (Cedar default-deny).
 */
import { performance } from 'node:perf_hooks';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import { appendAuditRecordToFile } from './audit.js';
import { extractUrlsFromArgs } from './network-guard.js';
import { cedarEngineVersion, evaluateNativeCedar, type MatchedCedarPolicy } from './policy.js';

export interface PreToolUseInput {
  hook_event_name?: string;
  session_id?: string;
  cwd?: string;
  tool_name: string;
  tool_input: Record<string, unknown>;
}

export interface PreToolUseOutput {
  hookSpecificOutput: {
    hookEventName: 'PreToolUse';
    permissionDecision: 'allow' | 'deny' | 'ask';
    permissionDecisionReason: string;
  };
  cedarVersion: string;
  matchedRule?: string;
}

export interface NativeHookOptions {
  /** Cedar policy text to evaluate instead of `DEFAULT_HOOK_CEDAR_POLICY`. */
  cedarPolicyText?: string;
  /** Hosts (exact, case-insensitive) that network egress may reach without confirmation. */
  allowHosts?: Iterable<string>;
  /** NDJSON file receiving one hash-chained audit entry per evaluation. */
  auditLogPath?: string;
  /** Harness name used as the resource server for built-in tools. Default `claude-code`. */
  harness?: string;
}

/**
 * Default stronghold policy. Request model: `context.kind` is one of `read`, `write`, `shell`,
 * `fetch`, `other`; `context.text` is the lowercased command/path/url with single spaces and
 * ` | ` pipes, padded by a space on each side; `context.segments` is the same text with every
 * path or shell delimiter turned into `/` and wrapped in `/`; `context.hosts` holds the URL
 * hosts in the tool input and `context.allowHosts` the allowlist.
 */
export const DEFAULT_HOOK_CEDAR_POLICY = `// ARX stronghold default PreToolUse policy (official Cedar policy language).

@id("allow-local-dev")
permit(principal, action, resource);

@id("deny-credential-paths")
@reason("access to credential or secret files is blocked")
forbid(principal, action, resource)
when {
  ["read", "write", "shell"].contains(context.kind) &&
  (context.segments like "*/.ssh/*" ||
   context.segments like "*id_rsa*" ||
   context.segments like "*id_ed25519*" ||
   context.segments like "*/.aws/credentials/*" ||
   context.segments like "*/.env/*" ||
   context.segments like "*/.env.local/*" ||
   context.segments like "*/.env.production/*" ||
   context.segments like "*/etc/shadow/*" ||
   context.segments like "*/.kube/config/*" ||
   context.segments like "*/.netrc/*" ||
   context.segments like "*/.npmrc/*")
};

@id("deny-pipe-to-shell")
@reason("piping downloaded or decoded content into a shell is blocked")
forbid(principal, action, resource)
when {
  context.kind == "shell" &&
  (context.text like "*curl *" ||
   context.text like "*wget *" ||
   context.text like "*base64 -d*" ||
   context.text like "*base64 --decode*") &&
  (context.text like "*| sh *" ||
   context.text like "*| bash *" ||
   context.text like "*| zsh *" ||
   context.text like "*| sudo sh *" ||
   context.text like "*| sudo bash *" ||
   context.text like "*| /bin/sh *" ||
   context.text like "*| /bin/bash *")
};

@id("deny-dotfile-hook-tampering")
@reason("modifying git hooks, editor MCP config or shell startup files is blocked")
forbid(principal, action, resource)
when {
  ["write", "shell"].contains(context.kind) &&
  (context.segments like "*/.git/hooks/*" ||
   context.segments like "*/.cursor/mcp.json/*" ||
   context.segments like "*/.bashrc/*" ||
   context.segments like "*/.zshrc/*")
};

@id("ask-network-egress")
@decision("ask")
@reason("network egress to a host that is not allowlisted needs confirmation")
forbid(principal, action, resource)
when {
  (context.kind == "fetch" ||
   (context.kind == "shell" && (context.text like "*curl *" || context.text like "*wget *"))) &&
  (context.hosts.isEmpty() || !context.allowHosts.containsAll(context.hosts))
};

@id("ask-destructive-command")
@decision("ask")
@reason("destructive command needs confirmation")
forbid(principal, action, resource)
when {
  ["shell", "other"].contains(context.kind) &&
  (context.text like "*rm -rf*" ||
   context.text like "*rm -fr*" ||
   context.text like "*git push --force*" ||
   context.text like "*git push -f *" ||
   context.text like "*drop table*" ||
   context.text like "*drop database*" ||
   context.text like "*terraform apply*" ||
   context.text like "*terraform destroy*" ||
   context.text like "*vercel *--prod*")
};
`;

type ToolKind = 'read' | 'write' | 'shell' | 'fetch' | 'other';

const TOOL_KINDS: Record<string, ToolKind> = {
  read: 'read',
  notebookread: 'read',
  view: 'read',
  grep: 'read',
  glob: 'read',
  ls: 'read',
  list: 'read',
  write: 'write',
  edit: 'write',
  multiedit: 'write',
  notebookedit: 'write',
  patch: 'write',
  bash: 'shell',
  shell: 'shell',
  webfetch: 'fetch',
  fetch: 'fetch',
};

/** Tool-input fields that name the file, command or URL a built-in tool acts on. */
const TARGET_FIELDS = ['file_path', 'filePath', 'path', 'notebook_path', 'command', 'url'] as const;

export function evaluatePreToolUseHook(input: PreToolUseInput, opts: NativeHookOptions = {}): PreToolUseOutput {
  const start = performance.now();
  const toolInput = input.tool_input ?? {};
  const { server, tool } = splitToolName(input.tool_name, opts.harness ?? 'claude-code');
  const kind = TOOL_KINDS[tool.toLowerCase()] ?? 'other';

  const targets: string[] = [];
  for (const field of TARGET_FIELDS) {
    const v = toolInput[field];
    if (typeof v === 'string' && v !== '') targets.push(v);
  }
  const raw = (kind === 'other' ? canonicalJson(toolInput) : targets.join(' ')).toLowerCase().replace(/\\/g, '/');
  const text = ` ${raw.replace(/\s*\|\s*/g, ' | ').replace(/\s+/g, ' ').trim()} `;
  const segments = `/${raw.replace(/[\s"'`;|&<>()=,:]+/g, '/')}/`.replace(/\/+/g, '/');
  const hosts = [...new Set(extractUrlsFromArgs(toolInput).map(hostOf).filter((h): h is string => h !== null))];
  const allowHosts = [...new Set([...(opts.allowHosts ?? [])].map((h) => h.toLowerCase()))];

  const version = cedarEngineVersion();
  let decision: PreToolUseOutput['hookSpecificOutput']['permissionDecision'];
  let reason: string;
  let matched: MatchedCedarPolicy | undefined;
  try {
    const result = evaluateNativeCedar(opts.cedarPolicyText ?? DEFAULT_HOOK_CEDAR_POLICY, {
      principal: { id: input.session_id ?? 'local', role: 'agent' },
      action: 'PreToolUse',
      resource: { server, tool, path: targets[0] ?? '', host: hosts[0] ?? '' },
      context: { kind, text, segments, hosts, allowHosts, harness: opts.harness ?? 'claude-code', cwd: input.cwd ?? '' },
    });
    const denies = result.matched.filter((m) => m.effect === 'forbid' && m.annotations['decision'] !== 'ask');
    const asks = result.matched.filter((m) => m.effect === 'forbid' && m.annotations['decision'] === 'ask');
    if (result.errors.length > 0) {
      decision = 'deny';
      reason = `Cedar evaluation error (fail-closed): ${result.errors.join('; ')}`;
    } else if (result.decision === 'allow') {
      decision = 'allow';
      matched = result.matched[0];
      reason = 'permitted by Cedar policy';
    } else if (denies.length > 0) {
      decision = 'deny';
      matched = denies[0];
    } else if (asks.length > 0) {
      decision = 'ask';
      matched = asks[0];
    } else {
      decision = 'deny';
      reason = 'no Cedar permit policy matched (default deny)';
    }
    if (matched !== undefined && decision !== 'allow') {
      reason = matched.annotations['reason'] ?? `matched Cedar policy ${matched.id}`;
    }
  } catch (err) {
    decision = 'deny';
    reason = `Cedar policy could not be loaded (fail-closed): ${(err as Error).message}`;
  }

  const output: PreToolUseOutput = {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: decision,
      permissionDecisionReason: `ARX Cedar ${version}: ${reason!}${matched !== undefined ? ` [${matched.id}]` : ''}`,
    },
    cedarVersion: version,
  };
  if (matched !== undefined) output.matchedRule = matched.id;

  if (opts.auditLogPath !== undefined) {
    appendAuditRecordToFile(opts.auditLogPath, {
      serverId: server,
      toolName: tool,
      principalId: input.session_id ?? 'local',
      argsSha256: sha256Hex(canonicalJson(toolInput)),
      effect: decision === 'allow' ? 'PERMIT' : decision === 'ask' ? 'REQUIRE_HITL' : 'DENY',
      reasons: [`HOOK-${decision.toUpperCase()}`],
      matchedRuleIds: matched !== undefined ? [matched.id] : [],
      latencyMs: performance.now() - start,
    });
  }
  return output;
}

/** `mcp__<server>__<tool>` → that server/tool; any other name is a built-in of the harness. */
function splitToolName(name: string, harness: string): { server: string; tool: string } {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  return m !== null ? { server: m[1]!, tool: m[2]! } : { server: harness, tool: name };
}

function hostOf(url: string): string | null {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  } catch {
    return null;
  }
}

/** A `.claude/settings.json` fragment registering the ARX hook for every tool call. */
export function generateClaudeCodeHookSettings(opts: { command?: string; policyPath?: string; auditLogPath?: string } = {}): {
  hooks: { PreToolUse: { matcher: string; hooks: { type: 'command'; command: string }[] }[] };
} {
  const parts = [opts.command ?? 'arx hook eval'];
  if (opts.policyPath !== undefined) parts.push('--policy', JSON.stringify(opts.policyPath));
  if (opts.auditLogPath !== undefined) parts.push('--audit-log', JSON.stringify(opts.auditLogPath));
  return { hooks: { PreToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: parts.join(' ') }] }] } };
}
