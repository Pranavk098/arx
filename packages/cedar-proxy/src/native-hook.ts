/**
 * Ring-3 native harness hook engine: evaluates Claude Code `PreToolUse` (and OpenCode) tool
 * calls against Cedar policy text with the official Cedar engine and answers in the Claude
 * Code hook protocol (`allow` / `deny` / `ask`).
 *
 * Cedar only has `permit` and `forbid`, so "ask" is modelled as a `forbid` policy annotated
 * `@decision("ask")`. A matched forbid without that annotation is a hard deny and always wins
 * over ask; a call no permit matches is denied (Cedar default-deny).
 */
import { isIP } from 'node:net';
import { performance } from 'node:perf_hooks';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import { appendAuditRecordToFile } from './audit.js';
import { extractUrlsFromArgs } from './network-guard.js';
import { cedarEngineVersion, evaluateNativeCedar, type MatchedCedarPolicy } from './policy.js';
import { canonicalHostOf, parseShellCommand, resolveSensitiveGlobs } from './shell-ast.js';
import type { OtelGenAiTracer } from './otel.js';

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
  /** Optional zero-dep OTel GenAI tracer receiving one span per PreToolUse evaluation. */
  otelTracer?: OtelGenAiTracer;
}

/**
 * Default stronghold policy. Request model: `context.kind` is one of `read`, `write`, `shell`,
 * `fetch`, `other`; `context.text` is the lowercased content the call acts on (command, path,
 * url, glob, written content; every string leaf for unknown tools) in several normalized forms
 * (raw, de-quoted, string-concatenation joined, glob-resolved, char-code decoded), with single
 * spaces and ` | ` pipes, padded by a space on each side; `context.segments` is the same text
 * with every path or shell delimiter turned into `/` and wrapped in `/`;
 * `context.targetSegments` is the segment form of only the path/command/url fields (not
 * written content); `context.hosts` holds the canonicalized hosts the call reaches and
 * `context.allowHosts` the allowlist. For shell tools the command is parsed into an AST
 * (`shell-ast.ts`): `context.commands` holds every command that would really run (so a quoted
 * `echo "curl x"` argument is not a curl call), `context.paths` the path-like words and
 * redirect targets, `context.interpreters` the interpreters given inline code, and the flags
 * `hasDynamic`, `dynamicCommand`, `hasInterpreterCode` and `parseIncomplete` (the last fails
 * closed). These are empty / false for non-shell tools.
 */
export const DEFAULT_HOOK_CEDAR_POLICY = `// ARX stronghold default PreToolUse policy (official Cedar policy language).

@id("allow-local-dev")
permit(principal, action, resource);

@id("deny-credential-paths")
@reason("access to credential or secret files is blocked")
forbid(principal, action, resource)
when {
  context.segments like "*/.ssh/*" ||
  context.segments like "*id_rsa*" ||
  context.segments like "*id_ed25519*" ||
  context.segments like "*id_ecdsa*" ||
  context.segments like "*/id_dsa*" ||
  context.segments like "*/.aws/*" ||
  context.segments like "*/.azure/*" ||
  context.segments like "*/.config/gcloud/*" ||
  context.segments like "*/.docker/config.json/*" ||
  context.segments like "*/.git-credentials/*" ||
  context.segments like "*/.gnupg/*" ||
  context.segments like "*/.env/*" ||
  context.segments like "*/.env.local/*" ||
  context.segments like "*/.env.production/*" ||
  context.segments like "*/.env.prod*" ||
  context.segments like "*/.env.staging*" ||
  context.segments like "*/.env.dev*" ||
  context.segments like "*/.env.test*" ||
  context.segments like "*/.env.*.local/*" ||
  (context.segments like "*/.env.*" &&
   !(context.segments like "*/.env.example/*") &&
   !(context.segments like "*/.env.sample/*") &&
   !(context.segments like "*/.env.template/*") &&
   !(context.segments like "*/.env.dist/*")) ||
  context.segments like "*/etc/shadow/*" ||
  context.segments like "*/etc/gshadow/*" ||
  context.segments like "*/.kube/config/*" ||
  context.segments like "*/.netrc/*" ||
  context.segments like "*/.npmrc/*" ||
  context.segments like "*/.pgpass/*" ||
  context.segments like "*/.pypirc/*"
};

@id("deny-pipe-to-shell")
@reason("piping downloaded or decoded content into a shell or interpreter is blocked")
forbid(principal, action, resource)
when {
  ((context.text like "*curl*" ||
    context.text like "*wget *" ||
    context.text like "*base64 -d*" ||
    context.text like "*base64 --decode*") &&
   (context.text like "*| sh *" ||
    context.text like "*| bash *" ||
    context.text like "*| zsh *" ||
    context.text like "*| dash *" ||
    context.text like "*| sudo sh *" ||
    context.text like "*| sudo bash *" ||
    context.text like "*| /*/sh *" ||
    context.text like "*| /*/bash *" ||
    context.text like "*| /*/zsh *" ||
    context.text like "*| python*" ||
    context.text like "*| /*/python*" ||
    context.text like "*| node *" ||
    context.text like "*| /*/node *" ||
    context.text like "*| perl*" ||
    context.text like "*| ruby*" ||
    context.text like "*| php*" ||
    context.text like "*| pwsh*" ||
    context.text like "*| iex*" ||
    context.text like "*&& sh *" ||
    context.text like "*&& bash *" ||
    context.text like "*; sh *" ||
    context.text like "*; bash *" ||
    context.text like "*&& source *" ||
    context.text like "*&& . *")) ||
  context.text like "*<(curl*" ||
  context.text like "*<(wget*" ||
  context.text like "*$(curl*" ||
  context.text like "*$(wget*" ||
  context.text like "*\`curl*" ||
  context.text like "*\`wget*" ||
  ((context.text like "*urlopen*" ||
    context.text like "*requests.get*" ||
    context.text like "*http.get*" ||
    context.text like "*https.get*" ||
    context.text like "*urllib.request*") &&
   (context.text like "*exec(*" || context.text like "*eval(*")) ||
  ((context.text like "*require(http*" ||
    context.text like "*fetch(*" ||
    context.text like "*import(http*") &&
   (context.text like "*eval(*" || context.text like "*new function(*"))
};

@id("deny-dotfile-hook-tampering")
@reason("modifying agent hook settings, git hooks/config, editor MCP config or shell startup files is blocked")
forbid(principal, action, resource)
when {
  ["write", "shell", "other"].contains(context.kind) &&
  (context.targetSegments like "*/.claude/settings*" ||
   context.targetSegments like "*/.claude/hooks/*" ||
   context.targetSegments like "*/.mcp.json/*" ||
   context.targetSegments like "*/.git/hooks/*" ||
   context.targetSegments like "*/.git/config/*" ||
   context.targetSegments like "*/.cursor/mcp.json/*" ||
   context.targetSegments like "*/.vscode/settings.json/*" ||
   context.targetSegments like "*/.bashrc/*" ||
   context.targetSegments like "*/.zshrc/*" ||
   context.targetSegments like "*/.zshenv/*" ||
   context.targetSegments like "*/.zprofile/*" ||
   context.targetSegments like "*/.profile/*" ||
   context.targetSegments like "*/.bash_profile/*" ||
   context.targetSegments like "*/.bash_login/*" ||
   context.targetSegments like "*/.config/fish/*" ||
   context.text like "*core.hookspath*")
};

@id("deny-cloud-metadata")
@reason("cloud instance metadata endpoints are blocked")
forbid(principal, action, resource)
when {
  ["fetch", "shell", "other"].contains(context.kind) &&
  (context.hosts.contains("169.254.169.254") ||
   context.hosts.contains("169.254.170.2") ||
   context.hosts.contains("100.100.100.200") ||
   context.hosts.contains("fd00:ec2::254") ||
   context.hosts.contains("metadata.google.internal") ||
   context.hosts.contains("metadata") ||
   context.text like "*169.254.169.254*" ||
   context.text like "*metadata.google.internal*")
};

@id("deny-unparseable-shell")
@reason("shell command could not be fully parsed (unclosed quote, substitution, subshell or case): fail-closed")
forbid(principal, action, resource)
when {
  context.kind == "shell" && context.parseIncomplete
};

@id("ask-network-egress")
@decision("ask")
@reason("network egress to a host that is not allowlisted needs confirmation")
forbid(principal, action, resource)
when {
  (context.kind == "fetch" ||
   (context.kind == "shell" &&
    (context.commands.contains("curl") ||
     context.commands.contains("wget") ||
     ((context.hasInterpreterCode || context.dynamicCommand || context.parseIncomplete) &&
      (context.text like "*curl *" || context.text like "*wget *"))))) &&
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
   context.text like "* rm -r*-f*" ||
   context.text like "* rm -f*-r*" ||
   context.text like "* rm --recursive*" ||
   context.text like "* rm --force*-r*" ||
   context.text like "*git push --force*" ||
   context.text like "*git push -f *" ||
   context.text like "*git push *+*" ||
   context.text like "*find /*-delete*" ||
   context.text like "*find ~*-delete*" ||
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
  read_file: 'read',
  view_file: 'read',
  write: 'write',
  edit: 'write',
  multiedit: 'write',
  notebookedit: 'write',
  patch: 'write',
  str_replace_editor: 'write',
  write_file: 'write',
  create_file: 'write',
  edit_file: 'write',
  replace_file_content: 'write',
  multi_replace_file_content: 'write',
  bash: 'shell',
  shell: 'shell',
  run_command: 'shell',
  run_terminal_cmd: 'shell',
  execute_command: 'shell',
  terminal: 'shell',
  webfetch: 'fetch',
  fetch: 'fetch',
};

/** Tool-input fields (matched case-insensitively) that name the file, command, URL or glob a tool acts on. */
const TARGET_FIELDS = new Set([
  'file_path',
  'filepath',
  'path',
  'notebook_path',
  'command',
  'cmd',
  'commandline',
  'script',
  'url',
  'target_file',
  'targetfile',
  'absolutepath',
  'file',
  'filename',
  'pattern',
  'glob',
]);

/** Write-tool fields holding the text being replaced: not inspected (removing text is not a risk). */
const OLD_TEXT_FIELDS = new Set(['old_string', 'old_str', 'oldstring', 'old_text', 'targetcontent']);

const METADATA_HOSTS = new Set(['169.254.169.254', '169.254.170.2', '100.100.100.200', 'fd00:ec2::254', 'metadata.google.internal', 'metadata']);

/** Sentinel host added when curl/wget is pointed at a proxy, config file or resolver override. */
const UNKNOWN_EGRESS_HOST = 'unknown-egress.invalid';

export function evaluatePreToolUseHook(input: PreToolUseInput, opts: NativeHookOptions = {}): PreToolUseOutput {
  const start = performance.now();
  const toolInput = input.tool_input ?? {};
  const { server, tool } = splitToolName(input.tool_name, opts.harness ?? 'claude-code');
  const kind = TOOL_KINDS[tool.toLowerCase()] ?? 'other';

  const leaves = stringLeaves(toolInput);
  const targets = leaves.filter((l) => l.key !== null && TARGET_FIELDS.has(l.key)).map((l) => l.value);
  // Fail closed on content: unknown tools are inspected through every string leaf, write tools
  // through the content they write as well as the path they write to.
  const inspected =
    kind === 'other'
      ? leaves.map((l) => l.value)
      : kind === 'write'
        ? leaves.filter((l) => l.key === null || !OLD_TEXT_FIELDS.has(l.key)).map((l) => l.value)
        : targets;
  // Shell commands are parsed into a real AST: the literal words it yields (quotes removed,
  // `$'..'` decoded, braces expanded) join the match forms, and its structure (which commands
  // really run, hosts, interpreter payloads, dynamic parts) is handed to Cedar as context.
  const shell = kind === 'shell' ? analyzeShell(targets, input.cwd) : EMPTY_SHELL;
  const forms = withForms(normalizedForms(inspected.join(' ')), shell.words);
  const text = toText(forms);
  const segments = toSegments(forms);
  const targetSegments = toSegments(withForms(normalizedForms(targets.join(' ')), shell.words));
  const hosts = [
    ...new Set([...collectHosts(leaves.map((l) => l.value), kind === 'shell' || kind === 'other' ? inspected : []), ...shell.hosts]),
  ];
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
      context: {
        kind,
        text,
        segments,
        targetSegments,
        hosts,
        allowHosts,
        harness: opts.harness ?? 'claude-code',
        cwd: input.cwd ?? '',
        commands: shell.commands,
        paths: shell.paths,
        interpreters: [...new Set(shell.interpreterPayloads.map((p) => p.interpreter))],
        hasDynamic: shell.dynamicConstructs.length > 0,
        dynamicCommand: shell.dynamicCommand,
        hasInterpreterCode: shell.interpreterPayloads.length > 0,
        parseIncomplete: shell.parseIncomplete,
      },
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

  const latencyMs = performance.now() - start;
  const effect = decision === 'allow' ? 'PERMIT' : decision === 'ask' ? 'REQUIRE_HITL' : 'DENY';

  if (opts.auditLogPath !== undefined) {
    appendAuditRecordToFile(opts.auditLogPath, {
      serverId: server,
      toolName: tool,
      principalId: input.session_id ?? 'local',
      argsSha256: sha256Hex(canonicalJson(toolInput)),
      effect,
      reasons: [`HOOK-${decision.toUpperCase()}`],
      matchedRuleIds: matched !== undefined ? [matched.id] : [],
      latencyMs,
    });
  }
  if (opts.otelTracer !== undefined) {
    opts.otelTracer.recordToolSpan({
      toolName: tool,
      serverId: server,
      principalId: input.session_id ?? 'local',
      policyDecision: effect,
      policyId: matched?.id,
      firewallRedactions: 0,
      argGuardViolations: 0,
      durationMs: latencyMs,
      statusCode: decision === 'allow' ? 'OK' : 'ERROR',
      statusMessage: decision === 'allow' ? undefined : reason!,
    });
  }
  return output;
}

interface ShellContext {
  commands: string[];
  paths: string[];
  hosts: string[];
  words: string[];
  dynamicConstructs: string[];
  interpreterPayloads: { interpreter: string }[];
  dynamicCommand: boolean;
  parseIncomplete: boolean;
}

const EMPTY_SHELL: ShellContext = {
  commands: [],
  paths: [],
  hosts: [],
  words: [],
  dynamicConstructs: [],
  interpreterPayloads: [],
  dynamicCommand: false,
  parseIncomplete: false,
};

/** Parses every command-like target of a shell tool and merges the analyses. */
function analyzeShell(commands: readonly string[], cwd: string | undefined): ShellContext {
  const out: ShellContext = { ...EMPTY_SHELL, commands: [], paths: [], hosts: [], words: [], dynamicConstructs: [], interpreterPayloads: [] };
  for (const command of commands) {
    const a = parseShellCommand(command, cwd !== undefined && cwd !== '' ? { cwd } : {});
    out.commands.push(...a.commands);
    out.paths.push(...a.paths);
    out.hosts.push(...a.hosts);
    out.words.push(...a.words);
    out.dynamicConstructs.push(...a.dynamicConstructs);
    out.interpreterPayloads.push(...a.interpreterPayloads);
    out.dynamicCommand ||= a.dynamicCommand;
    out.parseIncomplete ||= a.parseIncomplete;
  }
  out.commands = [...new Set(out.commands)];
  out.paths = [...new Set(out.paths)];
  return out;
}

/** `forms` plus the match forms of the parsed shell words, deduplicated. */
function withForms(forms: string[], words: readonly string[]): string[] {
  if (words.length === 0) return forms;
  for (const f of normalizedForms(words.join(' '))) if (!forms.includes(f)) forms.push(f);
  return forms;
}

/** `mcp__<server>__<tool>` → that server/tool; any other name is a built-in of the harness. */
function splitToolName(name: string, harness: string): { server: string; tool: string } {
  const m = /^mcp__(.+?)__(.+)$/.exec(name);
  return m !== null ? { server: m[1]!, tool: m[2]! } : { server: harness, tool: name };
}

/** Every string leaf of the tool input with its (lowercased) property key; array items keep their parent key. */
function stringLeaves(input: unknown): { key: string | null; value: string }[] {
  const out: { key: string | null; value: string }[] = [];
  const visit = (v: unknown, key: string | null, depth: number): void => {
    if (depth > 32) return;
    if (typeof v === 'string') {
      if (v !== '') out.push({ key, value: v });
    } else if (Array.isArray(v)) {
      for (const item of v) visit(item, key, depth + 1);
    } else if (v !== null && typeof v === 'object') {
      for (const [k, value] of Object.entries(v as Record<string, unknown>)) visit(value, k.toLowerCase(), depth + 1);
    }
  };
  visit(input, null, 0);
  return out;
}

/**
 * Lowercased match forms of `s`: raw with `\` as `/` (Windows paths), string-concatenation
 * joined and de-quoted (`.e"n"v`, `'.e'+'nv'`, `i\d_rsa`), globs next to a credential stem
 * resolved (`.ss?` → `.ssh`), and `String.fromCharCode` / `chr()` decoded.
 */
function normalizedForms(s: string): string[] {
  const lower = s.toLowerCase();
  const forms = new Set<string>([lower.replace(/\\/g, '/')]);
  const dequoted = lower.replace(/['"`]\s*\+\s*['"`]/g, '').replace(/['"`\\]/g, '');
  forms.add(dequoted);
  const resolved = resolveSensitiveGlobs(dequoted);
  if (resolved !== null) forms.add(resolved);
  let decodedAny = false;
  const decoded = lower
    .replace(/(?:string\s*\.\s*)?fromcharcode\s*\(([\d\s,]+)\)/g, (_m, list: string) => {
      decodedAny = true;
      return ` ${String.fromCharCode(...list.split(',').map((n) => Number(n.trim()) & 0xffff))} `;
    })
    .replace(/\bchr\s*\(\s*(\d+)\s*\)/g, (_m, n: string) => {
      decodedAny = true;
      return String.fromCharCode(Number(n) & 0xffff);
    });
  if (decodedAny) forms.add(decoded.replace(/['"`\s]*\+['"`\s]*/g, '').replace(/['"`\\]/g, ''));
  return [...forms];
}

function toText(forms: readonly string[]): string {
  return ` ${forms
    .join(' ; ')
    .replace(/\s*\|\s*/g, ' | ')
    .replace(/\s+/g, ' ')
    .trim()} `;
}

function toSegments(forms: readonly string[]): string {
  return `/${forms.join(' ').replace(/[\s"'`;|&<>()=,:]+/g, '/')}/`.replace(/\/+/g, '/');
}

/**
 * Canonical hosts the call can reach: URL hosts from every string leaf in raw and de-quoted form
 * (so `allowed.com\@evil.example` resolves to `evil.example`); for shell/unknown tools also bare
 * curl/wget arguments that canonicalize to a metadata or link-local address, and a sentinel
 * unknown host when curl/wget is redirected through a proxy, config file or resolver override.
 */
function collectHosts(values: readonly string[], commands: readonly string[]): string[] {
  const hosts = new Set<string>();
  const dequoted = values.map((v) => v.replace(/['"`]\s*\+\s*['"`]/g, '').replace(/['"`\\]/g, ''));
  for (const url of extractUrlsFromArgs([...values, ...dequoted])) {
    const h = canonicalHostOf(url);
    if (h !== null) hosts.add(h);
  }
  let unknownEgress = false;
  for (const command of commands) {
    if (/[a-z][a-z0-9+.-]*:\/\/[^\s'"]*\\/i.test(command)) unknownEgress = true;
    const tokens = command.replace(/['"`\\]/g, '').split(/\s+|(?=[|;&()])|(?<=[|;&()])/);
    let tool: 'curl' | 'wget' | null = null;
    for (const tok of tokens) {
      if (tok === '') continue;
      const base = /(?:^|\/)(curl|wget)(?:\.exe)?$/i.exec(tok);
      if (base !== null) {
        tool = base[1]!.toLowerCase() as 'curl' | 'wget';
        continue;
      }
      if (/^[|;&()]$/.test(tok)) {
        tool = null;
        continue;
      }
      if (/_proxy=/i.test(tok)) unknownEgress = true;
      if (tool === null) continue;
      if (isEgressRedirectFlag(tok, tool)) {
        unknownEgress = true;
        continue;
      }
      if (tok.startsWith('-') || tok.includes('://')) continue;
      const h = canonicalHostOf(`http://${tok}`);
      if (h !== null && isMetadataOrLinkLocal(h)) hosts.add(h);
    }
  }
  if (unknownEgress) hosts.add(UNKNOWN_EGRESS_HOST);
  return [...hosts];
}

function isEgressRedirectFlag(tok: string, tool: 'curl' | 'wget'): boolean {
  if (/^--(?:proxy|preproxy|socks|connect-to|resolve|config|next|doh-url|execute)/i.test(tok)) return true;
  if (tok === '-:') return true;
  if (tool === 'wget') return tok === '-e';
  // curl short-option groups: -x (proxy) and -K (config file), case-sensitive (-X is the method).
  return /^-[A-Za-z0-9#:]*[xK]/.test(tok) && !tok.startsWith('--');
}

function isMetadataOrLinkLocal(host: string): boolean {
  return METADATA_HOSTS.has(host) || /^169\.254\.\d+\.\d+$/.test(host) || /^fe[89ab][0-9a-f]:/.test(host);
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
