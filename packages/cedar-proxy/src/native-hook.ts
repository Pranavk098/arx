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
 * `fetch`, `other`; `context.text` is the lowercased content the call acts on (command, path,
 * url, glob, written content; every string leaf for unknown tools) in several normalized forms
 * (raw, de-quoted, string-concatenation joined, glob-resolved, char-code decoded), with single
 * spaces and ` | ` pipes, padded by a space on each side; `context.segments` is the same text
 * with every path or shell delimiter turned into `/` and wrapped in `/`;
 * `context.targetSegments` is the segment form of only the path/command/url fields (not
 * written content); `context.hosts` holds the canonicalized hosts the call reaches and
 * `context.allowHosts` the allowlist.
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

/** Path components a glob next to a credential stem (e.g. `.ss?`, `id_r*`, `sha*dow`) is resolved against. */
const SENSITIVE_NAMES = [
  '.ssh',
  'id_rsa',
  'id_ed25519',
  'id_ecdsa',
  'id_dsa',
  '.env',
  '.env.local',
  '.env.production',
  'shadow',
  'gshadow',
  '.aws',
  'credentials',
  'config',
  'config.json',
  '.azure',
  'gcloud',
  '.docker',
  '.kube',
  '.netrc',
  '.npmrc',
  '.pgpass',
  '.pypirc',
  '.git-credentials',
  '.gnupg',
];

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
  const forms = normalizedForms(inspected.join(' '));
  const text = toText(forms);
  const segments = toSegments(forms);
  const targetSegments = toSegments(normalizedForms(targets.join(' ')));
  const hosts = collectHosts(leaves.map((l) => l.value), kind === 'shell' || kind === 'other' ? inspected : []);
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
      context: { kind, text, segments, targetSegments, hosts, allowHosts, harness: opts.harness ?? 'claude-code', cwd: input.cwd ?? '' },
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
 * Shell glob components that could expand to a credential path component are rewritten to that
 * component (`~/.ss?/id_*` → `~/.ssh/id_rsa`). A component needs two literal characters, and a
 * leading wildcard never matches a dotfile (shell semantics), so plain `*` or `*.ts` stay as is.
 */
function resolveSensitiveGlobs(s: string): string | null {
  if (!/[*?[]/.test(s)) return null;
  let changed = false;
  const out = s.split(/(\s+)/).map((token) => {
    if (!/[*?[]/.test(token)) return token;
    return token
      .split('/')
      .map((comp) => {
        if (!/[*?[]/.test(comp)) return comp;
        const literals = comp.replace(/\[[^\]]*\]/g, '').replace(/[*?]/g, '');
        if (literals.length < 2) return comp;
        const re = globComponentRegex(comp);
        if (re === null) return comp;
        const hit = SENSITIVE_NAMES.find((name) => re.test(name));
        if (hit === undefined) return comp;
        changed = true;
        return hit;
      })
      .join('/');
  });
  return changed ? out.join('') : null;
}

function globComponentRegex(comp: string): RegExp | null {
  let src = comp.startsWith('.') ? '' : '(?!\\.)';
  for (let i = 0; i < comp.length; i++) {
    const ch = comp[i]!;
    if (ch === '*') src += '[^/]*';
    else if (ch === '?') src += '[^/]';
    else if (ch === '[') {
      const close = comp.indexOf(']', i + 2);
      if (close < 0) {
        src += '\\[';
        continue;
      }
      let body = comp.slice(i + 1, close);
      const negate = body.startsWith('!') || body.startsWith('^');
      if (negate) body = body.slice(1);
      src += `[${negate ? '^' : ''}${body.replace(/[\\\]^]/g, '\\$&')}]`;
      i = close;
    } else src += ch.replace(/[.+^${}()|\\]/g, '\\$&');
  }
  try {
    return new RegExp(`^${src}$`);
  } catch {
    return null;
  }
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
    const h = hostOf(url);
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
      const h = hostOf(`http://${tok}`);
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

/**
 * The canonical hostname of `url` (WHATWG parsing already folds decimal, hex and octal IPv4
 * forms); IPv4-mapped, IPv4-compatible and NAT64 IPv6 literals are folded to their IPv4 form.
 */
function hostOf(url: string): string | null {
  try {
    let host = new URL(url).hostname.toLowerCase();
    if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
    if (isIP(host) === 6) {
      const m = /^(?:::ffff:|::|64:ff9b::)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
      if (m !== null) {
        const hi = parseInt(m[1]!, 16);
        const lo = parseInt(m[2]!, 16);
        return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
      }
    }
    return host;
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
