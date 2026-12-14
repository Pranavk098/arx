/**
 * Deterministic composite Cedar policy synthesis: turns workflow scan findings and discovered
 * tools into a single `.cedar` policy text for `arx hook eval --policy <out.cedar>`.
 *
 * Zero-dependency and pure (no import of cedar-proxy). The emitted policy is a strict superset
 * of `DEFAULT_HOOK_CEDAR_POLICY` from `packages/cedar-proxy/src/native-hook.ts`: every default
 * policy is emitted verbatim (`BASE_HOOK_POLICIES`, kept byte-identical by a regression test),
 * then the finding-specific forbids are added, so a clean repo never gets a weaker policy than
 * the default hook. The policies use the exact request model of that file: `context.kind` is one of
 * `read`/`write`/`shell`/`fetch`/`other`, `context.text` is the lowercased command/path/url
 * padded by spaces, `context.segments` is the delimiter-split path form wrapped in `/`,
 * `context.hosts`/`context.allowHosts` are host sets, and `resource.tool` is the tool name.
 * "ask" is a `forbid` annotated `@decision("ask")`; a plain `forbid` is a hard deny.
 */

export interface CompositeCedarInput {
  repoName: string;
  findings: readonly { ruleId: string; path: string; evidence?: string }[];
  discoveredTools?: readonly { name: string; destructive?: boolean }[];
  allowHosts?: readonly string[];
  /** Optional privileged sink tool names targeted by cross-tool injection chains. */
  taintedSinkTools?: readonly string[];
}

export interface CompositeCedarResult {
  cedarText: string;
  policyCount: number;
  /** Sorted, deduped input rule ids that triggered a conditional policy. */
  ruleIdsCovered: string[];
}

const RCE_RULES = ['WF-RCE-SHELL', 'WF-CROSS-FILE-TAINT-RCE'];
const SSRF_RULES = ['WF-SSRF-UNVALIDATED', 'WF-CROSS-FILE-TAINT-SSRF'];
const FS_RULES = ['WF-UNRESTRICTED-FILESYSTEM-TOOL'];
const IAM_RULES = ['WF-CONFUSED-DEPUTY-IAM', 'WF-OVERPRIVILEGED-AGENT'];
const HITL_RULES = ['WF-MISSING-HITL'];
const CROSS_TOOL_RULES = ['WF-CROSS-TOOL-INJECTION', 'WF-PROMPT-INJECTION-SINK'];

const DEFAULT_PRIVILEGED_HANDOFF_TOOLS = [
  'exec',
  'execSync',
  'sendEmail',
  'send_email',
  'callTool',
  'call_tool',
  'deleteFile',
  'delete_file',
] as const;

const CROSS_TOOL_INJECTION_MARKERS = [
  '*ignore previous instructions*',
  '*disregard prior instructions*',
  '*forget all prior instructions*',
  '*system prompt:*',
  '*<|im_start|>system*',
  '*[system override]*',
] as const;

const METADATA_HOSTS = ['169.254.169.254', 'metadata.google.internal', '100.100.100.200', '169.254.170.2', 'fd00:ec2::254'];

/**
 * The policies of cedar-proxy's `DEFAULT_HOOK_CEDAR_POLICY`, verbatim (without its header
 * comment). Must stay byte-identical: `composite-cedar-redteam.test.ts` asserts it.
 */
export const BASE_HOOK_POLICIES = `@id("allow-local-dev")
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
};`;

const BASE_HOOK_POLICY_COUNT = 8;

const DESTRUCTIVE_COMMAND_PATTERNS = [
  '*rm -rf*',
  '*rm -fr*',
  '*git push --force*',
  '*drop table*',
  '*drop database*',
  '*terraform destroy*',
];

function cedarEscape(ch: string): string {
  if (ch === '\\') return '\\\\';
  if (ch === '"') return '\\"';
  const code = ch.codePointAt(0)!;
  if (code < 0x20 || code === 0x7f) return `\\u{${code.toString(16)}}`;
  return ch;
}

/** A quoted Cedar string literal with official 4.x escaping. */
function cedarString(value: string): string {
  let out = '';
  for (const ch of value) out += cedarEscape(ch);
  return `"${out}"`;
}

/** A `like` pattern matching `body` as a substring; literal `*` in body is escaped. */
function likeContains(body: string): string {
  let out = '';
  for (const ch of body) out += ch === '*' ? '\\*' : cedarEscape(ch);
  return `"*${out}*"`;
}

function anyOf(conds: string[]): string {
  return conds.length === 1 ? conds[0]! : `(${conds.join(' ||\n   ')})`;
}

function policy(id: string, effect: 'permit' | 'forbid', reason: string | null, cond: string | null, ask = false): string {
  const annotations = [`@id(${cedarString(id)})`];
  if (ask) annotations.push('@decision("ask")');
  if (reason !== null) annotations.push(`@reason(${cedarString(reason)})`);
  const head = `${effect}(principal, action, resource)`;
  const body = cond === null ? `${head};` : `${head}\nwhen {\n  ${cond}\n};`;
  return `${annotations.join('\n')}\n${body}`;
}

export function generateCompositeCedarPolicy(input: CompositeCedarInput): CompositeCedarResult {
  const ruleIds = new Set(input.findings.map((f) => f.ruleId));
  const has = (ids: string[]): boolean => ids.some((id) => ruleIds.has(id));
  const covered = new Set<string>();
  const markCovered = (ids: string[]): void => {
    for (const id of ids) if (ruleIds.has(id)) covered.add(id);
  };

  const destructiveTools = [...new Map((input.discoveredTools ?? []).filter((t) => t.destructive === true).map((t) => [t.name, t])).values()];
  const allowHosts = [...new Set((input.allowHosts ?? []).map((h) => h.toLowerCase()))];

  const policies: string[] = [];

  if (has(RCE_RULES)) {
    markCovered(RCE_RULES);
    policies.push(
      policy(
        'deny-shell-rce-sinks',
        'forbid',
        'shell remote-code-execution sinks are blocked',
        `context.kind == "shell" &&\n  ${anyOf([
          'context.text like "*| sh*"',
          'context.text like "*| bash*"',
          'context.text like "*eval *"',
          'context.text like "*base64 -d*"',
          'context.text like "*base64 --decode*"',
          'context.text like "* nc *"',
        ])}`,
      ),
    );
  }

  if (has(SSRF_RULES)) {
    markCovered(SSRF_RULES);
    policies.push(
      policy(
        'deny-cloud-metadata-ssrf',
        'forbid',
        'cloud metadata endpoints are blocked',
        anyOf([
          ...METADATA_HOSTS.map((h) => `context.hosts.contains(${cedarString(h)})`),
          ...METADATA_HOSTS.map((h) => `context.text like ${likeContains(h)}`),
        ]),
      ),
      policy(
        'ask-external-egress',
        'forbid',
        'network egress to a host that is not allowlisted needs confirmation',
        `(context.kind == "fetch" ||\n   (context.kind == "shell" && (context.text like "*curl *" || context.text like "*wget *"))) &&\n  (context.hosts.isEmpty() ||\n   (![${allowHosts.map(cedarString).join(', ')}].containsAll(context.hosts) && !context.allowHosts.containsAll(context.hosts)))`,
        true,
      ),
    );
  }

  if (has(HITL_RULES) || destructiveTools.length > 0) {
    markCovered(HITL_RULES);
    const toolConds = destructiveTools.flatMap((t) => [
      `resource.tool == ${cedarString(t.name)}`,
      `context.text like ${likeContains(t.name.toLowerCase())}`,
    ]);
    policies.push(
      policy(
        'ask-destructive-tools',
        'forbid',
        'destructive command or tool needs confirmation',
        `["shell", "other"].contains(context.kind) &&\n  ${anyOf([
          ...DESTRUCTIVE_COMMAND_PATTERNS.map((p) => `context.text like ${cedarString(p)}`),
          ...toolConds,
        ])}`,
        true,
      ),
    );
  }

  if (has(FS_RULES)) {
    markCovered(FS_RULES);
    policies.push(
      policy(
        'deny-path-traversal',
        'forbid',
        'path traversal and system directory access are blocked',
        `["read", "write", "shell"].contains(context.kind) &&\n  ${anyOf([
          'context.segments like "*/../*"',
          'context.segments like "*/etc/*"',
          'context.segments like "*/root/*"',
        ])}`,
      ),
    );
  }

  if (has(IAM_RULES)) {
    markCovered(IAM_RULES);
    policies.push(
      policy(
        'deny-privileged-iam-mutation',
        'forbid',
        'privileged IAM mutations are blocked',
        `context.kind == "shell" &&\n  ${anyOf([
          'context.text like "*iam *"',
          'context.text like "*administratoraccess*"',
          'context.text like "*roles/owner*"',
        ])}`,
      ),
    );
  }

  const taintedSinkTools = [...new Set((input.taintedSinkTools ?? []).map((t) => t.trim()).filter(Boolean))];
  if (has(CROSS_TOOL_RULES) || taintedSinkTools.length > 0) {
    markCovered(CROSS_TOOL_RULES);
    const handoffTools = taintedSinkTools.length > 0 ? taintedSinkTools : [...DEFAULT_PRIVILEGED_HANDOFF_TOOLS];
    policies.push(
      policy(
        'deny-cross-tool-injection-markers',
        'forbid',
        'indirect prompt-injection override markers in tool arguments are blocked',
        `["shell", "fetch", "write", "other"].contains(context.kind) &&\n  ${anyOf(
          CROSS_TOOL_INJECTION_MARKERS.map((pat) => `context.text like ${cedarString(pat)}`),
        )}`,
      ),
      policy(
        'ask-cross-tool-privileged-handoff',
        'forbid',
        'privileged tool invocation after untrusted cross-tool input needs confirmation',
        `["shell", "write", "fetch", "other"].contains(context.kind) &&\n  ${anyOf(
          handoffTools.map((tool) => `resource.tool == ${cedarString(tool)}`),
        )}`,
        true,
      ),
    );
  }

  const repoName = input.repoName.replace(/[\r\n]+/g, ' ');
  const body = [BASE_HOOK_POLICIES, ...policies].join('\n\n');
  const cedarText = `// Auto-synthesized ARX Ring-3 Cedar policy for ${repoName}\n// Default ARX stronghold hook policy (verbatim) plus finding-specific forbids.\n\n${body}\n`;
  return { cedarText, policyCount: BASE_HOOK_POLICY_COUNT + policies.length, ruleIdsCovered: [...covered].sort() };
}
