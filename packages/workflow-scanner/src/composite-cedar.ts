/**
 * Deterministic composite Cedar policy synthesis: turns workflow scan findings and discovered
 * tools into a single `.cedar` policy text for `arx hook eval --policy <out.cedar>`.
 *
 * Zero-dependency and pure (no import of cedar-proxy). The emitted policies use the exact
 * request model of `packages/cedar-proxy/src/native-hook.ts`: `context.kind` is one of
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

const METADATA_HOSTS = ['169.254.169.254', 'metadata.google.internal', '100.100.100.200'];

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

  const policies: string[] = [
    policy('allow-local-dev', 'permit', null, null),
    policy(
      'deny-credential-paths',
      'forbid',
      'access to credential or secret files is blocked',
      `["read", "write", "shell"].contains(context.kind) &&\n  ${anyOf([
        'context.segments like "*/.ssh/*"',
        'context.segments like "*id_rsa*"',
        'context.segments like "*id_ed25519*"',
        'context.segments like "*/.aws/credentials/*"',
        'context.segments like "*/.env/*"',
        'context.segments like "*/etc/shadow/*"',
      ])}`,
    ),
  ];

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

  const repoName = input.repoName.replace(/[\r\n]+/g, ' ');
  const cedarText = `// Auto-synthesized ARX Ring-3 Cedar policy for ${repoName}\n\n${policies.join('\n\n')}\n`;
  return { cedarText, policyCount: policies.length, ruleIdsCovered: [...covered].sort() };
}
