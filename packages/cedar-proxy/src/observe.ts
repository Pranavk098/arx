/**
 * Shadow observation (`--observe`): records live MCP traffic without blocking, reports
 * runtime tools missing from the pinned inventory (shadow tools), and synthesizes a
 * least-privilege Cedar policy from what was actually used, validated by the official parser.
 */
import { validateCedarPolicies } from './policy.js';

export interface ObservedInvocation {
  ts: number;
  serverId: string;
  method: string;
  toolName?: string;
  resourceUri?: string;
  promptName?: string;
  argKeys: string[];
  hosts: string[];
  destructiveHint?: boolean;
  /** Policy effect the gate computed (recorded even when observe mode forwards anyway). */
  effect?: string;
}

export interface ShadowDriftReport {
  shadowTools: string[];
  observedTools: string[];
  pinnedTools: string[];
}

export interface SynthesizedCedarPolicy {
  cedarText: string;
  valid: boolean;
  errors: string[];
  toolCount: number;
}

const CREDENTIAL_PATH_PATTERNS = [
  '*/.ssh/*',
  '*id_rsa*',
  '*id_ed25519*',
  '*/.aws/credentials*',
  '*.env',
  '*/.env.*',
  '*/etc/shadow*',
  '*/.kube/config*',
  '*/.netrc*',
];

export class ObservedTrafficCollector {
  private readonly log: ObservedInvocation[] = [];

  record(entry: ObservedInvocation): void {
    this.log.push({ ...entry, argKeys: [...entry.argKeys], hosts: [...entry.hosts] });
  }

  entries(): readonly ObservedInvocation[] {
    return this.log;
  }

  diffAgainstPinned(pinnedTools: Iterable<string>): ShadowDriftReport {
    const pinned = [...new Set(pinnedTools)].sort();
    const pinnedSet = new Set(pinned);
    const observedTools = [...this.toolsByKey().values()].map((t) => t.toolName);
    const observed = [...new Set(observedTools)].sort();
    return { shadowTools: observed.filter((t) => !pinnedSet.has(t)), observedTools: observed, pinnedTools: pinned };
  }

  synthesizeCedarPolicy(opts: { allowHosts?: readonly string[] } = {}): SynthesizedCedarPolicy {
    const tools = [...this.toolsByKey().values()].sort((a, b) =>
      a.serverId === b.serverId ? (a.toolName < b.toolName ? -1 : 1) : a.serverId < b.serverId ? -1 : 1,
    );
    const blocks: string[] = [];
    tools.forEach((t, i) => {
      const scope = `resource.server == ${cedarString(t.serverId)} && resource.tool == ${cedarString(t.toolName)}`;
      const head = t.destructive
        ? `@id("arx-observed-ask-${i}")\n@decision("ask")`
        : `@id("arx-observed-permit-${i}")`;
      blocks.push(`${head}\npermit(principal, action == Arx::Action::"tools/call", resource) when { ${scope} };`);
    });

    blocks.push(
      `@id("arx-deny-credential-paths")\nforbid(principal, action, resource) when {\n  ${CREDENTIAL_PATH_PATTERNS.map(
        (p) => `resource.path like "${p}"`,
      ).join(' ||\n  ')}\n};`,
    );

    const hosts = [...new Set(opts.allowHosts ?? this.log.flatMap((e) => e.hosts))].map((h) => h.toLowerCase()).sort();
    blocks.push(
      `@id("arx-deny-unobserved-hosts")\nforbid(principal, action, resource) when {\n  resource.host != "" && ![${hosts
        .map(cedarString)
        .join(', ')}].contains(resource.host)\n};`,
    );

    const cedarText = `// Least-privilege policy synthesized by ARX observe mode from ${this.log.length} observed invocation(s).\n${blocks.join('\n\n')}\n`;
    const check = validateCedarPolicies(cedarText);
    return { cedarText, valid: check.ok, errors: check.errors, toolCount: tools.length };
  }

  private toolsByKey(): Map<string, { serverId: string; toolName: string; destructive: boolean }> {
    const out = new Map<string, { serverId: string; toolName: string; destructive: boolean }>();
    for (const e of this.log) {
      if (e.method !== 'tools/call' || e.toolName === undefined || e.toolName === '') continue;
      const key = `${e.serverId}\u0000${e.toolName}`;
      const prev = out.get(key);
      out.set(key, {
        serverId: e.serverId,
        toolName: e.toolName,
        destructive: (prev?.destructive ?? false) || e.destructiveHint === true,
      });
    }
    return out;
  }
}

function cedarString(value: string): string {
  let out = '';
  for (const ch of value) {
    if (ch === '\\') out += '\\\\';
    else if (ch === '"') out += '\\"';
    else {
      const code = ch.codePointAt(0)!;
      out += code < 0x20 || code === 0x7f ? `\\u{${code.toString(16)}}` : ch;
    }
  }
  return `"${out}"`;
}
