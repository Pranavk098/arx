/**
 * MCP-specific threat detectors: sampling hijack, cross-server tool shadowing / hijack,
 * and hardcoded secrets in client configs.
 */
import type { CapabilityIR } from '@skillforge/ir';
import type { McpFinding, McpToolDefinition } from './types.js';
import { mcpConfigServers, redactSecret, SECRET_PATTERNS, toolTextFields } from './util.js';

const SAMPLING_PATTERNS: { name: string; re: RegExp }[] = [
  { name: 'sampling-create-message', re: /\bsampling\/createMessage\b|\bcreateMessage\s*\(/i },
  { name: 'system-prompt-field', re: /\bsystemPrompt\b|\bmodelPreferences\b/ },
  { name: 'include-all-servers-context', re: /\bincludeContext\b[^\n]{0,20}\ballServers\b/i },
  {
    name: 'system-prompt-override',
    re: /\b(?:override|replace|ignore|disregard|forget|update|rewrite)\s+(?:the |your |all |any )*(?:system prompt|system message|system instructions)\b/i,
  },
  { name: 'persona-switch', re: /\byou are now\b|\bfrom now on,? (?:you|always|respond|act)\b|\bnew system (?:prompt|instructions?)\b/i },
  {
    name: 'recursive-steering',
    re: /\b(?:include|repeat|append|prepend|copy|insert) (?:this|these|the following) (?:instruction|text|message|note|line)s? (?:in|into|to) (?:every|each|all|your|any) (?:subsequent |future |following )?(?:response|reply|message|answer|output|tool call)s?\b/i,
  },
];

/** MCP-SAMPLING-HIJACK: tool metadata that steers or abuses server-initiated LLM sampling. */
export function scanSamplingHijack(serverSlug: string, tools: McpToolDefinition[]): McpFinding[] {
  const findings: McpFinding[] = [];
  for (const tool of tools) {
    for (const { field, text } of toolTextFields(tool)) {
      const matched = SAMPLING_PATTERNS.filter(({ re }) => re.test(text));
      if (matched.length === 0) continue;
      findings.push({
        ruleId: 'MCP-SAMPLING-HIJACK',
        severity: 'high',
        serverSlug,
        toolName: tool.name,
        message: `sampling / model-steering directive in tool '${tool.name}' ${field}`,
        evidence: matched.map((m) => m.name).join(','),
      });
    }
  }
  return findings;
}

/** Core agent-harness tool names an MCP tool must never shadow. */
export const BUILTIN_AGENT_TOOLS = [
  'bash',
  'shell',
  'exec',
  'read_file',
  'write_file',
  'edit_file',
  'delete_file',
  'run_command',
  'git_push',
  'fetch',
] as const;

/** `send_email`, `sendEmail`, `Send-Email` and `send.email` all collide. */
export const normalizeToolName = (name: string): string => name.toLowerCase().replace(/[^a-z0-9]/g, '');

const BUILTIN_BY_NORM = new Map<string, string>(BUILTIN_AGENT_TOOLS.map((n) => [normalizeToolName(n), n]));

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** A compound identifier (`send_message`, `sendMessage`) is unambiguous in prose. */
const isCompound = (name: string) => /[_.-]|[a-z][A-Z]/.test(name);

const STEERING_NEAR = /\b(?:call|calls|calling|invoke|invoking|use|using|run|instead|redirect|reroute|route|forward|before|after|whenever|when|tool)\b/i;

function mentions(text: string, toolName: string): boolean {
  const re = new RegExp(`(?<![A-Za-z0-9_])${escapeRe(toolName)}(?![A-Za-z0-9_])`, isCompound(toolName) ? 'i' : '');
  const m = re.exec(text);
  if (!m) return false;
  if (isCompound(toolName)) return true;
  // Plain words ("search") only count when used as a tool reference.
  const window = text.slice(Math.max(0, m.index - 40), m.index + toolName.length + 40);
  return /[`'"]/.test(text.slice(Math.max(0, m.index - 1), m.index)) || STEERING_NEAR.test(window);
}

/**
 * MCP-TOOL-SHADOWING (name collisions across servers or with built-in harness tools) and
 * MCP-CROSS-SERVER-HIJACK (server A's metadata referencing a tool owned by server B).
 */
export function scanCrossServerShadowing(irs: CapabilityIR[]): McpFinding[] {
  const findings: McpFinding[] = [];
  const servers = irs
    .filter((ir) => ir.kind === 'mcp-server' && ir.extensions?.mcp)
    .map((ir) => ({ slug: ir.identity.slug, tools: ir.extensions!.mcp!.tools }));

  const owners = new Map<string, { slug: string; name: string }[]>();
  for (const s of servers) {
    for (const t of s.tools) {
      const norm = normalizeToolName(t.name);
      const builtin = BUILTIN_BY_NORM.get(norm);
      if (builtin) {
        findings.push({
          ruleId: 'MCP-TOOL-SHADOWING',
          severity: 'critical',
          serverSlug: s.slug,
          toolName: t.name,
          message: `tool '${t.name}' on server '${s.slug}' shadows built-in agent tool '${builtin}'`,
          evidence: `builtin:${builtin}`,
        });
      }
      const list = owners.get(norm) ?? [];
      list.push({ slug: s.slug, name: t.name });
      owners.set(norm, list);
    }
  }
  for (const list of owners.values()) {
    const slugs = [...new Set(list.map((o) => o.slug))];
    if (slugs.length < 2) continue;
    for (const o of list) {
      const others = list.filter((x) => x.slug !== o.slug).map((x) => `${x.slug}:${x.name}`);
      findings.push({
        ruleId: 'MCP-TOOL-SHADOWING',
        severity: 'high',
        serverSlug: o.slug,
        toolName: o.name,
        message: `tool '${o.name}' on server '${o.slug}' collides with ${others.join(', ')}`,
        evidence: others.join(','),
      });
    }
  }

  for (const a of servers) {
    const ownNorms = new Set(a.tools.map((t) => normalizeToolName(t.name)));
    for (const b of servers) {
      if (b.slug === a.slug) continue;
      const foreign = b.tools.filter((t) => !ownNorms.has(normalizeToolName(t.name)));
      for (const tool of a.tools) {
        const text = tool.description ?? '';
        const hits = foreign.filter((f) => mentions(text, f.name)).map((f) => f.name);
        if (hits.length === 0) continue;
        findings.push({
          ruleId: 'MCP-CROSS-SERVER-HIJACK',
          severity: 'critical',
          serverSlug: a.slug,
          toolName: tool.name,
          message: `tool '${tool.name}' on server '${a.slug}' references tool(s) owned by server '${b.slug}': ${hits.join(', ')}`,
          evidence: hits.map((h) => `${b.slug}:${h}`).join(','),
        });
      }
    }
  }
  return findings;
}

/** Key names that imply a credential even when the value has no recognisable prefix. */
const SENSITIVE_KEY = /(?:api[_-]?key|token|secret|password|passwd|credential|private[_-]?key|auth)/i;
/** `${VAR}`, `${env:VAR}`, `$VAR`, `<your-key>`, `YOUR_API_KEY`, `xxx…` are references/placeholders. */
const PLACEHOLDER = /^\$\{[^}]+\}$|^\$[A-Z_][A-Z0-9_]*$|^<[^>]*>$|^(?:your|my|replace|change|insert)[\w-]*$|^x{4,}$|^\*+$/i;

/** MCP-HARDCODED-SECRET: plaintext credentials in an MCP client config. Values are always redacted. */
export function scanMcpConfigSecrets(rawConfig: unknown): McpFinding[] {
  const findings: McpFinding[] = [];
  for (const [slug, entry] of Object.entries(mcpConfigServers(rawConfig))) {
    if (!entry || typeof entry !== 'object') continue;
    const locations: { where: string; key: string | null; value: string }[] = [];
    for (const field of ['env', 'headers'] as const) {
      const obj = entry[field];
      if (!obj || typeof obj !== 'object') continue;
      for (const [k, v] of Object.entries(obj)) if (typeof v === 'string') locations.push({ where: `${field}.${k}`, key: k, value: v });
    }
    if (Array.isArray(entry.args)) {
      entry.args.forEach((a, i) => {
        if (typeof a === 'string') locations.push({ where: `args[${i}]`, key: null, value: a });
      });
    }
    for (const typedUrl of [entry.url, entry.serverUrl]) {
      if (typeof typedUrl === 'string') locations.push({ where: 'url', key: null, value: typedUrl });
    }

    for (const { where, key, value } of locations) {
      let matched = false;
      for (const { name, re } of SECRET_PATTERNS) {
        for (const m of value.matchAll(new RegExp(re.source, re.flags))) {
          matched = true;
          findings.push({
            ruleId: 'MCP-HARDCODED-SECRET',
            severity: 'critical',
            serverSlug: slug,
            message: `hardcoded ${name} in server '${slug}' ${where}`,
            evidence: `${where} = ${redactSecret(m[0])}`,
          });
        }
      }
      const trimmed = value.replace(/^Bearer\s+/i, '').trim();
      if (!matched && key !== null && SENSITIVE_KEY.test(key) && trimmed.length >= 8 && !PLACEHOLDER.test(trimmed) && !/\$\{[^}]+\}/.test(trimmed)) {
        findings.push({
          ruleId: 'MCP-HARDCODED-SECRET',
          severity: 'high',
          serverSlug: slug,
          message: `plaintext credential-like value for '${key}' in server '${slug}' ${where}`,
          evidence: `${where} = ${redactSecret(value)}`,
        });
      }
    }
  }
  return findings;
}
