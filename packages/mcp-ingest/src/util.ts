import { canonicalJson, sha256Hex } from '@skillforge/ir';
import type { McpToolAnnotations, McpToolDefinition } from './types.js';

export const INGESTOR_ID = '@skillforge/mcp-ingest@0.1.0';

const HINT_KEYS = ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint'] as const;
export type HintKey = (typeof HINT_KEYS)[number];
export type McpHints = Partial<Record<HintKey, boolean>>;

/** Only the four boolean behaviour hints are security-relevant and pinned. */
export function normalizeHints(annotations: McpToolAnnotations | undefined): McpHints | undefined {
  if (!annotations) return undefined;
  const out: McpHints = {};
  for (const k of HINT_KEYS) if (typeof annotations[k] === 'boolean') out[k] = annotations[k];
  return Object.keys(out).length > 0 ? out : undefined;
}

export const sha256Of = (value: unknown): string => sha256Hex(canonicalJson(value));
export const descriptionSha = (d: string | null | undefined): string => sha256Of(d ?? null);
export const inputSchemaSha = (s: Record<string, unknown> | undefined): string => sha256Of(s ?? {});
export const annotationsSha = (a: McpHints | undefined): string => sha256Of(a ?? {});

/** JSON-Schema keywords whose string values are model-visible text. */
const SCHEMA_TEXT_KEYS = new Set(['description', 'default', 'title', 'enum', 'examples', 'const']);

export interface ToolTextField {
  /** Dotted location inside the tool, e.g. `inputSchema.properties.to.description`. */
  field: string;
  text: string;
}

function collectStrings(value: unknown, at: string, out: ToolTextField[]): void {
  if (typeof value === 'string') out.push({ field: at, text: value });
  else if (Array.isArray(value)) value.forEach((v, i) => collectStrings(v, `${at}[${i}]`, out));
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) collectStrings(v, `${at}.${k}`, out);
  }
}

function walkSchema(node: unknown, at: string, out: ToolTextField[]): void {
  if (Array.isArray(node)) {
    node.forEach((v, i) => walkSchema(v, `${at}[${i}]`, out));
    return;
  }
  if (!node || typeof node !== 'object') return;
  for (const [k, v] of Object.entries(node)) {
    if (SCHEMA_TEXT_KEYS.has(k)) collectStrings(v, `${at}.${k}`, out);
    else walkSchema(v, `${at}.${k}`, out);
  }
}

/** Every model-visible string of a tool: name, title, description, schema text, annotations. */
export function toolTextFields(tool: McpToolDefinition): ToolTextField[] {
  const out: ToolTextField[] = [{ field: 'name', text: tool.name }];
  if (typeof tool.title === 'string') out.push({ field: 'title', text: tool.title });
  if (typeof tool.description === 'string') out.push({ field: 'description', text: tool.description });
  if (tool.inputSchema) walkSchema(tool.inputSchema, 'inputSchema', out);
  if (tool.annotations) collectStrings(tool.annotations, 'annotations', out);
  return out;
}

/** Hardcoded credential shapes (prefix-anchored, so placeholders like `YOUR_KEY` never match). */
export const SECRET_PATTERNS: { name: string; re: RegExp }[] = [
  { name: 'openai-style-key', re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}/g },
  { name: 'github-token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g },
  { name: 'aws-access-key-id', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'slack-token', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g },
  { name: 'bearer-token', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/g },
];

/** Never echo a secret: keep a 4-char prefix and the length only. */
export function redactSecret(value: string): string {
  return `${value.slice(0, 4)}…[REDACTED ${value.length} chars]`;
}

/** Replaces every secret-shaped token in `text` with a redaction marker. */
export function redactSecretsIn(text: string): string {
  let out = text;
  for (const { re } of SECRET_PATTERNS) out = out.replace(new RegExp(re.source, re.flags), (m) => redactSecret(m));
  return out;
}

export const URL_RE = /\bhttps?:\/\/[^\s"'<>`)\]]+/g;

export interface RawServerEntry {
  type?: unknown;
  transport?: unknown;
  command?: unknown;
  args?: unknown;
  env?: unknown;
  url?: unknown;
  serverUrl?: unknown;
  headers?: unknown;
  oauthScopes?: unknown;
  displayName?: unknown;
}

/** Server entries of an `mcp.json` / `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` document. */
export function mcpConfigServers(raw: unknown): Record<string, RawServerEntry> {
  if (!raw || typeof raw !== 'object') return {};
  const doc = raw as { mcpServers?: unknown; servers?: unknown };
  const servers = doc.mcpServers ?? doc.servers;
  return servers && typeof servers === 'object' && !Array.isArray(servers) ? (servers as Record<string, RawServerEntry>) : {};
}
