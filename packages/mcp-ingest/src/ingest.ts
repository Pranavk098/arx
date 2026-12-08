/**
 * Lowers an MCP server and its `tools/list` snapshot into the frozen CapabilityIR
 * (`kind: "mcp-server"`, `extensions.mcp`). No raw secret ever reaches the IR.
 */
import { readFileSync } from 'node:fs';
import {
  canonicalJson,
  CapabilityIRSchema,
  classifyLicense,
  computeIrId,
  estimateTokens,
  sha256Hex,
  type CapabilityIR,
  type ExternalUrl,
  type McpExtension,
} from '@skillforge/ir';
import { scanMcpConfigSecrets } from './threats.js';
import type { McpFinding, McpServerInput, McpToolDefinition, McpTransport } from './types.js';
import {
  INGESTOR_ID,
  inputSchemaSha,
  mcpConfigServers,
  normalizeHints,
  redactSecretsIn,
  toolTextFields,
  URL_RE,
  type RawServerEntry,
} from './util.js';

/** Synthetic entrypoint: the canonical `tools/list` snapshot the IR was lowered from. */
export const MCP_ENTRYPOINT = 'tools-list.json';

/** Package runners that fetch whatever version is current at launch time. */
const RUNNERS = new Set(['npx', 'bunx', 'uvx', 'pnpx']);

function hasMutableLaunch(input: McpServerInput): boolean {
  if (input.transport !== 'stdio' || !input.command) return false;
  const bin = input.command.split(/[\\/]/).pop()!.replace(/\.(?:cmd|exe)$/i, '');
  if (!RUNNERS.has(bin)) return false;
  const pkg = (input.args ?? []).find((a) => !a.startsWith('-'));
  if (!pkg) return false;
  // `@scope/name@1.2.3` / `name@1.2.3` / `name==1.2.3` are pinned; anything else floats.
  return !/(?:^@?[^@]+@\d[\w.+-]*$|==\d)/.test(pkg);
}

export function ingestMcpServer(input: McpServerInput): CapabilityIR {
  const tools = [...input.tools].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const snapshot = canonicalJson(tools);
  const snapshotBytes = Buffer.byteLength(snapshot, 'utf8');

  const mcp: McpExtension = {
    transport: input.transport,
    serverSource: input.serverSource ?? null,
    oauthScopes: [...(input.oauthScopes ?? [])].sort(),
    tools: tools.map((t) => {
      const annotations = normalizeHints(t.annotations);
      return {
        name: t.name,
        description: t.description ?? null,
        inputSchemaSha256: inputSchemaSha(t.inputSchema),
        ...(annotations ? { annotations } : {}),
      };
    }),
  };

  const externalUrls: ExternalUrl[] = [];
  const seen = new Set<string>();
  const addUrl = (raw: string, artifactPath: string) => {
    const url = raw.replace(/[.,;:]+$/, '');
    if (seen.has(`${artifactPath}\0${url}`)) return;
    seen.add(`${artifactPath}\0${url}`);
    externalUrls.push({ url, artifactPath, line: 1, mutableRemoteFetch: false, mutableReason: null });
  };
  if (input.url) addUrl(redactSecretsIn(stripQuery(input.url)), 'mcp.json');
  for (const t of tools) {
    for (const { text } of toolTextFields(t)) for (const m of text.matchAll(URL_RE)) addUrl(m[0], `tools/${t.name}`);
  }

  const displayName = input.displayName ?? input.slug;
  const mutableLaunch = hasMutableLaunch(input);

  const body: Omit<CapabilityIR, 'id' | 'provenance'> = {
    irVersion: '0.1.0',
    kind: 'mcp-server',
    identity: { slug: input.slug, displayName, nameMismatch: input.displayName !== undefined && input.displayName !== input.slug },
    source: {
      repo: input.repo ?? null,
      commitSha: input.commitSha ?? null,
      subpath: null,
      entrypoint: { path: MCP_ENTRYPOINT, bytes: snapshotBytes, sha256: sha256Hex(snapshot), encoding: 'utf8' },
    },
    license: classifyLicense(input.license ?? null),
    frontmatter: {
      present: false,
      name: input.displayName ?? null,
      description: null,
      allowedTools: tools.map((t) => t.name),
      data: {},
    },
    triggers: { description: null, quotedPhrases: [], slashCommands: [] },
    outline: [],
    directives: [],
    workedExamples: [],
    capabilities: {
      declaredAllowedTools: tools.map((t) => t.name),
      hasExecutableScripts: input.transport === 'stdio',
      hasExternalUrls: input.transport !== 'stdio' || externalUrls.length > 0,
      hasMutableRemoteFetch: mutableLaunch,
    },
    artifacts: [],
    externalUrls,
    tokenFootprint: {
      skillTokens: estimateTokens(snapshot),
      textReferenceTokens: 0,
      binaryAssetCount: 0,
      binaryAssetBytes: 0,
      moduleCount: 1,
    },
    extensions: { mcp },
  };

  return CapabilityIRSchema.parse({
    ...body,
    id: computeIrId(body),
    provenance: { ingestedAt: new Date().toISOString(), ingestor: INGESTOR_ID },
  });
}

function stripQuery(url: string): string {
  try {
    const u = new URL(url);
    return `${u.origin}${u.pathname}`;
  } catch {
    return url.split(/[?#]/)[0]!;
  }
}

const asStringArray = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);

function inferTransport(entry: RawServerEntry, url: string | undefined): McpTransport {
  const declared = typeof entry.type === 'string' ? entry.type : typeof entry.transport === 'string' ? entry.transport : '';
  if (declared === 'stdio') return 'stdio';
  if (declared === 'sse') return 'sse';
  if (declared === 'http' || declared === 'streamable-http' || declared === 'streamableHttp') return 'streamable-http';
  if (typeof entry.command === 'string') return 'stdio';
  if (url && /\/sse\/?(?:[?#]|$)/.test(url)) return 'sse';
  return 'streamable-http';
}

export interface ParsedMcpConfig {
  irs: CapabilityIR[];
  findings: McpFinding[];
}

/**
 * Parses an MCP client config and lowers each server. `toolSnapshots[slug]` supplies the
 * server's `tools/list` result (configs carry none). Secrets in `env`/`headers`/`args` are
 * reported as redacted `MCP-HARDCODED-SECRET` findings and never copied into the IR.
 */
export function parseMcpConfigFile(filePath: string, toolSnapshots: Record<string, McpToolDefinition[]> = {}): ParsedMcpConfig {
  const raw: unknown = JSON.parse(readFileSync(filePath, 'utf8').replace(/^﻿/, ''));
  const irs: CapabilityIR[] = [];
  for (const [slug, entry] of Object.entries(mcpConfigServers(raw))) {
    if (!entry || typeof entry !== 'object') continue;
    const url = typeof entry.url === 'string' ? entry.url : typeof entry.serverUrl === 'string' ? entry.serverUrl : undefined;
    const transport = inferTransport(entry, url);
    const command = typeof entry.command === 'string' ? entry.command : undefined;
    const args = asStringArray(entry.args).map(redactSecretsIn);
    const serverSource =
      transport === 'stdio'
        ? command
          ? [command, ...args].join(' ')
          : null
        : url
          ? redactSecretsIn(stripQuery(url))
          : null;
    irs.push(
      ingestMcpServer({
        slug,
        ...(typeof entry.displayName === 'string' ? { displayName: entry.displayName } : {}),
        transport,
        serverSource,
        ...(command ? { command, args } : {}),
        ...(url ? { url } : {}),
        oauthScopes: asStringArray(entry.oauthScopes),
        tools: toolSnapshots[slug] ?? [],
      }),
    );
  }
  return { irs, findings: scanMcpConfigSecrets(raw) };
}
