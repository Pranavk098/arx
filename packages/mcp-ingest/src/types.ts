/**
 * Public types for MCP server ingestion (ADR-001 `kind: "mcp-server"`, ADR-005).
 *
 * `McpToolDefinition` mirrors one item of an MCP JSON-RPC `tools/list` result. The lowered
 * CapabilityIR itself is imported from `@arx-sec/ir` and never redefined here.
 */

export type McpTransport = 'stdio' | 'streamable-http' | 'sse';

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

export interface McpServerInput {
  /** Canonical identity, e.g. the `mcpServers` key. */
  slug: string;
  displayName?: string;
  transport: McpTransport;
  /** Launch command line (stdio) or endpoint URL (http/sse); secrets must already be redacted. */
  serverSource?: string | null;
  command?: string;
  args?: string[];
  /** Never copied into the IR — only used by callers for secret scanning. */
  env?: Record<string, string>;
  url?: string;
  oauthScopes?: string[];
  tools: McpToolDefinition[];
  /** Optional raw MCP `2026-07-28` `server/discover` payload; validated by `validateServerDiscovery`, never copied into the IR. */
  discovery?: unknown;
  /** Optional OAuth metadata input; validated by `validateMcpOAuthMetadata`, never copied into the IR. */
  oauth?: McpOAuthValidationInput;
  /** Repository SPDX id (authoritative for the license tier). */
  license?: string | null;
  repo?: string | null;
  commitSha?: string | null;
}

export interface McpOAuthValidationInput {
  /** `iss` claim from a token response (RFC 9207); compared EXACTLY against the AS metadata issuer. */
  issuer?: unknown;
  /** `aud` claim from a token (RFC 8707); compared EXACTLY against the protected-resource indicator. */
  audience?: unknown;
  /** RFC 9728 protected-resource metadata document (parsed JSON). */
  protectedResourceMetadata?: unknown;
  /** RFC 8414 authorization-server metadata document (parsed JSON). */
  authorizationServerMetadata?: unknown;
}

export type McpSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type McpRuleId =
  | 'MCP-UNICODE-STEALTH'
  | 'MCP-LINE-JUMPING'
  | 'MCP-SAMPLING-HIJACK'
  | 'MCP-TOOL-SHADOWING'
  | 'MCP-CROSS-SERVER-HIJACK'
  | 'MCP-HARDCODED-SECRET'
  | 'MCP-DISCOVERY-INVALID'
  | 'MCP-DISCOVER-METADATA-SPOOF'
  | 'MCP-OAUTH-ISSUER-MISMATCH'
  | 'MCP-OAUTH-AUDIENCE-MISMATCH'
  | 'MCP-OAUTH-METADATA-INVALID';

export interface McpFinding {
  ruleId: McpRuleId;
  severity: McpSeverity;
  serverSlug: string;
  toolName?: string;
  message: string;
  evidence?: string;
}

export type McpDriftKind =
  | 'tool-added'
  | 'tool-removed'
  | 'description-changed'
  | 'schema-changed'
  | 'annotations-changed'
  | 'transport-changed'
  | 'source-changed';

export interface McpDriftEvent {
  kind: McpDriftKind;
  serverSlug: string;
  toolName?: string;
  severity: 'critical' | 'high' | 'medium';
  before?: unknown;
  after?: unknown;
  message: string;
}

export interface PinnedMcpTool {
  descriptionSha256: string;
  inputSchemaSha256: string;
  annotationsSha256: string;
  /** Normalized boolean hints, kept so escalations can be explained. */
  annotations: McpToolAnnotations;
}

export interface PinnedMcpServer {
  irId: string;
  transport: McpTransport;
  serverSource: string | null;
  tools: Record<string, PinnedMcpTool>;
}

export interface McpPinLock {
  lockVersion: '0.1.0';
  createdAt: string;
  servers: Record<string, PinnedMcpServer>;
}
