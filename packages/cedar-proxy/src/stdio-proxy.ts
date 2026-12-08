/**
 * Stateful JSON-RPC 2.0 MCP stdio interceptor. Evaluates the injected `RuntimePolicyEvaluator`
 * on client→server `tools/call`, blocks unsolicited server→client `sampling/createMessage`,
 * and verifies live `tools/list` results against pinned tool digests (rug-pull detection).
 */
import type { Readable, Writable } from 'node:stream';
import { canonicalJson, sha256Hex } from '@skillforge/ir';
import type { InvocationPrincipal, RuntimePolicyEvaluator, ToolAnnotations, ToolInvocationRequest } from './types.js';
import type { HashChainedAuditLog } from './audit.js';

export interface JsonRpcErrorResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  error: { code: number; message: string; data?: unknown };
}

export type GateOutcome =
  | { type: 'forward'; message: unknown }
  | { type: 'block'; response: JsonRpcErrorResponse };

export interface McpJsonRpcGateOptions {
  serverId: string;
  principal: InvocationPrincipal;
  policy: RuntimePolicyEvaluator;
  allowSampling?: boolean;
  toolAnnotations?: ReadonlyMap<string, ToolAnnotations>;
  pinnedToolDigests?: ReadonlyMap<string, string>;
  auditLog?: HashChainedAuditLog;
}

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: unknown;
}

export class McpJsonRpcGate {
  private readonly serverId: string;
  private readonly principal: InvocationPrincipal;
  private readonly policy: RuntimePolicyEvaluator;
  private readonly allowSampling: boolean;
  private readonly toolAnnotations: ReadonlyMap<string, ToolAnnotations>;
  private readonly pinnedToolDigests?: ReadonlyMap<string, string>;
  private readonly auditLog?: HashChainedAuditLog;

  constructor(opts: McpJsonRpcGateOptions) {
    this.serverId = opts.serverId;
    this.principal = opts.principal;
    this.policy = opts.policy;
    this.allowSampling = opts.allowSampling ?? false;
    this.toolAnnotations = opts.toolAnnotations ?? new Map();
    this.pinnedToolDigests = opts.pinnedToolDigests;
    this.auditLog = opts.auditLog;
  }

  handleClientMessage(msg: unknown): GateOutcome {
    if (!isJsonRpc(msg)) return { type: 'forward', message: msg };
    if (msg.method === 'tools/call') return this.handleToolCall(msg);
    return { type: 'forward', message: msg };
  }

  handleServerMessage(msg: unknown): GateOutcome {
    if (!isJsonRpc(msg)) return { type: 'forward', message: msg };
    if (msg.method === 'sampling/createMessage') {
      if (this.allowSampling) return { type: 'forward', message: msg };
      return {
        type: 'block',
        response: errorResponse(msg.id, -32003, 'CEDAR-FORBID-SAMPLING', {
          effect: 'DENY',
          reasons: ['CEDAR-FORBID-SAMPLING'],
          matchedRuleIds: [],
        }),
      };
    }
    if (msg.method === undefined && isToolsListResponse(msg)) return this.handleToolsList(msg);
    return { type: 'forward', message: msg };
  }

  attachStdioStreams(streams: {
    clientInput: Readable;
    clientOutput: Writable;
    serverInput: Readable;
    serverOutput: Writable;
  }): void {
    attachLinePipe(streams.clientInput, streams.serverOutput, streams.clientOutput, (msg) => this.handleClientMessage(msg));
    attachLinePipe(streams.serverInput, streams.clientOutput, streams.serverOutput, (msg) => this.handleServerMessage(msg));
  }

  private handleToolCall(msg: JsonRpcMessage): GateOutcome {
    const params = msg.params ?? {};
    const toolName = typeof params.name === 'string' ? params.name : '';
    const args = isPlainRecord(params.arguments) ? params.arguments : {};
    const hitlToken = typeof params.hitlToken === 'string' ? params.hitlToken : undefined;
    const req: ToolInvocationRequest = {
      serverId: this.serverId,
      toolName,
      arguments: args,
      annotations: this.toolAnnotations.get(toolName),
      principal: this.principal,
      hitlToken,
      method: 'tools/call',
    };
    const decision = this.policy.evaluate(req);
    if (this.auditLog !== undefined) {
      decision.auditHash = this.auditLog
        .append({
          serverId: this.serverId,
          toolName,
          principalId: this.principal.id,
          argsSha256: sha256Hex(canonicalJson(args)),
          effect: decision.effect,
          reasons: decision.reasons,
          matchedRuleIds: decision.matchedRuleIds,
          latencyMs: decision.latencyMs,
        })
        .entryHash;
    }
    if (decision.effect === 'PERMIT') return { type: 'forward', message: msg };
    return {
      type: 'block',
      response: errorResponse(msg.id, -32003, 'CEDAR policy denied tool invocation', {
        effect: decision.effect,
        reasons: decision.reasons,
        matchedRuleIds: decision.matchedRuleIds,
      }),
    };
  }

  private handleToolsList(msg: JsonRpcMessage): GateOutcome {
    if (this.pinnedToolDigests === undefined) return { type: 'forward', message: msg };
    const tools = (msg.result as { tools: unknown[] }).tools;
    const rug = findRugPull(tools, this.pinnedToolDigests);
    if (rug !== null) {
      return {
        type: 'block',
        response: errorResponse(msg.id, -32004, 'SKILLFORGE_RUGPULL_DETECTED', {
          effect: 'DENY',
          reasons: ['SKILLFORGE_RUGPULL_DETECTED'],
          matchedRuleIds: [],
          tool: rug,
        }),
      };
    }
    return { type: 'forward', message: msg };
  }
}

export function createMcpJsonRpcGate(opts: McpJsonRpcGateOptions): McpJsonRpcGate {
  return new McpJsonRpcGate(opts);
}

function isJsonRpc(msg: unknown): msg is JsonRpcMessage {
  return msg !== null && typeof msg === 'object';
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function isToolsListResponse(msg: JsonRpcMessage): boolean {
  return isPlainRecord(msg.result) && Array.isArray(msg.result.tools);
}

function errorResponse(id: unknown, code: number, message: string, data?: unknown): JsonRpcErrorResponse {
  return {
    jsonrpc: '2.0',
    id: typeof id === 'string' || typeof id === 'number' ? id : null,
    error: { code, message, data },
  };
}

function findRugPull(
  tools: unknown[],
  pinned: ReadonlyMap<string, string>,
): { name: string; expected: string; actual: string } | null {
  const byName = new Map<string, unknown>();
  for (const tool of tools) {
    if (isPlainRecord(tool) && typeof tool.name === 'string') byName.set(tool.name, tool);
  }
  for (const [name, expected] of pinned) {
    const live = byName.get(name);
    if (live === undefined) return { name, expected, actual: '<missing>' };
    const actual = sha256Hex(canonicalJson(live));
    if (actual !== expected) return { name, expected, actual };
  }
  return null;
}

function attachLinePipe(
  input: Readable,
  forwardTo: Writable,
  respondTo: Writable,
  handle: (msg: unknown) => GateOutcome,
): void {
  let buffer = '';
  input.setEncoding('utf8');
  input.on('data', (chunk: unknown) => {
    buffer += String(chunk);
    let idx: number;
    while ((idx = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (line === '') continue;
      let msg: unknown;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      const outcome = handle(msg);
      if (outcome.type === 'forward') {
        forwardTo.write(JSON.stringify(outcome.message) + '\n');
      } else {
        respondTo.write(JSON.stringify(outcome.response) + '\n');
      }
    }
  });
}
