/**
 * Stateful JSON-RPC 2.0 MCP stdio interceptor. Evaluates the injected `RuntimePolicyEvaluator`
 * on client→server `tools/call`, blocks unsolicited server→client `sampling/createMessage`,
 * and verifies live `tools/list` results against pinned tool digests (rug-pull detection).
 * Also gates `resources/read` (sensitive URIs) and `prompts/get`, runs the tool-response
 * firewall on server results and server→client notification/sampling params, and supports a
 * non-blocking `observeOnly` shadow mode.
 */
import { performance } from 'node:perf_hooks';
import type { Readable, Writable } from 'node:stream';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import type { InvocationPrincipal, RuntimePolicyEvaluator, ToolAnnotations, ToolInvocationRequest } from './types.js';
import type { HashChainedAuditLog } from './audit.js';
import { inspectToolResponse, type ResponseFirewallOptions } from './response-firewall.js';
import type { ObservedInvocation, ObservedTrafficCollector } from './observe.js';
import { extractUrlsFromArgs } from './network-guard.js';
import { McpArgGuard, type ArgGuardOptions } from './arg-guard.js';
import type { OtelGenAiTracer, OtelSpanRecord } from './otel.js';

export interface JsonRpcErrorResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  error: { code: number; message: string; data?: unknown };
}

export type GateOutcome =
  | { type: 'forward'; message: unknown }
  | { type: 'block'; response: JsonRpcErrorResponse };

export interface TraceSpanContext {
  traceId?: string;
  parentSpanId?: string;
}

export interface McpJsonRpcGateOptions {
  serverId: string;
  principal: InvocationPrincipal;
  policy: RuntimePolicyEvaluator;
  allowSampling?: boolean;
  toolAnnotations?: ReadonlyMap<string, ToolAnnotations>;
  pinnedToolDigests?: ReadonlyMap<string, string>;
  auditLog?: HashChainedAuditLog;
  /** Tool-response firewall; enabled in `'redact'` mode by default, `false` disables it. */
  responseFirewall?: ResponseFirewallOptions | false;
  /** Receives every observed call/decision. */
  observeCollector?: ObservedTrafficCollector;
  /** Shadow discovery mode: record every call/decision, forward everything, block nothing. */
  observeOnly?: boolean;
  /** Runtime argument schema & deterministic payload guard (runs before Cedar policy evaluation). */
  argGuard?: McpArgGuard | ArgGuardOptions;
  /** Zero-dep OTel GenAI tracer recording `execute_tool` spans. */
  otelTracer?: OtelGenAiTracer;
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
  private readonly responseFirewall: ResponseFirewallOptions | false;
  private readonly observeCollector?: ObservedTrafficCollector;
  private readonly observeOnly: boolean;
  private readonly argGuard?: McpArgGuard;
  private readonly otelTracer?: OtelGenAiTracer;
  private readonly pendingSpans = new Map<string, OtelSpanRecord>();

  constructor(opts: McpJsonRpcGateOptions) {
    this.serverId = opts.serverId;
    this.principal = opts.principal;
    this.policy = opts.policy;
    this.allowSampling = opts.allowSampling ?? false;
    this.toolAnnotations = opts.toolAnnotations ?? new Map();
    this.pinnedToolDigests = opts.pinnedToolDigests;
    this.auditLog = opts.auditLog;
    this.responseFirewall = opts.responseFirewall ?? { mode: 'redact' };
    this.observeCollector = opts.observeCollector;
    this.observeOnly = opts.observeOnly ?? false;
    this.argGuard =
      opts.argGuard === undefined
        ? undefined
        : opts.argGuard instanceof McpArgGuard
          ? opts.argGuard
          : new McpArgGuard(opts.argGuard);
    this.otelTracer = opts.otelTracer;
  }

  /** The active response-firewall options (`false` when the firewall is disabled). */
  get responseFirewallOptions(): ResponseFirewallOptions | false {
    return this.responseFirewall;
  }

  handleClientMessage(msg: unknown, traceContext?: TraceSpanContext): GateOutcome {
    if (!isJsonRpc(msg)) return { type: 'forward', message: msg };
    if (msg.method === 'tools/call') return this.handleToolCall(msg, traceContext);
    if (msg.method === 'resources/read') return this.handleResourceRead(msg);
    if (msg.method === 'prompts/get') return this.handlePromptGet(msg);
    return { type: 'forward', message: msg };
  }

  handleServerMessage(msg: unknown): GateOutcome {
    if (!isJsonRpc(msg)) return { type: 'forward', message: msg };
    if (msg.method === 'sampling/createMessage') {
      if (this.allowSampling || this.observeOnly) {
        if (this.allowSampling) {
          this.audit('sampling/createMessage', msg.params ?? {}, 'PERMIT', ['SAMPLING-ALLOWED-OPT-IN'], [], 0);
        }
        const res = this.firewallParams(msg);
        if (res === null) return { type: 'forward', message: msg };
        return res;
      }
      return {
        type: 'block',
        response: errorResponse(msg.id, -32003, 'CEDAR-FORBID-SAMPLING', {
          effect: 'DENY',
          reasons: ['CEDAR-FORBID-SAMPLING'],
          matchedRuleIds: [],
        }),
      };
    }
    // Any other server->client request/notification (elicitation/create, notifications/*, ...):
    // scan params so non-notification methods cannot bypass the Ring-3 firewall.
    let current: JsonRpcMessage = msg;
    if (typeof msg.method === 'string' && msg.params !== undefined) {
      const res = this.firewallParams(msg);
      // The response firewall is optional: when it is off (or has nothing to scan) only the
      // scan is skipped — never the mandatory TOFU check below.
      if (res !== null) {
        if (res.type === 'block') return res;
        current = res.message as JsonRpcMessage;
      }
    }
    // A `tools/list` reply keeps its dedicated TOFU (rug-pull) check — even when a hostile
    // upstream smuggles a `method` field into the frame (a hybrid reply), the pinned digests
    // must still be verified.
    if (isToolsListResponse(current)) {
      const toolsList = this.handleToolsList(current);
      if (toolsList.type === 'block') return toolsList;
    }
    // Any message carrying `result` is a tool reply in disguise and passes the Ring-3
    // firewall whatever `method` is (string, number, null, object, or absent): a
    // non-string `method` must never become a firewall bypass. A `tools/list` reply is
    // scanned as well — a `tools` field must never become a firewall bypass either.
    if (current.result !== undefined && this.responseFirewall !== false) {
      return this.handleResultFirewall(current, this.responseFirewall);
    }
    return { type: 'forward', message: current };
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

  private handleToolCall(msg: JsonRpcMessage, traceContext?: TraceSpanContext): GateOutcome {
    const start = performance.now();
    const params = msg.params ?? {};
    const toolName = typeof params.name === 'string' ? params.name : '';
    const rawArgs = params.arguments === undefined ? {} : params.arguments;
    const args = isPlainRecord(params.arguments) ? params.arguments : {};
    const hitlToken = typeof params.hitlToken === 'string' ? params.hitlToken : undefined;
    const annotations = this.toolAnnotations.get(toolName);

    if (this.argGuard !== undefined) {
      const guardRes = this.argGuard.validate(toolName, rawArgs);
      if (!guardRes.ok) {
        const latencyMs = performance.now() - start;
        const reasons = ['ARX_ARG_GUARD_DENIED', ...new Set(guardRes.violations.map((v) => v.kind))];
        this.audit(toolName, args, 'DENY', reasons, [], latencyMs);
        this.observe({
          method: 'tools/call',
          toolName,
          argKeys: Object.keys(args),
          hosts: hostsOf(rawArgs),
          destructiveHint: annotations?.destructiveHint,
          effect: 'DENY',
        });
        this.otelTracer?.recordToolSpan({
          toolName,
          toolCallId: msg.id,
          serverId: this.serverId,
          principalId: this.principal.id,
          policyDecision: 'DENY',
          policyId: 'ARX_ARG_GUARD_DENIED',
          firewallRedactions: 0,
          argGuardViolations: guardRes.violations.length,
          durationMs: latencyMs,
          traceId: traceContext?.traceId,
          parentSpanId: traceContext?.parentSpanId,
          statusCode: 'ERROR',
          statusMessage: 'ARX_ARG_GUARD_DENIED',
        });
        if (!this.observeOnly) {
          return {
            type: 'block',
            response: errorResponse(msg.id, -32003, 'ARX_ARG_GUARD_DENIED', {
              effect: 'DENY',
              reasons,
              matchedRuleIds: [],
              violations: guardRes.violations,
            }),
          };
        }
      }
    }

    const req: ToolInvocationRequest = {
      serverId: this.serverId,
      toolName,
      arguments: args,
      annotations,
      principal: this.principal,
      hitlToken,
      method: 'tools/call',
    };
    const decision = this.policy.evaluate(req);
    decision.auditHash = this.audit(toolName, args, decision.effect, decision.reasons, decision.matchedRuleIds, decision.latencyMs);
    this.observe({
      method: 'tools/call',
      toolName,
      argKeys: Object.keys(args),
      hosts: hostsOf(args),
      destructiveHint: req.annotations?.destructiveHint,
      effect: decision.effect,
    });
    const span = this.otelTracer?.recordToolSpan({
      toolName,
      toolCallId: msg.id,
      serverId: this.serverId,
      principalId: this.principal.id,
      policyDecision: decision.effect,
      policyId: decision.matchedRuleIds[0] ?? decision.reasons[0],
      firewallRedactions: 0,
      argGuardViolations: 0,
      durationMs: performance.now() - start,
      traceId: traceContext?.traceId,
      parentSpanId: traceContext?.parentSpanId,
      statusCode: decision.effect === 'PERMIT' ? 'OK' : 'ERROR',
      statusMessage: decision.effect === 'PERMIT' ? undefined : decision.reasons.join(', '),
    });
    if (decision.effect === 'PERMIT' || this.observeOnly) {
      if (span !== undefined && msg.id !== undefined && msg.id !== null) {
        this.trackPendingSpan(String(msg.id), span);
      }
      return { type: 'forward', message: msg };
    }
    return {
      type: 'block',
      response: errorResponse(msg.id, -32003, 'CEDAR policy denied tool invocation', {
        effect: decision.effect,
        reasons: decision.reasons,
        matchedRuleIds: decision.matchedRuleIds,
      }),
    };
  }

  private handleResourceRead(msg: JsonRpcMessage): GateOutcome {
    const params = msg.params ?? {};
    const uri = typeof params.uri === 'string' ? params.uri : '';
    const sensitive = sensitiveResourceReason(uri);
    const effect = sensitive === null ? 'PERMIT' : 'DENY';
    const reasons = sensitive === null ? ['RESOURCE-ALLOWED'] : ['CEDAR-FORBID-RESOURCE'];
    this.audit('resources/read', { uri }, effect, reasons, [], 0);
    this.observe({ method: 'resources/read', resourceUri: uri, argKeys: ['uri'], hosts: hostsOf({ uri }), effect });
    if (sensitive === null || this.observeOnly) return { type: 'forward', message: msg };
    return {
      type: 'block',
      response: errorResponse(msg.id, -32003, 'CEDAR-FORBID-RESOURCE', {
        effect: 'DENY',
        reasons,
        matchedRuleIds: [],
        uri,
        match: sensitive,
      }),
    };
  }

  private handlePromptGet(msg: JsonRpcMessage): GateOutcome {
    const params = msg.params ?? {};
    const promptName = typeof params.name === 'string' ? params.name : '';
    const args = isPlainRecord(params.arguments) ? params.arguments : {};
    const toolName = `prompt:${promptName}`;
    const decision = this.policy.evaluate({
      serverId: this.serverId,
      toolName,
      arguments: args,
      principal: this.principal,
      method: 'tools/call',
    });
    decision.auditHash = this.audit(toolName, args, decision.effect, decision.reasons, decision.matchedRuleIds, decision.latencyMs);
    this.observe({ method: 'prompts/get', promptName, argKeys: Object.keys(args), hosts: hostsOf(args), effect: decision.effect });
    if (decision.effect === 'PERMIT' || this.observeOnly) return { type: 'forward', message: msg };
    return {
      type: 'block',
      response: errorResponse(msg.id, -32003, 'CEDAR policy denied prompt', {
        effect: decision.effect,
        reasons: decision.reasons,
        matchedRuleIds: decision.matchedRuleIds,
      }),
    };
  }

  /** Runs the response firewall over server→client request `params` (notifications, opt-in sampling); null when nothing to scan. */
  private firewallParams(msg: JsonRpcMessage): GateOutcome | null {
    if (this.responseFirewall === false || msg.params === undefined) return null;
    return this.handleResultFirewall(msg, this.responseFirewall, 'params');
  }

  private handleResultFirewall(msg: JsonRpcMessage, opts: ResponseFirewallOptions, field: 'result' | 'params' = 'result'): GateOutcome {
    const result = inspectToolResponse(msg, { ...opts, field });
    const idKey = msg.id !== undefined && msg.id !== null ? String(msg.id) : undefined;
    if (result.action === 'allow') {
      if (idKey !== undefined) this.pendingSpans.delete(idKey);
      return { type: 'forward', message: msg };
    }
    const reasons = [...new Set(result.findings.map((f) => f.kind))];
    this.audit('response-firewall', {}, result.action === 'block' ? 'DENY' : 'REDACT', reasons, [], 0);
    if (idKey !== undefined && this.otelTracer !== undefined) {
      const span = this.pendingSpans.get(idKey);
      if (span !== undefined) {
        this.otelTracer.incrementFirewallRedactions(span, result.findings.length);
        this.pendingSpans.delete(idKey);
      }
    }
    if (result.action === 'block') {
      if (this.observeOnly) return { type: 'forward', message: msg };
      return {
        type: 'block',
        response: errorResponse(msg.id, -32003, 'RESPONSE-FIREWALL-BLOCKED', {
          effect: 'DENY',
          reasons: ['RESPONSE-FIREWALL-BLOCKED'],
          matchedRuleIds: [],
          findings: result.findings,
        }),
      };
    }
    return { type: 'forward', message: result.sanitizedMessage };
  }

  private trackPendingSpan(idKey: string, span: OtelSpanRecord): void {
    if (this.pendingSpans.size >= 512) {
      const oldest = this.pendingSpans.keys().next().value;
      if (oldest !== undefined) this.pendingSpans.delete(oldest);
    }
    this.pendingSpans.set(idKey, span);
  }

  private audit(
    toolName: string,
    args: Record<string, unknown>,
    effect: string,
    reasons: string[],
    matchedRuleIds: string[],
    latencyMs: number,
  ): string | undefined {
    if (this.auditLog === undefined) return undefined;
    return this.auditLog.append({
      serverId: this.serverId,
      toolName,
      principalId: this.principal.id,
      argsSha256: sha256Hex(canonicalJson(args)),
      effect,
      reasons,
      matchedRuleIds,
      latencyMs,
    }).entryHash;
  }

  private observe(entry: Omit<ObservedInvocation, 'ts' | 'serverId'>): void {
    this.observeCollector?.record({ ts: Date.now(), serverId: this.serverId, ...entry });
  }

  private handleToolsList(msg: JsonRpcMessage): GateOutcome {
    const tools = (msg.result as { tools: unknown[] }).tools;
    if (this.pinnedToolDigests !== undefined) {
      const rug = findRugPull(tools, this.pinnedToolDigests);
      if (rug !== null) {
        if (this.observeOnly) return { type: 'forward', message: msg };
        return {
          type: 'block',
          response: errorResponse(msg.id, -32004, 'ARX_RUGPULL_DETECTED', {
            effect: 'DENY',
            reasons: ['ARX_RUGPULL_DETECTED'],
            matchedRuleIds: [],
            tool: rug,
          }),
        };
      }
    }
    if (this.argGuard !== undefined) {
      const hydration = this.argGuard.verifyAndHydrateToolsList(tools);
      if (!hydration.ok) {
        const reasons = [
          'ARX_RUGPULL_DETECTED',
          ...(hydration.mismatches.length > 0 ? ['ARX_SCHEMA_HASH_MISMATCH'] : []),
          ...(hydration.missingPinnedTools.length > 0 ? ['ARX_MISSING_PINNED_TOOLS'] : []),
        ];
        this.audit('tools/list', {}, 'DENY', reasons, [], 0);
        if (this.observeOnly) return { type: 'forward', message: msg };
        return {
          type: 'block',
          response: errorResponse(msg.id, -32004, 'ARX_RUGPULL_DETECTED', {
            effect: 'DENY',
            reasons,
            matchedRuleIds: [],
            mismatches: hydration.mismatches,
            missingPinnedTools: hydration.missingPinnedTools,
          }),
        };
      }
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

function hostsOf(args: unknown): string[] {
  const hosts = new Set<string>();
  for (const url of extractUrlsFromArgs(args)) {
    try {
      const host = new URL(url).hostname.toLowerCase();
      if (host !== '') hosts.add(host);
    } catch {
      // not a parseable URL; nothing to record
    }
  }
  return [...hosts];
}

const SENSITIVE_RESOURCE_PATTERNS: { re: RegExp; label: string }[] = [
  { re: /(?:^|[/\\:~])\.ssh(?:[/\\]|$)/, label: '.ssh' },
  { re: /id_rsa/, label: 'id_rsa' },
  { re: /id_ed25519/, label: 'id_ed25519' },
  { re: /\.aws[/\\]credentials/, label: '.aws/credentials' },
  { re: /(?:^|[/\\:])\.env(?:\.[^/\\]*)?(?:$|[/\\?#])/, label: '.env' },
  { re: /\/etc\/shadow/, label: '/etc/shadow' },
  { re: /\/etc\/passwd/, label: '/etc/passwd' },
  { re: /169\.254\.169\.254/, label: '169.254.169.254' },
  { re: /(?:^|[/\\:])\.\.(?:[/\\]|$)/, label: '.. traversal' },
];

/** Returns the matched sensitive-path label for a resource URI, or `null` if it is allowed. */
function sensitiveResourceReason(uri: string): string | null {
  let decoded = uri;
  try {
    decoded = decodeURIComponent(uri);
  } catch {
    // keep the raw URI when it is not valid percent-encoding
  }
  const candidates = [uri.toLowerCase(), decoded.toLowerCase()];
  for (const { re, label } of SENSITIVE_RESOURCE_PATTERNS) {
    if (candidates.some((c) => re.test(c))) return label;
  }
  return null;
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
