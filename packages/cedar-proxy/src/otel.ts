/**
 * Zero-dependency OpenTelemetry GenAI semantic-convention tracer (`OTLP/HTTP JSON` via
 * Node's built-in `fetch`, plus optional local NDJSON sink).
 *
 * Emits strictly allowlisted policy/tool metadata (`gen_ai.*` + `arx.*`) and NEVER logs
 * raw tool arguments or secrets. Uses a bounded drop-oldest queue, `.unref()` periodic
 * flush timer, and `AbortSignal.timeout` so collector outages can never block or crash
 * the runtime proxy.
 */
import { randomBytes } from 'node:crypto';
import { appendFile } from 'node:fs/promises';

export interface OtlpAttributeValue {
  stringValue?: string;
  intValue?: string;
  boolValue?: boolean;
}

export interface OtlpKeyValue {
  key: string;
  value: OtlpAttributeValue;
}

export interface OtelSpanRecord {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  /** OTLP SpanKind: 3 = CLIENT (`execute_tool`). */
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: OtlpKeyValue[];
  status: {
    /** 0 = UNSET, 1 = OK, 2 = ERROR */
    code: number;
    message?: string;
  };
}

export interface ParsedTraceparent {
  version: string;
  traceId: string;
  spanId: string;
  traceFlags: string;
}

export interface OtelGenAiTracerOptions {
  /** OTLP/HTTP JSON trace endpoint (e.g. `http://127.0.0.1:4318/v1/traces`). */
  endpoint?: string;
  /** Extra HTTP headers for the OTLP collector (e.g. authorization). */
  headers?: Readonly<Record<string, string>>;
  /** Optional local NDJSON file receiving one serialized `OtelSpanRecord` per line on flush. */
  ndjsonPath?: string;
  /** OTel `service.name` resource attribute (default `arx-cedar-proxy`). */
  serviceName?: string;
  /** OTel `service.version` resource attribute (default `1.8.0`). */
  serviceVersion?: string;
  /** Bounded drop-oldest in-memory queue capacity (default 512). */
  maxQueueSize?: number;
  /** Periodic background flush interval in ms (default 5000; 0 disables timer). */
  flushIntervalMs?: number;
  /** HTTP export timeout in ms (default 2000). */
  requestTimeoutMs?: number;
  /** Optional custom `fetch` implementation for tests. */
  fetchImpl?: typeof fetch;
  /** Optional non-throwing observer invoked if export fails. */
  onExportError?: (error: unknown) => void;
}

export interface ToolSpanInput {
  toolName: string;
  toolCallId?: string | number | null;
  serverId: string;
  principalId: string;
  policyDecision: string;
  policyId?: string;
  firewallRedactions?: number;
  argGuardViolations?: number;
  startTimeUnixNano?: string;
  endTimeUnixNano?: string;
  durationMs?: number;
  traceId?: string;
  parentSpanId?: string;
  statusCode?: 'UNSET' | 'OK' | 'ERROR';
  statusMessage?: string;
}

const DEFAULT_MAX_QUEUE = 512;
const DEFAULT_FLUSH_INTERVAL_MS = 5000;
const DEFAULT_TIMEOUT_MS = 2000;
const TRACEPARENT_RE = /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/i;
const ZERO_TRACE_ID = '0'.repeat(32);
const ZERO_SPAN_ID = '0'.repeat(16);

/**
 * Parses a W3C Trace Context `traceparent` header (`version-traceId-spanId-flags`).
 * Returns `null` if malformed or containing invalid all-zero trace/span IDs or version `ff`.
 */
export function parseTraceparent(header: string | undefined): ParsedTraceparent | null {
  if (typeof header !== 'string') return null;
  const trimmed = header.trim();
  const m = TRACEPARENT_RE.exec(trimmed);
  if (m === null) return null;
  const version = m[1]!.toLowerCase();
  const traceId = m[2]!.toLowerCase();
  const spanId = m[3]!.toLowerCase();
  const traceFlags = m[4]!.toLowerCase();
  if (version === 'ff' || traceId === ZERO_TRACE_ID || spanId === ZERO_SPAN_ID) return null;
  return { version, traceId, spanId, traceFlags };
}

export class OtelGenAiTracer {
  private readonly endpoint?: string;
  private readonly headers: Readonly<Record<string, string>>;
  private readonly ndjsonPath?: string;
  private readonly serviceName: string;
  private readonly serviceVersion: string;
  private readonly maxQueueSize: number;
  private readonly requestTimeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly onExportError?: (error: unknown) => void;

  private readonly queue: OtelSpanRecord[] = [];
  private dropped = 0;
  private timer: ReturnType<typeof setInterval> | undefined;
  private flushing: Promise<void> | null = null;
  private closed = false;

  constructor(opts: OtelGenAiTracerOptions = {}) {
    this.endpoint = opts.endpoint;
    this.headers = opts.headers ?? {};
    this.ndjsonPath = opts.ndjsonPath;
    this.serviceName = opts.serviceName ?? 'arx-cedar-proxy';
    this.serviceVersion = opts.serviceVersion ?? '1.8.0';
    this.maxQueueSize = Math.max(1, opts.maxQueueSize ?? DEFAULT_MAX_QUEUE);
    this.requestTimeoutMs = Math.max(50, opts.requestTimeoutMs ?? DEFAULT_TIMEOUT_MS);
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch;
    this.onExportError = opts.onExportError;

    const flushIntervalMs = opts.flushIntervalMs ?? DEFAULT_FLUSH_INTERVAL_MS;
    if (flushIntervalMs > 0 && (this.endpoint !== undefined || this.ndjsonPath !== undefined)) {
      this.timer = setInterval(() => {
        void this.flush().catch((err: unknown) => {
          this.reportError(err);
        });
      }, flushIntervalMs);
      this.timer.unref();
    }
  }

  /**
   * Synchronously enqueues an OTel GenAI `execute_tool` span with strictly allowlisted
   * attributes (never raw arguments or secrets). Drops oldest span when queue is full.
   */
  recordToolSpan(input: ToolSpanInput): OtelSpanRecord {
    const endNs = input.endTimeUnixNano !== undefined ? BigInt(input.endTimeUnixNano) : nowUnixNano();
    const durationNs = input.durationMs !== undefined && Number.isFinite(input.durationMs)
      ? BigInt(Math.max(0, Math.round(input.durationMs * 1_000_000)))
      : 0n;
    const startNs = input.startTimeUnixNano !== undefined
      ? BigInt(input.startTimeUnixNano)
      : endNs - durationNs;

    const attributes: OtlpKeyValue[] = [
      strAttr('gen_ai.operation.name', 'execute_tool'),
      strAttr('gen_ai.tool.name', input.toolName),
    ];
    if (input.toolCallId !== undefined && input.toolCallId !== null) {
      attributes.push(strAttr('gen_ai.tool.call.id', String(input.toolCallId)));
    }
    attributes.push(strAttr('arx.policy.decision', input.policyDecision));
    if (input.policyId !== undefined && input.policyId !== '') {
      attributes.push(strAttr('arx.policy.id', input.policyId));
    }
    attributes.push(intAttr('arx.firewall.redactions', input.firewallRedactions ?? 0));
    attributes.push(intAttr('arx.arg_guard.violations', input.argGuardViolations ?? 0));
    attributes.push(strAttr('arx.server.id', input.serverId));
    attributes.push(strAttr('arx.principal.id', input.principalId));

    const code = input.statusCode === 'ERROR' ? 2 : input.statusCode === 'OK' ? 1 : 0;
    const span: OtelSpanRecord = {
      traceId: isValidTraceId(input.traceId) ? input.traceId!.toLowerCase() : randomHex(16),
      spanId: randomHex(8),
      ...(isValidSpanId(input.parentSpanId) ? { parentSpanId: input.parentSpanId!.toLowerCase() } : {}),
      name: `execute_tool ${input.toolName}`,
      kind: 3,
      startTimeUnixNano: startNs.toString(),
      endTimeUnixNano: endNs.toString(),
      attributes,
      status: {
        code,
        ...(input.statusMessage !== undefined ? { message: input.statusMessage } : {}),
      },
    };

    if (!this.closed) {
      if (this.queue.length >= this.maxQueueSize) {
        this.queue.shift();
        this.dropped += 1;
      }
      this.queue.push(span);
    }
    return span;
  }

  /**
   * Increments `arx.firewall.redactions` on an in-flight span when a server response
   * for the corresponding JSON-RPC call triggers the response firewall.
   */
  incrementFirewallRedactions(span: OtelSpanRecord, count: number): void {
    if (count <= 0) return;
    const attr = span.attributes.find((a) => a.key === 'arx.firewall.redactions');
    if (attr !== undefined) {
      const prev = Number(attr.value.intValue ?? '0');
      attr.value.intValue = String(prev + count);
    } else {
      span.attributes.push(intAttr('arx.firewall.redactions', count));
    }
    span.endTimeUnixNano = nowUnixNano().toString();
  }

  pendingCount(): number {
    return this.queue.length;
  }

  droppedCount(): number {
    return this.dropped;
  }

  /** Builds the OTLP/HTTP JSON payload for a batch of spans. */
  buildOtlpPayload(spans: readonly OtelSpanRecord[]): Record<string, unknown> {
    return {
      resourceSpans: [
        {
          resource: {
            attributes: [
              strAttr('service.name', this.serviceName),
              strAttr('service.version', this.serviceVersion),
            ],
          },
          scopeSpans: [
            {
              scope: {
                name: '@arx-sec/cedar-proxy',
                version: this.serviceVersion,
              },
              spans,
            },
          ],
        },
      ],
    };
  }

  /** Drains the current queue to configured sinks (OTLP/HTTP and/or NDJSON). Never throws. */
  async flush(): Promise<void> {
    if (this.flushing !== null) {
      await this.flushing;
      if (this.queue.length === 0) return;
    }
    const batch = this.queue.splice(0, this.queue.length);
    if (batch.length === 0) return;

    const run = this.exportBatch(batch);
    this.flushing = run;
    try {
      await run;
    } finally {
      if (this.flushing === run) this.flushing = null;
    }
  }

  /** Stops the background flush timer and flushes remaining spans. Never throws. */
  async shutdown(): Promise<void> {
    this.closed = true;
    if (this.timer !== undefined) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
    await this.flush();
  }

  private async exportBatch(batch: readonly OtelSpanRecord[]): Promise<void> {
    const tasks: Promise<void>[] = [];

    if (this.ndjsonPath !== undefined) {
      const lines = batch.map((s) => JSON.stringify(s)).join('\n') + '\n';
      tasks.push(
        appendFile(this.ndjsonPath, lines, 'utf8').catch((err: unknown) => {
          this.reportError(err);
        }),
      );
    }

    if (this.endpoint !== undefined) {
      const payload = JSON.stringify(this.buildOtlpPayload(batch));
      tasks.push(
        Promise.resolve()
          .then(() =>
            this.fetchImpl(this.endpoint!, {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                ...this.headers,
              },
              body: payload,
              signal: AbortSignal.timeout(this.requestTimeoutMs),
            }),
          )
          .then(async (res) => {
            try {
              await res.body?.cancel();
            } catch {
              // ignore body cancel error
            }
            if (!res.ok) {
              this.reportError(new Error(`OTLP export returned HTTP ${res.status}`));
            }
          })
          .catch((err: unknown) => {
            this.reportError(err);
          }),
      );
    }

    await Promise.all(tasks);
  }

  private reportError(err: unknown): void {
    try {
      this.onExportError?.(err);
    } catch {
      // telemetry error handlers must never crash the proxy
    }
  }
}

function strAttr(key: string, value: string): OtlpKeyValue {
  return { key, value: { stringValue: value } };
}

function intAttr(key: string, value: number): OtlpKeyValue {
  return { key, value: { intValue: String(Math.trunc(value)) } };
}

function randomHex(byteLength: number): string {
  return randomBytes(byteLength).toString('hex');
}

function nowUnixNano(): bigint {
  return BigInt(Date.now()) * 1_000_000n;
}

function isValidTraceId(id: string | undefined): boolean {
  return typeof id === 'string' && /^[0-9a-f]{32}$/i.test(id) && id !== ZERO_TRACE_ID;
}

function isValidSpanId(id: string | undefined): boolean {
  return typeof id === 'string' && /^[0-9a-f]{16}$/i.test(id) && id !== ZERO_SPAN_ID;
}
