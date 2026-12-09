/**
 * Idempotent, retryable GRC & SIEM evidence exporters (Sprint E2, W11b): Vanta,
 * Drata, ServiceNow GRC, Splunk HEC, and Datadog Logs. Delivery is at-least-once
 * with an Idempotency-Key, secret redaction before any outbound HTTP, exponential
 * backoff on 429/5xx, and a mandatory local dead-letter file on exhausted retries
 * so evidence is never silently dropped.
 */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { EVIDENCE_DISCLAIMER } from '@arx-sec/ir';
import { defaultFetch, type FetchLike } from './fetch.js';

export interface EvidencePayload {
  idempotencyKey: string;
  tenantId: string;
  subjectIrId: string;
  generatedAt: string;
  verdict: string;
  exitCode: number;
  scorecard?: unknown;
  oscal?: unknown;
  bundle?: unknown;
  auditSummary?: unknown;
  evidenceDisclaimer: typeof EVIDENCE_DISCLAIMER;
}

export const REDACTED = '[REDACTED]';

/** Keys whose values are scrubbed wholesale, regardless of content. */
const SECRET_KEY_RE = /(?:password|token|secret)/i;
/** Secret value patterns: API keys, GitHub/OpenAI tokens, AWS access keys, Bearer tokens, PEM blocks. */
const SECRET_VALUE_RE =
  /(?:sk-[A-Za-z0-9_-]+|ghp_[A-Za-z0-9]+|gho_[A-Za-z0-9]+|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._~+/=-]+|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)/g;

/** Recursively scrubs secret values and secret-keyed fields. Call before any outbound HTTP. */
export function redactSecrets(value: unknown): unknown {
  if (typeof value === 'string') return value.replace(SECRET_VALUE_RE, REDACTED);
  if (Array.isArray(value)) return value.map(redactSecrets);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = SECRET_KEY_RE.test(k) ? REDACTED : redactSecrets(v);
    }
    return out;
  }
  return value;
}

export interface DeliveryReceipt {
  connector: string;
  status: 'delivered' | 'dead-letter';
  httpStatus: number;
  attempts: number;
  idempotencyKey: string;
  deliveredAt: string;
  deadLetterPath?: string;
}

export interface DeliveryOptions {
  fetchImpl?: FetchLike;
  maxAttempts?: number;
  /** Injectable delay for deterministic tests; defaults to exponential backoff. */
  backoff?: (attempt: number) => Promise<void>;
  deadLetterDir?: string;
}

function defaultBackoff(attempt: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, Math.min(2 ** attempt * 100, 2000)));
}

function isRetryable(status: number): boolean {
  return status === 429 || status >= 500;
}

function sanitize(s: string): string {
  return s.replace(/[^A-Za-z0-9._-]/g, '_');
}

async function deliverEvidence(
  connector: string,
  url: string,
  headers: Record<string, string>,
  body: unknown,
  payload: EvidencePayload,
  opts: DeliveryOptions,
): Promise<DeliveryReceipt> {
  const fetchImpl = opts.fetchImpl ?? defaultFetch;
  const maxAttempts = opts.maxAttempts ?? 3;
  const backoff = opts.backoff ?? defaultBackoff;
  const safeBody = redactSecrets(body);
  let lastStatus = 0;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let res;
    try {
      res = await fetchImpl(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': payload.idempotencyKey, ...headers },
        body: JSON.stringify(safeBody),
      });
    } catch {
      lastStatus = 0;
      if (attempt < maxAttempts) {
        await backoff(attempt);
        continue;
      }
      break;
    }
    lastStatus = res.status;
    if (res.ok) {
      return {
        connector,
        status: 'delivered',
        httpStatus: res.status,
        attempts: attempt,
        idempotencyKey: payload.idempotencyKey,
        deliveredAt: new Date().toISOString(),
      };
    }
    if (isRetryable(res.status) && attempt < maxAttempts) {
      await backoff(attempt);
      continue;
    }
    break;
  }

  const deadLetterPath = writeDeadLetter(connector, payload, safeBody, opts.deadLetterDir);
  return {
    connector,
    status: 'dead-letter',
    httpStatus: lastStatus,
    attempts: maxAttempts,
    idempotencyKey: payload.idempotencyKey,
    deliveredAt: new Date().toISOString(),
    deadLetterPath,
  };
}

function writeDeadLetter(connector: string, payload: EvidencePayload, safeBody: unknown, dir?: string): string {
  const deadLetterDir = dir ?? path.join(process.cwd(), '.arx-dead-letter');
  mkdirSync(deadLetterDir, { recursive: true });
  const file = path.join(deadLetterDir, `${connector}-${sanitize(payload.idempotencyKey)}-${Date.now()}.json`);
  writeFileSync(
    file,
    JSON.stringify(
      {
        connector,
        idempotencyKey: payload.idempotencyKey,
        tenantId: payload.tenantId,
        generatedAt: payload.generatedAt,
        payload: safeBody,
        failedAt: new Date().toISOString(),
      },
      null,
      2,
    ),
    'utf8',
  );
  return file;
}

// ---------------------------------------------------------------------------
// Payload mappers
// ---------------------------------------------------------------------------

export function mapToVantaEvidence(payload: EvidencePayload): Record<string, unknown> {
  return {
    idempotencyKey: payload.idempotencyKey,
    tenantId: payload.tenantId,
    evidenceType: 'arx_control_evidence',
    title: `ARX control evidence for ${payload.subjectIrId}`,
    description: `Automated evidence for subject IR ${payload.subjectIrId} (verdict ${payload.verdict}, exit ${payload.exitCode}).`,
    generatedAt: payload.generatedAt,
    result: {
      verdict: payload.verdict,
      exitCode: payload.exitCode,
      scorecard: payload.scorecard ?? null,
      oscal: payload.oscal ?? null,
      bundle: payload.bundle ?? null,
      auditSummary: payload.auditSummary ?? null,
    },
    evidenceDisclaimer: payload.evidenceDisclaimer,
  };
}

export function mapToDrataEvidence(payload: EvidencePayload): Record<string, unknown> {
  return {
    idempotencyKey: payload.idempotencyKey,
    tenantId: payload.tenantId,
    evidenceType: 'arx_custom_evidence',
    name: `ARX evidence ${payload.subjectIrId}`,
    observedAt: payload.generatedAt,
    outcome: payload.verdict,
    attributes: {
      subjectIrId: payload.subjectIrId,
      exitCode: payload.exitCode,
      scorecard: payload.scorecard ?? null,
      oscal: payload.oscal ?? null,
      bundle: payload.bundle ?? null,
      auditSummary: payload.auditSummary ?? null,
    },
    evidenceDisclaimer: payload.evidenceDisclaimer,
  };
}

export function mapToServiceNowIndicatorResult(payload: EvidencePayload): Record<string, unknown> {
  return {
    idempotencyKey: payload.idempotencyKey,
    tenantId: payload.tenantId,
    resultType: 'arx_indicator_result',
    indicator: payload.subjectIrId,
    observed_at: payload.generatedAt,
    result: payload.verdict,
    details: {
      exitCode: payload.exitCode,
      scorecard: payload.scorecard ?? null,
      oscal: payload.oscal ?? null,
      bundle: payload.bundle ?? null,
      auditSummary: payload.auditSummary ?? null,
    },
    evidenceDisclaimer: payload.evidenceDisclaimer,
  };
}

export function mapToSplunkEvent(payload: EvidencePayload): Record<string, unknown> {
  return {
    time: Math.floor(Date.parse(payload.generatedAt) / 1000),
    source: 'arx',
    sourcetype: 'arx:control-evidence',
    host: 'arx',
    event: {
      idempotencyKey: payload.idempotencyKey,
      tenantId: payload.tenantId,
      subjectIrId: payload.subjectIrId,
      generatedAt: payload.generatedAt,
      verdict: payload.verdict,
      exitCode: payload.exitCode,
      scorecard: payload.scorecard ?? null,
      oscal: payload.oscal ?? null,
      bundle: payload.bundle ?? null,
      auditSummary: payload.auditSummary ?? null,
      evidenceDisclaimer: payload.evidenceDisclaimer,
    },
  };
}

export function mapToDatadogLog(payload: EvidencePayload): Record<string, unknown> {
  return {
    ddsource: 'arx',
    service: 'arx-control-evidence',
    ddtags: `tenant:${payload.tenantId}`,
    status: payload.verdict === 'fail' ? 'error' : 'info',
    message: `ARX control evidence for ${payload.subjectIrId}`,
    attributes: {
      idempotencyKey: payload.idempotencyKey,
      tenantId: payload.tenantId,
      subjectIrId: payload.subjectIrId,
      generatedAt: payload.generatedAt,
      verdict: payload.verdict,
      exitCode: payload.exitCode,
      scorecard: payload.scorecard ?? null,
      oscal: payload.oscal ?? null,
      bundle: payload.bundle ?? null,
      auditSummary: payload.auditSummary ?? null,
      evidenceDisclaimer: payload.evidenceDisclaimer,
    },
  };
}

// ---------------------------------------------------------------------------
// Connectors
// ---------------------------------------------------------------------------

export interface VantaConnectorOptions extends DeliveryOptions {
  accessToken: string;
  apiBaseUrl?: string;
}

export class VantaConnector {
  constructor(private readonly opts: VantaConnectorOptions) {}
  deliver(payload: EvidencePayload): Promise<DeliveryReceipt> {
    return deliverEvidence(
      'vanta',
      `${this.opts.apiBaseUrl ?? 'https://api.vanta.com'}/v1/evidence`,
      { Authorization: `Bearer ${this.opts.accessToken}` },
      mapToVantaEvidence(payload),
      payload,
      this.opts,
    );
  }
}

export interface DrataConnectorOptions extends DeliveryOptions {
  accessToken: string;
  apiBaseUrl?: string;
}

export class DrataConnector {
  constructor(private readonly opts: DrataConnectorOptions) {}
  deliver(payload: EvidencePayload): Promise<DeliveryReceipt> {
    return deliverEvidence(
      'drata',
      `${this.opts.apiBaseUrl ?? 'https://public-api.drata.com'}/public/v1/evidence`,
      { Authorization: `Bearer ${this.opts.accessToken}` },
      mapToDrataEvidence(payload),
      payload,
      this.opts,
    );
  }
}

export interface ServiceNowGrcConnectorOptions extends DeliveryOptions {
  /** ServiceNow instance, e.g. "dev123456". */
  instance: string;
  username: string;
  password: string;
}

export class ServiceNowGrcConnector {
  constructor(private readonly opts: ServiceNowGrcConnectorOptions) {}
  deliver(payload: EvidencePayload): Promise<DeliveryReceipt> {
    const basic = Buffer.from(`${this.opts.username}:${this.opts.password}`).toString('base64');
    return deliverEvidence(
      'servicenow-grc',
      `https://${this.opts.instance}.service-now.com/api/now/table/u_arx_indicator_result`,
      { Authorization: `Basic ${basic}`, Accept: 'application/json' },
      mapToServiceNowIndicatorResult(payload),
      payload,
      this.opts,
    );
  }
}

export interface SplunkHecConnectorOptions extends DeliveryOptions {
  /** HEC host, e.g. "splunk.example.com:8088". */
  host: string;
  token: string;
}

export class SplunkHecConnector {
  constructor(private readonly opts: SplunkHecConnectorOptions) {}
  deliver(payload: EvidencePayload): Promise<DeliveryReceipt> {
    return deliverEvidence(
      'splunk-hec',
      `https://${this.opts.host}/services/collector/event`,
      { Authorization: `Splunk ${this.opts.token}` },
      mapToSplunkEvent(payload),
      payload,
      this.opts,
    );
  }
}

export interface DatadogLogsConnectorOptions extends DeliveryOptions {
  apiKey: string;
  site?: string;
}

export class DatadogLogsConnector {
  constructor(private readonly opts: DatadogLogsConnectorOptions) {}
  deliver(payload: EvidencePayload): Promise<DeliveryReceipt> {
    return deliverEvidence(
      'datadog-logs',
      `https://http-intake.logs.${this.opts.site ?? 'datadoghq.com'}/api/v2/logs`,
      { 'DD-API-KEY': this.opts.apiKey },
      mapToDatadogLog(payload),
      payload,
      this.opts,
    );
  }
}
