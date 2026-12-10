/**
 * Idempotent, retryable GRC & SIEM evidence exporters (Sprint E2, W11b): a
 * deterministic, vendor-neutral auditor JSON exporter (for manual or webhook upload
 * to any auditor — Vanta, Drata, ServiceNow GRC, or a Big-4 firm), a caller-controlled
 * HTTPS webhook sink, and verified Splunk HEC and Datadog Logs connectors. Delivery is
 * at-least-once with an Idempotency-Key, secret redaction before any outbound HTTP,
 * exponential backoff on 429/5xx, and a mandatory local dead-letter file on exhausted
 * retries so evidence is never silently dropped.
 */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { canonicalJson, EVIDENCE_DISCLAIMER, sha256Hex } from '@arx-sec/ir';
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
// Vendor-neutral auditor JSON export (manual or webhook upload)
// ---------------------------------------------------------------------------

/** Canonical, vendor-neutral auditor evidence document shared by the file and webhook paths. */
function auditorEvidenceDocument(payload: EvidencePayload): Record<string, unknown> {
  return {
    schema: 'arx.auditor-evidence/v1',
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
  };
}

/**
 * Scrub secrets and write a deterministic canonical auditor evidence file named
 * `<subjectIrId>-<idempotencyKey>.evidence.json` under `outDir`. The returned digest is
 * the SHA-256 of the exact bytes written, so a manual auditor upload is reproducible.
 */
export function exportAuditorEvidenceJson(payload: EvidencePayload, outDir: string): { path: string; sha256: string; redacted: true } {
  const json = canonicalJson(redactSecrets(auditorEvidenceDocument(payload)));
  const file = `${sanitize(payload.subjectIrId)}-${sanitize(payload.idempotencyKey)}.evidence.json`;
  mkdirSync(outDir, { recursive: true });
  const filePath = path.join(outDir, file);
  writeFileSync(filePath, json, 'utf8');
  return { path: filePath, sha256: sha256Hex(json), redacted: true };
}

export interface WebhookEvidenceSinkOptions extends DeliveryOptions {
  /** Caller-supplied HTTPS endpoint. Never derived from a vendor name. */
  url: string;
  /** Extra headers (e.g. Authorization). Values are caller-managed. */
  headers?: Record<string, string>;
}

/** Customer-controlled webhook sink: explicit HTTPS URL, secret-redacted, idempotent retries + dead-letter. */
export class WebhookEvidenceSink {
  constructor(private readonly opts: WebhookEvidenceSinkOptions) {
    if (!/^https:\/\//i.test(opts.url)) throw new Error('webhook URL must be HTTPS');
  }
  deliver(payload: EvidencePayload): Promise<DeliveryReceipt> {
    return deliverEvidence('webhook', this.opts.url, this.opts.headers ?? {}, auditorEvidenceDocument(payload), payload, this.opts);
  }
}

// ---------------------------------------------------------------------------
// Verified open intake connectors
// ---------------------------------------------------------------------------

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
