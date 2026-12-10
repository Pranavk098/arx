import { describe, expect, it } from 'vitest';
import { EVIDENCE_DISCLAIMER, sha256Hex } from '@arx-sec/ir';
import { existsSync, mkdtempSync, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  DatadogLogsConnector,
  exportAuditorEvidenceJson,
  REDACTED,
  redactSecrets,
  SplunkHecConnector,
  WebhookEvidenceSink,
  type DeliveryReceipt,
  type EvidencePayload,
  type FetchLike,
  type FetchLikeResponse,
} from '../src/index.js';

function payload(overrides: Partial<EvidencePayload> = {}): EvidencePayload {
  return {
    idempotencyKey: 'run-123',
    tenantId: 'tenant-1',
    subjectIrId: 'a'.repeat(64),
    generatedAt: '2026-01-01T00:00:00.000Z',
    verdict: 'pass',
    exitCode: 0,
    evidenceDisclaimer: EVIDENCE_DISCLAIMER,
    ...overrides,
  };
}

function okResponse(status = 200): FetchLikeResponse {
  return { ok: status >= 200 && status < 300, status, headers: { get: () => null }, json: async () => ({}), text: async () => '' };
}

function bodyText(body: string | Uint8Array | undefined): string {
  return typeof body === 'string' ? body : Buffer.from(body ?? new Uint8Array()).toString('utf8');
}

interface ConnectorCase {
  name: string;
  make: (fetchImpl: FetchLike, deadLetterDir: string) => { deliver: (p: EvidencePayload) => Promise<DeliveryReceipt> };
  marker: string;
}

const cases: ConnectorCase[] = [
  {
    name: 'splunk-hec',
    make: (f, dl) => new SplunkHecConnector({ host: 'splunk.example.com:8088', token: 'hec-token', fetchImpl: f, deadLetterDir: dl }),
    marker: 'arx:control-evidence',
  },
  {
    name: 'datadog-logs',
    make: (f, dl) => new DatadogLogsConnector({ apiKey: 'dd-key', fetchImpl: f, deadLetterDir: dl }),
    marker: '"ddsource":"arx"',
  },
  {
    name: 'webhook',
    make: (f, dl) => new WebhookEvidenceSink({ url: 'https://auditor.example/webhook', fetchImpl: f, deadLetterDir: dl }),
    marker: 'arx.auditor-evidence/v1',
  },
];

describe('redactSecrets', () => {
  it('scrubs secret values and secret-keyed fields recursively', () => {
    const input = {
      safe: 'keep me',
      nested: { apiToken: 'abc123', deep: { secret: 's3cr3t' } },
      creds: [
        { authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.abc.def' },
        { key: 'sk-1234567890abcdef' },
        { github: 'ghp_ABCDEF1234567890' },
        { aws: 'AKIAIOSFODNN7EXAMPLE' },
        { pem: '-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----' },
      ],
    };
    const out = redactSecrets(input) as Record<string, unknown>;
    expect(out.safe).toBe('keep me');
    expect((out.nested as Record<string, unknown>).apiToken).toBe(REDACTED);
    expect(((out.nested as Record<string, unknown>).deep as Record<string, unknown>).secret).toBe(REDACTED);
    const creds = out.creds as Record<string, unknown>[];
    expect(creds[0]!.authorization).toBe(REDACTED);
    expect(creds[1]!.key).toBe(REDACTED);
    expect(creds[2]!.github).toBe(REDACTED);
    expect(creds[3]!.aws).toBe(REDACTED);
    expect(creds[4]!.pem).toBe(REDACTED);
  });
});

describe.each(cases)('$name connector', ({ make, marker }) => {
  it('sends Idempotency-Key, maps to its format, and redacts secrets before HTTP', async () => {
    const dl = mkdtempSync(path.join(os.tmpdir(), 'arx-dl-'));
    let captured: { headers?: Record<string, string>; body?: string | Uint8Array } = {};
    const fetchImpl: FetchLike = async (_url, init) => {
      captured = { headers: init?.headers, body: init?.body };
      return okResponse(200);
    };
    const connector = make(fetchImpl, dl);
    const p = payload({
      auditSummary: {
        notes: 'token sk-abcdef1234567890 and Bearer abc.def.ghi',
        password: 'hunter2',
        pem: '-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----',
      },
    });

    const receipt = await connector.deliver(p);
    expect(receipt.status).toBe('delivered');

    expect(captured.headers!['Idempotency-Key']).toBe(p.idempotencyKey);
    const text = bodyText(captured.body);
    expect(text).toContain(marker);
    expect(text).not.toContain('sk-');
    expect(text).not.toContain('Bearer ');
    expect(text).not.toContain('BEGIN PRIVATE KEY');
    expect(text).not.toContain('hunter2');
    expect(text).toContain(REDACTED);
  });
});

describe('exportAuditorEvidenceJson', () => {
  it('writes a redacted canonical JSON file whose digest matches the bytes on disk', () => {
    const out = mkdtempSync(path.join(os.tmpdir(), 'arx-evidence-'));
    const p = payload({ auditSummary: { password: 'hunter2', note: 'token sk-abcdef1234567890' } });
    const receipt = exportAuditorEvidenceJson(p, out);
    expect(receipt.redacted).toBe(true);
    expect(receipt.path).toContain(`${p.subjectIrId}-${p.idempotencyKey}.evidence.json`);

    const onDisk = readFileSync(receipt.path, 'utf8');
    expect(onDisk).not.toContain('hunter2');
    expect(onDisk).not.toContain('sk-abcdef');
    expect(onDisk).toContain(REDACTED);
    expect(onDisk).toContain(EVIDENCE_DISCLAIMER);
    expect(receipt.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(receipt.sha256).toBe(sha256Hex(onDisk));
  });
});

describe('WebhookEvidenceSink', () => {
  it('rejects a non-HTTPS endpoint', () => {
    expect(() => new WebhookEvidenceSink({ url: 'http://auditor.example/webhook' })).toThrow(/HTTPS/);
  });
});

describe('retry and dead-letter', () => {
  it('retries on HTTP 503 and delivers on the next attempt', async () => {
    let calls = 0;
    const fetchImpl: FetchLike = async () => {
      calls += 1;
      if (calls === 1) return { ok: false, status: 503, headers: { get: () => null }, json: async () => ({}), text: async () => '' };
      return okResponse(200);
    };
    const connector = new SplunkHecConnector({ host: 'h:8088', token: 't', fetchImpl, backoff: async () => {} });
    const receipt = await connector.deliver(payload());
    expect(receipt.status).toBe('delivered');
    expect(receipt.attempts).toBe(2);
    expect(calls).toBe(2);
  });

  it('retries on HTTP 429 as well', async () => {
    let calls = 0;
    const fetchImpl: FetchLike = async () => {
      calls += 1;
      return calls === 1 ? { ok: false, status: 429, headers: { get: () => null }, json: async () => ({}), text: async () => '' } : okResponse(200);
    };
    const connector = new DatadogLogsConnector({ apiKey: 'k', fetchImpl, backoff: async () => {} });
    const receipt = await connector.deliver(payload());
    expect(receipt.status).toBe('delivered');
    expect(receipt.attempts).toBe(2);
  });

  it('writes a redacted dead-letter file after persistent 500 (no silent drop)', async () => {
    const dl = mkdtempSync(path.join(os.tmpdir(), 'arx-dl-'));
    let calls = 0;
    const fetchImpl: FetchLike = async () => {
      calls += 1;
      return { ok: false, status: 500, headers: { get: () => null }, json: async () => ({}), text: async () => '' };
    };
    const connector = new DatadogLogsConnector({ apiKey: 'k', fetchImpl, backoff: async () => {}, maxAttempts: 3, deadLetterDir: dl });
    const p = payload({ auditSummary: { apiToken: 'sk-deadbeef' } });

    const receipt = await connector.deliver(p);
    expect(receipt.status).toBe('dead-letter');
    expect(receipt.attempts).toBe(3);
    expect(calls).toBe(3);
    expect(receipt.deadLetterPath).toBeTruthy();
    expect(existsSync(receipt.deadLetterPath!)).toBe(true);

    const onDisk = readFileSync(receipt.deadLetterPath!, 'utf8');
    expect(onDisk).not.toContain('sk-deadbeef');
    expect(onDisk).toContain(REDACTED);
    expect(onDisk).toContain(p.idempotencyKey);
  });
});
