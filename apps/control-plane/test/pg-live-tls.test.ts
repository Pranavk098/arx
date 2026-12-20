/**
 * Live TLS Postgres integration suite (E6-27, issue #27): SCRAM-SHA-256-PLUS channel binding
 * against a real `ssl=on` Postgres 16, the maxRows cap on live results, and an end-to-end
 * evidence-delivery worker cycle (enqueue -> claim -> sign -> deliver -> receipt + audit chain)
 * on the live durable queue.
 *
 *   ARX_TEST_POSTGRES_TLS_URL=postgres://arx:arx@127.0.0.1:5433/arx_test?sslmode=verify-full
 *   ARX_TEST_POSTGRES_TLS_CA_FILE=/path/to/server.crt   PEM CA for verify-full (self-signed OK)
 *   ARX_TEST_POSTGRES_TLS_REQUIRED=1                    fails loudly when the URL is missing
 *
 * Without the URL (and without TLS_REQUIRED) the suite is skipped, so local runs stay green.
 * The suite forces channel_binding=require: it must prove PLUS, never accept a downgrade.
 * Every run uses a fresh random tenant id, so it can be repeated against the same database.
 */
import { createPublicKey, randomUUID, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import {
  DELIVERY_PAYLOAD_SIGNING_CONTEXT,
  DELIVERY_RECEIPT_SIGNING_CONTEXT,
  PgWirePool,
  PostgresControlPlaneStore,
  TenantKeyring,
  createEvidenceDeliveryWorker,
  createPgWireExecutor,
  createPostgresJobQueue,
  generateTenantSigningKeyPair,
  parsePostgresUrl,
  type DeliveryReceipt,
  type DurableJobQueue,
  type LookupFn,
  type PgWireConfig,
} from '../src/index.js';

const TLS_URL = process.env.ARX_TEST_POSTGRES_TLS_URL;
const CA_FILE = process.env.ARX_TEST_POSTGRES_TLS_CA_FILE;
const REQUIRED = process.env.ARX_TEST_POSTGRES_TLS_REQUIRED === '1';

if (REQUIRED && !TLS_URL) {
  describe('live TLS Postgres', () => {
    it('ARX_TEST_POSTGRES_TLS_URL must be set when ARX_TEST_POSTGRES_TLS_REQUIRED=1', () => {
      throw new Error('ARX_TEST_POSTGRES_TLS_REQUIRED=1 but ARX_TEST_POSTGRES_TLS_URL is not set: refusing to pass the live TLS Postgres gate silently');
    });
  });
}

const run = randomUUID().slice(0, 8);
const TENANT = `live-tls-${run}`;
const TARGET = 'https://siem.acme.example/ingest';
const publicLookup: LookupFn = async () => [{ address: '93.184.216.34', family: 4 }];

function fakeClock() {
  let ms = Date.parse('2026-12-14T10:11:12.345Z');
  return { now: () => new Date(ms), advance: (d: number) => void (ms += d) };
}

describe.skipIf(!TLS_URL)('live TLS Postgres 16: SCRAM-SHA-256-PLUS + delivery-worker cycle', () => {
  let config: PgWireConfig;
  let pool: PgWirePool;
  let store: PostgresControlPlaneStore;
  let queue: DurableJobQueue;
  const keyring = new TenantKeyring();
  const clock = fakeClock();
  let publicKeyPem = '';

  beforeAll(async () => {
    config = parsePostgresUrl(TLS_URL!, CA_FILE ? { caPem: readFileSync(CA_FILE, 'utf8') } : {});
    config.channelBinding = 'require';
    pool = createPgWireExecutor(config, { maxConnections: 4 });
    store = new PostgresControlPlaneStore(pool);
    await store.initSchema();
    queue = createPostgresJobQueue(pool, { now: clock.now, rng: () => 0.5 });
    await queue.initSchema();
    const keys = generateTenantSigningKeyPair();
    const tenant = await store.createTenant({ id: TENANT, name: 'TLS live tenant', signingPublicKeyPem: keys.publicKeyPem, policyPackId: 'owasp-agentic-soc2' });
    keyring.set(tenant.id, keys.privateKeyPem);
    publicKeyPem = tenant.signingPublicKeyPem;
  });

  afterAll(async () => {
    await pool?.close();
  });

  it('connects over TLS and authenticates with SCRAM-SHA-256-PLUS (channel_binding=require)', async () => {
    // channel_binding=require refuses any server that does not offer PLUS, so a successful query
    // proves the PLUS handshake; pg_stat_ssl proves the socket is really encrypted.
    const res = await pool.query<{ ssl: boolean; version: string; cipher: string }>('SELECT ssl, version, cipher FROM pg_stat_ssl WHERE pid = pg_backend_pid()');
    expect(res.rows[0]!.ssl).toBe(true);
    expect(res.rows[0]!.version).toMatch(/^TLSv1\.[23]$/);
    expect(res.rows[0]!.cipher).toBeTruthy();
  });

  it('enforces the maxRows cap against a live runaway result and accepts exactly the cap', async () => {
    const capped = new PgWirePool({ ...config, maxRows: 10 }, { maxConnections: 1 });
    await expect(capped.query('SELECT g FROM generate_series(1, 20) AS g')).rejects.toThrow(/maxRows cap of 10/);
    await capped.close();
    const exact = new PgWirePool({ ...config, maxRows: 10 }, { maxConnections: 1 });
    await expect(exact.query('SELECT g FROM generate_series(1, 10) AS g')).resolves.toMatchObject({ rowCount: 10 });
    await exact.close();
  });

  function deliveryWorker(responses: Array<Response | Error>) {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init! });
      const next = responses.shift();
      if (!next) throw new Error('no scripted response');
      if (next instanceof Error) throw next;
      return next;
    }) as unknown as typeof fetch;
    const worker = createEvidenceDeliveryWorker({
      queue,
      keyring,
      fetchImpl,
      lookup: publicLookup,
      now: clock.now,
      allowedHosts: (tid) => (tid === TENANT ? ['siem.acme.example'] : []),
      onAudit: async (tid, e) => {
        await store.appendAudit(tid, { actorId: 'delivery-worker', action: e.action, resource: e.resource, detail: e.detail, now: clock.now() });
      },
    });
    return { worker, calls };
  }

  const verifyReceipt = (r: DeliveryReceipt) => {
    const { signatureBase64, receiptSha256, ...unsigned } = r;
    const canonical = canonicalJson(unsigned);
    expect(sha256Hex(canonical)).toBe(receiptSha256);
    const key = createPublicKey(publicKeyPem);
    const sig = Buffer.from(signatureBase64, 'base64');
    expect(verify(null, Buffer.from(DELIVERY_RECEIPT_SIGNING_CONTEXT + receiptSha256, 'utf8'), key, sig)).toBe(true);
    expect(verify(null, Buffer.from(canonical), key, sig)).toBe(false); // never raw canonical JSON
  };

  it('end-to-end delivery cycle: enqueue -> claim -> signed POST -> SUCCEEDED + signed receipt + audit chain in live Postgres', async () => {
    const { worker, calls } = deliveryWorker([new Response('ok', { status: 202, headers: { 'x-request-id': `ext-${run}` } })]);
    const body = { z: 1, a: { y: [2, 1], b: 'x' } };
    const { job } = await queue.enqueue(TENANT, { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'siem', body }, idempotencyKey: `evt-${run}` });
    expect(await worker.processOnce()).toEqual({ claimed: 1, delivered: 1, retried: 0, dlq: 0, fenced: 0 });

    const canonical = canonicalJson(body);
    const { init } = calls[0]!;
    const headers = init.headers as Record<string, string>;
    expect(calls[0]!.url).toBe(TARGET);
    expect(init).toMatchObject({ method: 'POST', redirect: 'manual', body: canonical });
    expect(headers['X-ARX-Payload-SHA256']).toBe(sha256Hex(canonical));
    expect(headers['Idempotency-Key']).toBe(`evt-${run}`);
    expect(headers['X-ARX-Signature-Context']).toBe('arx.evidence-delivery.v1');
    const key = createPublicKey(publicKeyPem);
    expect(verify(null, Buffer.from(DELIVERY_PAYLOAD_SIGNING_CONTEXT + sha256Hex(canonical), 'utf8'), key, Buffer.from(headers['X-ARX-Signature']!, 'base64'))).toBe(true);

    expect(await queue.getJob(TENANT, job.id)).toMatchObject({ status: 'SUCCEEDED' });
    const [receipt] = await queue.listDeliveryReceipts(TENANT, { jobId: job.id });
    expect(receipt).toMatchObject({ status: 'DELIVERED', httpStatus: 202, externalId: `ext-${run}`, attempt: 1, payloadSha256: sha256Hex(canonical), sinkKind: 'siem' });
    verifyReceipt(receipt!);

    const audits = await store.listAudit(TENANT);
    expect(audits.some((a) => a.action === 'evidence.delivery.delivered' && (a.detail as Record<string, unknown>).receiptId === receipt!.id)).toBe(true);
    expect(await store.verifyTenantAuditChain(TENANT)).toMatchObject({ ok: true });
  });

  it('retry leg: 5xx/429/network failures back off and dead-letter, with every receipt persisted in live Postgres', async () => {
    const { worker } = deliveryWorker([new Response('', { status: 503 }), new Response('', { status: 429 }), new TypeError('fetch failed'), new Response('', { status: 408 })]);
    const { job } = await queue.enqueue(TENANT, { kind: 'evidence-delivery', payload: { targetUrl: TARGET, sinkKind: 'webhook', body: {} }, maxAttempts: 4 });
    const results = [];
    for (let i = 0; i < 4; i++) {
      results.push(await worker.processOnce());
      clock.advance(10 * 60_000);
    }
    expect(results.map((r) => [r.retried, r.dlq])).toEqual([[1, 0], [1, 0], [1, 0], [0, 1]]);
    expect(await queue.getJob(TENANT, job.id)).toMatchObject({ status: 'DLQ', attempt: 4, lastError: 'HTTP 408' });
    const receipts = await queue.listDeliveryReceipts(TENANT, { jobId: job.id });
    expect(receipts.map((r) => [r.attempt, r.status, r.httpStatus])).toEqual([[4, 'DLQ', 408], [3, 'FAILED', null], [2, 'FAILED', 429], [1, 'FAILED', 503]]);
    for (const r of receipts) verifyReceipt(r);
    expect(await store.verifyTenantAuditChain(TENANT)).toMatchObject({ ok: true });
  });
});
