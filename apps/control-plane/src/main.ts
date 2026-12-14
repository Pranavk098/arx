/**
 * Self-hosted entrypoint (`npm start`). Configuration comes from the environment:
 *
 *   ARX_CP_DB              SQLite file path (default ./control-plane.sqlite)
 *   ARX_CP_PORT / ARX_CP_HOST   listen address (default 8080 / 127.0.0.1)
 *   ARX_CP_SESSION_SECRET  HMAC key for session tokens (≥ 32 chars, required)
 *   ARX_CP_CONFIG          JSON file: { "trustedIdps": TrustedIdpConfig[],
 *                                       "tenantSigningKeys": { "<tenantId>": "<ed25519 pkcs8 PEM path>" } }
 *   ARX_CP_WORM_*          immutable evidence store (see worm-sink.ts; default ARX_CP_WORM_MODE=off)
 */
import { readFileSync } from 'node:fs';
import { TenantKeyring } from './approvals.js';
import type { TrustedIdpConfig } from './auth.js';
import { createEvidenceDeliveryWorker } from './delivery-worker.js';
import { createSqliteJobQueue } from './job-queue.js';
import { createControlPlaneServer } from './server.js';
import { ControlPlaneStore } from './store.js';
import { createControlPlaneWormAdapter, parseWormConfigFromEnv, type ControlPlaneWormAdapter } from './worm-sink.js';

interface FileConfig {
  trustedIdps?: TrustedIdpConfig[];
  tenantSigningKeys?: Record<string, string>;
  deliveryAllowedHosts?: Record<string, string[]>;
}

const env = process.env;
const secret = env.ARX_CP_SESSION_SECRET;
if (!secret || secret.length < 32) {
  console.error('ARX_CP_SESSION_SECRET must be set to at least 32 characters');
  process.exit(1);
}
const config: FileConfig = env.ARX_CP_CONFIG ? (JSON.parse(readFileSync(env.ARX_CP_CONFIG, 'utf8')) as FileConfig) : {};
const keyring = new TenantKeyring();
for (const [tenantId, keyPath] of Object.entries(config.tenantSigningKeys ?? {})) keyring.set(tenantId, readFileSync(keyPath, 'utf8'));

let worm: ControlPlaneWormAdapter;
try {
  worm = createControlPlaneWormAdapter(parseWormConfigFromEnv(env));
} catch (err) {
  console.error(`WORM configuration error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}

const store = new ControlPlaneStore(env.ARX_CP_DB ?? 'control-plane.sqlite');
const jobQueue = createSqliteJobQueue(store);
await jobQueue.initSchema();
const deliveryWorker = createEvidenceDeliveryWorker({
  queue: jobQueue,
  keyring,
  workerId: `cp-${process.pid}`,
  allowedHosts: (tenantId) => config.deliveryAllowedHosts?.[tenantId] ?? [],
  onAudit: (tenantId, event) => {
    store.appendAudit(tenantId, { actorId: `worker:cp-${process.pid}`, action: event.action, resource: event.resource, detail: event.detail });
  },
});
if (env.ARX_CP_DELIVERY_WORKER !== 'off') deliveryWorker.start(Number(env.ARX_CP_DELIVERY_POLL_MS ?? 2_000));

const cp = createControlPlaneServer({ store, keyring, sessionSecret: secret, trustedIdps: config.trustedIdps ?? [], worm, jobQueue });
const { url } = await cp.listen(Number(env.ARX_CP_PORT ?? 8080), env.ARX_CP_HOST ?? '127.0.0.1');
console.log(`ARX control plane listening on ${url} (WORM evidence: ${worm.mode})`);

const shutdown = (): void => {
  void cp
    .close()
    .then(() => deliveryWorker.stop(10_000))
    .finally(() => {
      store.close();
      process.exit(0);
    });
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
