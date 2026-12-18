/**
 * Store selection for the control plane: single-writer SQLite by default, tenant-isolated
 * Postgres HA when `ARX_CP_DB_BACKEND=postgres`. Fail-closed on any unrecognized backend.
 */
import { PostgresControlPlaneStore, type PgQueryExecutor } from './pg-store.js';
import { createPgWireExecutor, parsePostgresUrl } from './pg-wire.js';
import { ControlPlaneStore } from './store.js';
import { createPostgresJobQueue, createSqliteJobQueue, type DurableJobQueue, type JobQueueOptions } from './job-queue.js';

export type DatabaseBackend = 'sqlite' | 'postgres';

export interface ControlPlaneStoreConfig {
  backend?: DatabaseBackend;
  sqlitePath?: string;
  postgresUrl?: string;
  /** PEM CA bundle for `verify-ca` / `verify-full` (`ARX_CP_PG_CA_PEM`); wins over `sslrootcert`. */
  postgresCaPem?: string;
  pgExecutor?: PgQueryExecutor;
}

export type ControlPlaneStoreHandle =
  | { backend: 'sqlite'; store: ControlPlaneStore }
  | { backend: 'postgres'; store: PostgresControlPlaneStore; executor: PgQueryExecutor };

/**
 * Reads `ARX_CP_DB_BACKEND` (default `sqlite`), `ARX_CP_DB`, `ARX_CP_POSTGRES_URL` and
 * `ARX_CP_PG_CA_PEM` (PEM CA bundle for TLS verification of the Postgres server).
 * Throws on any backend other than `sqlite`/`postgres`, and requires a `postgres://` or
 * `postgresql://` URL when the backend is `postgres`.
 */
export function resolveStoreConfigFromEnv(env: NodeJS.ProcessEnv): ControlPlaneStoreConfig {
  const raw = env.ARX_CP_DB_BACKEND ?? 'sqlite';
  if (raw !== 'sqlite' && raw !== 'postgres') {
    throw new Error(`ARX_CP_DB_BACKEND must be "sqlite" or "postgres", got "${raw}"`);
  }
  const config: ControlPlaneStoreConfig = {
    backend: raw,
    sqlitePath: env.ARX_CP_DB,
    postgresUrl: env.ARX_CP_POSTGRES_URL,
  };
  if (env.ARX_CP_PG_CA_PEM) config.postgresCaPem = env.ARX_CP_PG_CA_PEM;
  if (raw === 'postgres') {
    const url = env.ARX_CP_POSTGRES_URL;
    if (!url || !/^postgres(ql)?:\/\//.test(url)) {
      throw new Error('ARX_CP_POSTGRES_URL (postgres:// or postgresql://) is required when ARX_CP_DB_BACKEND=postgres');
    }
  }
  return config;
}

export async function createControlPlaneStore(config: ControlPlaneStoreConfig): Promise<ControlPlaneStoreHandle> {
  const backend = config.backend ?? 'sqlite';
  if (backend === 'sqlite') {
    return { backend: 'sqlite', store: new ControlPlaneStore(config.sqlitePath ?? ':memory:') };
  }

  // Zero-dependency wire-protocol pool unless the caller injects its own executor.
  const executor =
    config.pgExecutor ??
    createPgWireExecutor(parsePostgresUrl(config.postgresUrl ?? '', config.postgresCaPem ? { caPem: config.postgresCaPem } : {}));

  const store = new PostgresControlPlaneStore(executor);
  try {
    await store.initSchema();
  } catch (err) {
    if (!config.pgExecutor) await executor.close?.().catch(() => undefined);
    throw err;
  }
  return { backend: 'postgres', store, executor };
}

/**
 * Reads the environment (via `resolveStoreConfigFromEnv`) and builds the matching store handle.
 * `ARX_CP_DB_BACKEND=postgres` opens a Postgres pool; otherwise SQLite. `defaultSqlitePath`
 * fills an unset `ARX_CP_DB` for the SQLite backend (still `:memory:` when omitted).
 */
export async function createControlPlaneStoreFromEnv(env: NodeJS.ProcessEnv = process.env, defaultSqlitePath?: string): Promise<ControlPlaneStoreHandle> {
  const config = resolveStoreConfigFromEnv(env);
  if (config.backend === 'sqlite' && config.sqlitePath === undefined) config.sqlitePath = defaultSqlitePath;
  return createControlPlaneStore(config);
}

/**
 * Selects the durable job queue that matches a store handle: the HA Postgres queue when the
 * handle is Postgres, otherwise the SQLite queue sharing the store's connection.
 */
export function createJobQueueForHandle(handle: ControlPlaneStoreHandle, opts: JobQueueOptions = {}): DurableJobQueue {
  return handle.backend === 'postgres' ? createPostgresJobQueue(handle.executor, opts) : createSqliteJobQueue(handle.store, opts);
}
