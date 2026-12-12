/**
 * Store selection for the control plane: single-writer SQLite by default, tenant-isolated
 * Postgres HA when `ARX_CP_DB_BACKEND=postgres`. Fail-closed on any unrecognized backend.
 */
import { PostgresControlPlaneStore, type PgQueryExecutor } from './pg-store.js';
import { ControlPlaneStore } from './store.js';

export type DatabaseBackend = 'sqlite' | 'postgres';

export interface ControlPlaneStoreConfig {
  backend?: DatabaseBackend;
  sqlitePath?: string;
  postgresUrl?: string;
  pgExecutor?: PgQueryExecutor;
}

export type ControlPlaneStoreHandle =
  | { backend: 'sqlite'; store: ControlPlaneStore }
  | { backend: 'postgres'; store: PostgresControlPlaneStore };

/**
 * Reads `ARX_CP_DB_BACKEND` (default `sqlite`), `ARX_CP_DB` and `ARX_CP_POSTGRES_URL`.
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
  if (raw === 'postgres') {
    const url = env.ARX_CP_POSTGRES_URL;
    if (!url || !/^postgres(ql)?:\/\//.test(url)) {
      throw new Error('ARX_CP_POSTGRES_URL (postgres:// or postgresql://) is required when ARX_CP_DB_BACKEND=postgres');
    }
  }
  return config;
}

type PgPoolLike = {
  query<Row = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<{ rows: Row[]; rowCount?: number | null }>;
  end(): Promise<void>;
};

export async function createControlPlaneStore(config: ControlPlaneStoreConfig): Promise<ControlPlaneStoreHandle> {
  const backend = config.backend ?? 'sqlite';
  if (backend === 'sqlite') {
    return { backend: 'sqlite', store: new ControlPlaneStore(config.sqlitePath ?? ':memory:') };
  }

  let executor = config.pgExecutor;
  if (!executor) {
    // Dynamic import keeps `pg` out of the air-gapped SQLite install's dependency graph.
    const specifier: string = 'pg';
    let mod: unknown;
    try {
      mod = await import(specifier);
    } catch {
      throw new Error('postgres backend selected but the "pg" driver is not installed (air-gapped installs must pass config.pgExecutor)');
    }
    const Pool = (mod as { Pool?: new (opts: { connectionString: string }) => PgPoolLike }).Pool;
    if (typeof Pool !== 'function') throw new Error('postgres backend selected but the "pg" module has no Pool export');
    const pool = new Pool({ connectionString: config.postgresUrl! });
    executor = { query: (sql, params) => pool.query(sql, params), close: () => pool.end() };
  }

  const store = new PostgresControlPlaneStore(executor);
  await store.initSchema();
  return { backend: 'postgres', store };
}
