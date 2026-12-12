/**
 * Background fleet drift scheduler for MCP servers.
 *
 * Periodically (and on demand via `runOnce()`) re-fetches each registered MCP server's live
 * `tools/list` snapshot and compares it against its TOFU pin lock via `@arx-sec/mcp-ingest`.
 * Detected drift is recorded as a structured `DriftAlert`, persisted to the store, written to
 * an optional WORM sink callback, and the server's verdict is flipped to `FAIL_L1`.
 */
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import { ingestMcpServer, verifyMcpPinLock, type McpDriftEvent, type McpPinLock, type McpToolDefinition } from '@arx-sec/mcp-ingest';
import type { CapabilityRecord, ControlPlaneStore, DriftSeverity } from './store.js';

/** A registered MCP server handed to the snapshot fetcher. */
export interface DriftSchedulerServer {
  id: string;
  tenantId: string;
  slug: string;
  environment: string;
  pinLock: McpPinLock;
}

/** Live `tools/list` snapshot fetched from a server. */
export interface ToolsListSnapshot {
  tools: McpToolDefinition[];
}

export interface DriftAlertChange {
  kind: McpDriftEvent['kind'];
  toolName?: string;
  message: string;
}

export interface DriftAlert {
  tenantId: string;
  serverId: string;
  severity: DriftSeverity;
  changes: DriftAlertChange[];
  detectedAt: string;
  snapshotSha256: string;
}

export interface FleetDriftSchedulerOptions {
  store: ControlPlaneStore;
  tenantId: string;
  /** Injected fetcher — zero ambient network in tests. */
  snapshotFetcher: (server: DriftSchedulerServer) => Promise<ToolsListSnapshot>;
  /** Optional WORM / evidence sink invoked once per detected alert. */
  onAlert?: (alert: DriftAlert) => Promise<void> | void;
  now?: () => Date;
}

const SEVERITY_RANK: Record<DriftSeverity, number> = { critical: 2, high: 1, medium: 0 };

export class FleetDriftScheduler {
  private readonly store: ControlPlaneStore;
  private readonly tenantId: string;
  private readonly snapshotFetcher: (server: DriftSchedulerServer) => Promise<ToolsListSnapshot>;
  private readonly onAlert?: (alert: DriftAlert) => Promise<void> | void;
  private readonly now: () => Date;
  private timer: NodeJS.Timeout | undefined;

  constructor(opts: FleetDriftSchedulerOptions) {
    this.store = opts.store;
    this.tenantId = opts.tenantId;
    this.snapshotFetcher = opts.snapshotFetcher;
    this.onAlert = opts.onAlert;
    this.now = opts.now ?? (() => new Date());
  }

  /** Sweeps every registered MCP server in the tenant now; returns the alerts recorded. */
  async runOnce(): Promise<DriftAlert[]> {
    const alerts: DriftAlert[] = [];
    const servers = this.store.listCapabilities(this.tenantId).filter((c) => c.kind === 'mcp-server' && c.pinLock !== null);
    for (const cap of servers) {
      const server: DriftSchedulerServer = { id: cap.id, tenantId: cap.tenantId, slug: cap.slug, environment: cap.environment, pinLock: cap.pinLock! };
      const snapshot = await this.snapshotFetcher(server);
      const driftEvents = this.compare(cap.pinLock!, server.slug, snapshot);
      if (driftEvents.length === 0) continue;

      const severity = driftEvents.reduce<DriftSeverity>((worst, e) => (SEVERITY_RANK[e.severity] > SEVERITY_RANK[worst] ? e.severity : worst), 'medium');
      const alert: DriftAlert = {
        tenantId: this.tenantId,
        serverId: cap.id,
        severity,
        changes: driftEvents.map((e) => ({ kind: e.kind, ...(e.toolName !== undefined ? { toolName: e.toolName } : {}), message: e.message })),
        detectedAt: this.now().toISOString(),
        snapshotSha256: sha256Hex(canonicalJson(snapshot.tools)),
      };
      this.persist(alert, cap);
      await this.onAlert?.(alert);
      alerts.push(alert);
    }
    return alerts;
  }

  /** Periodic sweep; the timer is `unref()`'d so it never leaks a handle in Node/Vitest. */
  start(intervalMs: number): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.runOnce().catch(() => undefined);
    }, intervalMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }

  /** Compares a fetched snapshot against the server's pinned lock; returns the drift events. */
  private compare(lock: McpPinLock, slug: string, snapshot: ToolsListSnapshot): McpDriftEvent[] {
    const pinned = lock.servers[slug];
    if (!pinned) return [];
    const scopedLock: McpPinLock = { ...lock, servers: { [slug]: pinned } };
    const currentIr = ingestMcpServer({ slug, transport: pinned.transport, serverSource: pinned.serverSource, tools: snapshot.tools });
    return verifyMcpPinLock([currentIr], scopedLock).driftEvents;
  }

  /** Records the alert, flips the server verdict and appends a hash-chained audit entry. */
  private persist(alert: DriftAlert, cap: CapabilityRecord): void {
    const now = this.now();
    this.store.transaction(() => {
      this.store.insertDriftEvent(this.tenantId, {
        capabilitySlug: cap.slug,
        kind: 'mcp-tools-drift',
        severity: alert.severity,
        detail: alert.changes.map((c) => c.message).join('; '),
        detectedAt: alert.detectedAt,
      });
      this.store.upsertCapability(this.tenantId, {
        ir: cap.ir,
        owner: cap.owner,
        environment: cap.environment,
        policyPackId: cap.policyPackId,
        verdict: 'FAIL_L1',
        pinLock: cap.pinLock,
        now,
      });
      this.store.appendAudit(this.tenantId, { actorId: 'system:fleet-drift', action: 'drift.alert', resource: `mcp/${cap.slug}`, detail: alert, now });
    });
  }
}
