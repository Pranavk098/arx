/**
 * Continuous fleet drift & MCP rug-pull monitor.
 *
 * Compares every capability registered in one tenant against freshly observed
 * `CapabilityIR` snapshots:
 *   - skills/tools/plugins: content-addressed IR id drift (any byte change in the bundle);
 *   - MCP servers with a TOFU pin lock: typed `tools/list` drift via `verifyMcpPinLock()`
 *     (description/schema/annotation changes, added/removed tools, transport/source swaps);
 *   - registered capabilities missing from the snapshot set.
 *
 * Detected drift is persisted as `drift_events` and summarized in the audit log. The monitor
 * only reports: it never re-pins, auto-merges, auto-deploys or rewrites registry rows.
 */
import type { CapabilityIR } from '@arx-sec/ir';
import { verifyMcpPinLock } from '@arx-sec/mcp-ingest';
import type { ControlPlaneStore, DriftEventRecord, DriftSeverity } from './store.js';

export interface FleetDriftScanOptions {
  actorId?: string;
  now?: Date;
  /** Restrict the scan to one environment. */
  environment?: string;
}

export interface FleetDriftScanResult {
  tenantId: string;
  scannedAt: string;
  scanned: number;
  events: DriftEventRecord[];
  /** Always false: drift is surfaced for human review, never remediated automatically. */
  autoRemediated: false;
}

export function runFleetDriftScan(
  store: ControlPlaneStore,
  tenantId: string,
  currentSnapshots: CapabilityIR[],
  opts: FleetDriftScanOptions = {},
): FleetDriftScanResult {
  const now = opts.now ?? new Date();
  const detectedAt = now.toISOString();
  const bySlug = new Map<string, CapabilityIR>();
  for (const ir of currentSnapshots) bySlug.set(`${ir.kind}:${ir.identity.slug}`, ir);

  const registered = store.listCapabilities(tenantId).filter((c) => opts.environment === undefined || c.environment === opts.environment);
  const found: Omit<DriftEventRecord, 'id' | 'tenantId' | 'resolved'>[] = [];
  const add = (capabilitySlug: string, kind: string, severity: DriftSeverity, detail: string): void => {
    found.push({ capabilitySlug, kind, severity, detail, detectedAt });
  };

  for (const cap of registered) {
    const snap = bySlug.get(`${cap.kind}:${cap.slug}`);
    if (!snap) {
      add(cap.slug, 'capability-missing', 'medium', `registered ${cap.kind} '${cap.slug}' (${cap.environment}) was not observed in the current fleet snapshot`);
      continue;
    }
    if (cap.kind === 'mcp-server' && cap.pinLock) {
      const pinned = cap.pinLock.servers[cap.slug];
      const lock = { ...cap.pinLock, servers: pinned ? { [cap.slug]: pinned } : {} };
      for (const e of verifyMcpPinLock([snap], lock).driftEvents) {
        add(cap.slug, `mcp-${e.kind}`, e.severity, `[${cap.environment}] ${e.message}`);
      }
    } else if (snap.id !== cap.irId) {
      add(cap.slug, 'skill-hash-drift', 'high', `[${cap.environment}] ${cap.kind} '${cap.slug}' content hash drifted ${cap.irId.slice(0, 12)}… → ${snap.id.slice(0, 12)}…`);
    }
  }

  const events = store.transaction(() => {
    const persisted = found.map((e) => store.insertDriftEvent(tenantId, e));
    store.appendAudit(tenantId, {
      actorId: opts.actorId ?? 'system:drift-monitor',
      action: 'drift.scan',
      resource: `tenant/${tenantId}/fleet`,
      detail: {
        scanned: registered.length,
        snapshots: currentSnapshots.length,
        driftEvents: persisted.length,
        driftEventIds: persisted.map((e) => e.id),
        autoRemediated: false,
      },
      now,
    });
    return persisted;
  });

  return { tenantId, scannedAt: detectedAt, scanned: registered.length, events, autoRemediated: false };
}
