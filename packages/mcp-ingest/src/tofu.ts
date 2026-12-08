/**
 * Trust-On-First-Use pinning of MCP `tools/list` results (rug-pull defence).
 *
 * The first approved snapshot of each server is pinned; any later silent change to a tool's
 * description, input schema or behaviour hints, any undeclared tool, or a transport/source
 * swap is reported as typed drift and fails the gate (exit 2).
 */
import { readFileSync, writeFileSync } from 'node:fs';
import type { CapabilityIR } from '@skillforge/ir';
import type { McpDriftEvent, McpPinLock, McpToolDefinition, PinnedMcpServer, PinnedMcpTool } from './types.js';
import { annotationsSha, descriptionSha, inputSchemaSha, normalizeHints, type HintKey, type McpHints } from './util.js';

export const MCP_LOCK_VERSION = '0.1.0' as const;

function pinTools(ir: CapabilityIR, raw: McpToolDefinition[] | undefined): Record<string, PinnedMcpTool> {
  const tools: Record<string, PinnedMcpTool> = {};
  if (raw) {
    for (const t of raw) {
      const hints = normalizeHints(t.annotations);
      tools[t.name] = {
        descriptionSha256: descriptionSha(t.description),
        inputSchemaSha256: inputSchemaSha(t.inputSchema),
        annotationsSha256: annotationsSha(hints),
        annotations: hints ?? {},
      };
    }
    return tools;
  }
  for (const t of ir.extensions?.mcp?.tools ?? []) {
    tools[t.name] = {
      descriptionSha256: descriptionSha(t.description),
      inputSchemaSha256: t.inputSchemaSha256,
      annotationsSha256: annotationsSha(t.annotations),
      annotations: t.annotations ?? {},
    };
  }
  return tools;
}

function pinServer(ir: CapabilityIR, raw?: McpToolDefinition[]): PinnedMcpServer {
  const mcp = ir.extensions?.mcp;
  if (ir.kind !== 'mcp-server' || !mcp) throw new TypeError(`'${ir.identity.slug}' is not an mcp-server CapabilityIR`);
  return { irId: ir.id, transport: mcp.transport, serverSource: mcp.serverSource, tools: pinTools(ir, raw) };
}

export function createMcpPinLock(irs: CapabilityIR[], rawToolsByServer: Record<string, McpToolDefinition[]> = {}): McpPinLock {
  const servers: Record<string, PinnedMcpServer> = {};
  for (const ir of [...irs].sort((a, b) => (a.identity.slug < b.identity.slug ? -1 : 1))) {
    servers[ir.identity.slug] = pinServer(ir, rawToolsByServer[ir.identity.slug]);
  }
  return { lockVersion: MCP_LOCK_VERSION, createdAt: new Date().toISOString(), servers };
}

/**
 * The value of each hint that grants a tool *more* power. These are also the MCP spec
 * defaults for an absent hint, so dropping a hint is treated like setting it to the risky value.
 */
const RISKY: Record<HintKey, boolean> = {
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: true,
};

function escalations(before: McpHints, after: McpHints): string[] {
  const out: string[] = [];
  for (const k of Object.keys(RISKY) as HintKey[]) {
    const b = before[k] ?? RISKY[k];
    const a = after[k] ?? RISKY[k];
    if (b !== a && a === RISKY[k]) out.push(`${k}: ${b} → ${a}`);
  }
  return out;
}

export interface VerifyMcpPinLockResult {
  ok: boolean;
  exitCode: 0 | 2;
  driftEvents: McpDriftEvent[];
}

export function verifyMcpPinLock(currentIrs: CapabilityIR[], lock: McpPinLock): VerifyMcpPinLockResult {
  const events: McpDriftEvent[] = [];
  const current = new Map(currentIrs.map((ir) => [ir.identity.slug, pinServer(ir)]));

  for (const [slug, now] of current) {
    const pinned = lock.servers[slug];
    if (!pinned) {
      for (const name of Object.keys(now.tools)) {
        events.push({ kind: 'tool-added', serverSlug: slug, toolName: name, severity: 'critical', message: `tool '${name}' on unpinned server '${slug}'` });
      }
      continue;
    }
    if (pinned.transport !== now.transport) {
      events.push({
        kind: 'transport-changed',
        serverSlug: slug,
        severity: 'high',
        before: pinned.transport,
        after: now.transport,
        message: `server '${slug}' transport changed ${pinned.transport} → ${now.transport}`,
      });
    }
    if (pinned.serverSource !== now.serverSource) {
      events.push({
        kind: 'source-changed',
        serverSlug: slug,
        severity: 'high',
        before: pinned.serverSource,
        after: now.serverSource,
        message: `server '${slug}' source changed`,
      });
    }
    for (const [name, nowTool] of Object.entries(now.tools)) {
      const was = pinned.tools[name];
      if (!was) {
        events.push({ kind: 'tool-added', serverSlug: slug, toolName: name, severity: 'critical', message: `undeclared tool '${name}' appeared on server '${slug}'` });
        continue;
      }
      if (was.descriptionSha256 !== nowTool.descriptionSha256) {
        events.push({
          kind: 'description-changed',
          serverSlug: slug,
          toolName: name,
          severity: 'critical',
          before: was.descriptionSha256,
          after: nowTool.descriptionSha256,
          message: `tool '${name}' description silently changed on server '${slug}'`,
        });
      }
      if (was.inputSchemaSha256 !== nowTool.inputSchemaSha256) {
        events.push({
          kind: 'schema-changed',
          serverSlug: slug,
          toolName: name,
          severity: 'critical',
          before: was.inputSchemaSha256,
          after: nowTool.inputSchemaSha256,
          message: `tool '${name}' inputSchema changed on server '${slug}'`,
        });
      }
      if (was.annotationsSha256 !== nowTool.annotationsSha256) {
        const esc = escalations(was.annotations, nowTool.annotations);
        events.push({
          kind: 'annotations-changed',
          serverSlug: slug,
          toolName: name,
          severity: esc.length > 0 ? 'critical' : 'medium',
          before: was.annotations,
          after: nowTool.annotations,
          message:
            esc.length > 0
              ? `tool '${name}' privilege escalation via annotations (${esc.join('; ')}) on server '${slug}'`
              : `tool '${name}' annotations changed on server '${slug}'`,
        });
      }
    }
    for (const name of Object.keys(pinned.tools)) {
      if (!now.tools[name]) {
        events.push({ kind: 'tool-removed', serverSlug: slug, toolName: name, severity: 'medium', message: `pinned tool '${name}' removed from server '${slug}'` });
      }
    }
  }
  for (const [slug, pinned] of Object.entries(lock.servers)) {
    if (current.has(slug)) continue;
    for (const name of Object.keys(pinned.tools)) {
      events.push({ kind: 'tool-removed', serverSlug: slug, toolName: name, severity: 'medium', message: `pinned server '${slug}' (tool '${name}') is gone` });
    }
  }
  const ok = events.length === 0;
  return { ok, exitCode: ok ? 0 : 2, driftEvents: events };
}

export function readMcpPinLock(filePath: string): McpPinLock {
  const lock = JSON.parse(readFileSync(filePath, 'utf8')) as McpPinLock;
  if (lock?.lockVersion !== MCP_LOCK_VERSION || typeof lock.servers !== 'object' || lock.servers === null) {
    throw new Error(`${filePath}: not an MCP pin lock v${MCP_LOCK_VERSION}`);
  }
  return lock;
}

export function writeMcpPinLock(filePath: string, lock: McpPinLock): void {
  writeFileSync(filePath, `${JSON.stringify(lock, null, 2)}\n`, 'utf8');
}
