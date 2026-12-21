import type { CapabilityIR } from '@arx-sec/ir';
import { ingestMcpServer } from './ingest.js';
import { validateMcpOAuthMetadata, validateServerDiscovery } from './mcp2026.js';
import { scanMcpLineJumping } from './sanitize.js';
import { scanCrossServerShadowing, scanMcpConfigSecrets, scanSamplingHijack } from './threats.js';
import { verifyMcpPinLock } from './tofu.js';
import type { McpDriftEvent, McpFinding, McpPinLock, McpServerInput } from './types.js';

export * from './types.js';
export * from './mcp2026.js';
export { ingestMcpServer, parseMcpConfigFile, MCP_ENTRYPOINT, type ParsedMcpConfig } from './ingest.js';
export { scanMcpLineJumping, sanitizeMcpTool, LINE_JUMPING_PATTERNS } from './sanitize.js';
export { createMcpPinLock, verifyMcpPinLock, readMcpPinLock, writeMcpPinLock, MCP_LOCK_VERSION, type VerifyMcpPinLockResult } from './tofu.js';
export { scanSamplingHijack, scanCrossServerShadowing, scanMcpConfigSecrets, normalizeToolName, BUILTIN_AGENT_TOOLS } from './threats.js';
export { INGESTOR_ID, redactSecret } from './util.js';

export interface ScanMcpServersOptions {
  /** TOFU lock to verify the current `tools/list` snapshots against. */
  lock?: McpPinLock;
  /** Raw `mcp.json` document, scanned for hardcoded secrets. */
  rawConfig?: unknown;
}

export interface ScanMcpServersResult {
  irs: CapabilityIR[];
  findings: McpFinding[];
  driftEvents: McpDriftEvent[];
  verdict: 'PASS' | 'FAIL_L1';
  exitCode: 0 | 2;
}

/**
 * Full MCP Layer-1 gate: ingestion + schema validation, line-jumping / Unicode stealth,
 * sampling hijack, cross-server shadowing, config secrets and optional TOFU drift.
 * Any critical/high finding or any drift fails with exit code 2.
 */
export function scanMcpServers(inputs: McpServerInput[], opts: ScanMcpServersOptions = {}): ScanMcpServersResult {
  const irs = inputs.map(ingestMcpServer);
  const findings: McpFinding[] = [];
  for (const input of inputs) {
    findings.push(...scanMcpLineJumping(input.slug, input.tools), ...scanSamplingHijack(input.slug, input.tools));
    // Optional MCP 2026-07-28 discovery / OAuth metadata checks (never copied into the IR).
    if (input.discovery !== undefined) findings.push(...validateServerDiscovery(input.slug, input.discovery));
    if (input.oauth !== undefined) findings.push(...validateMcpOAuthMetadata(input.slug, input.oauth));
  }
  findings.push(...scanCrossServerShadowing(irs));
  if (opts.rawConfig !== undefined) findings.push(...scanMcpConfigSecrets(opts.rawConfig));

  const driftEvents = opts.lock ? verifyMcpPinLock(irs, opts.lock).driftEvents : [];
  const blocked = findings.some((f) => f.severity === 'critical' || f.severity === 'high') || driftEvents.length > 0;
  return { irs, findings, driftEvents, verdict: blocked ? 'FAIL_L1' : 'PASS', exitCode: blocked ? 2 : 0 };
}
