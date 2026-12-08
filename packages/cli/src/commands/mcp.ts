/**
 * `skillforge mcp <scan|pin|check-drift> <mcp.json>` — MCP server ingestion, Line-Jumping /
 * shadowing / sampling-hijack scanning, and TOFU `tools/list` rug-pull pinning.
 */
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import {
  createMcpPinLock,
  parseMcpConfigFile,
  readMcpPinLock,
  scanCrossServerShadowing,
  scanMcpLineJumping,
  scanSamplingHijack,
  verifyMcpPinLock,
  writeMcpPinLock,
  type McpFinding,
  type McpToolDefinition,
} from '@skillforge/mcp-ingest';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

function loadToolSnapshots(file: string | undefined, cwd: string): Record<string, McpToolDefinition[]> {
  if (!file) return {};
  const raw: unknown = JSON.parse(readFileSync(resolvePath(cwd, file), 'utf8'));
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`${file}: expected a JSON object mapping serverSlug -> McpToolDefinition[]`);
  }
  return raw as Record<string, McpToolDefinition[]>;
}

export async function mcpCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const sub = args[0];
  if (!sub || sub === '--help' || sub === '-h') {
    io.stdout.write(
      'Usage:\n' +
        '  skillforge mcp scan <mcp.json> [--tools <snapshots.json>] [--lock <lock.json>] [--json]\n' +
        '  skillforge mcp pin <mcp.json> [--tools <snapshots.json>] [--out <skillforge.mcp.lock.json>] [--json]\n' +
        '  skillforge mcp check-drift <mcp.json> --lock <lock.json> [--tools <snapshots.json>] [--json]\n',
    );
    return 0;
  }

  const { values, positionals } = parseArgs({
    args: args.slice(1),
    options: {
      tools: { type: 'string' },
      lock: { type: 'string' },
      out: { type: 'string' },
      json: { type: 'boolean' },
    },
    allowPositionals: true,
  });

  if (positionals.length !== 1) return fail(io, `mcp ${sub} requires exactly one <mcp.json> path`);
  const configPath = resolvePath(io.cwd, positionals[0]!);
  const snapshots = loadToolSnapshots(values.tools, io.cwd);
  const parsed = parseMcpConfigFile(configPath, snapshots);

  if (sub === 'scan') {
    const findings: McpFinding[] = [...parsed.findings];
    for (const ir of parsed.irs) {
      const tools = snapshots[ir.identity.slug] ?? [];
      findings.push(...scanMcpLineJumping(ir.identity.slug, tools), ...scanSamplingHijack(ir.identity.slug, tools));
    }
    findings.push(...scanCrossServerShadowing(parsed.irs));
    const lock = values.lock ? readMcpPinLock(resolvePath(io.cwd, values.lock)) : undefined;
    const driftEvents = lock ? verifyMcpPinLock(parsed.irs, lock).driftEvents : [];
    const blocked = findings.some((f) => f.severity === 'critical' || f.severity === 'high') || driftEvents.length > 0;
    const verdict = blocked ? 'FAIL_L1' : 'PASS';
    const exitCode: ExitCode = blocked ? 2 : 0;
    const res = { irs: parsed.irs, findings, driftEvents, verdict, exitCode };

    if (values.json) {
      io.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      io.stdout.write(`SkillForge MCP gate: ${res.verdict} (exit ${res.exitCode})\n`);
      io.stdout.write(`  servers: ${res.irs.length}, findings: ${res.findings.length}, drift: ${res.driftEvents.length}\n`);
      for (const f of res.findings) {
        io.stdout.write(`  [${f.severity}] ${f.ruleId} @ ${f.serverSlug}${f.toolName ? `/${f.toolName}` : ''} — ${f.message}\n`);
      }
      for (const d of res.driftEvents) {
        io.stdout.write(`  [${d.severity}] DRIFT:${d.kind} @ ${d.serverSlug}${d.toolName ? `/${d.toolName}` : ''} — ${d.message}\n`);
      }
    }
    return exitCode;
  }

  if (sub === 'pin') {
    const lock = createMcpPinLock(parsed.irs, snapshots);
    const outPath = resolvePath(io.cwd, values.out ?? 'skillforge.mcp.lock.json');
    writeMcpPinLock(outPath, lock);
    if (values.json) {
      io.stdout.write(`${JSON.stringify({ lockPath: outPath, lock }, null, 2)}\n`);
    } else {
      io.stdout.write(`Pinned ${parsed.irs.length} MCP server(s) -> ${outPath}\n`);
    }
    return 0;
  }

  if (sub === 'check-drift') {
    if (!values.lock) return fail(io, 'mcp check-drift requires --lock <skillforge.mcp.lock.json>');
    const lock = readMcpPinLock(resolvePath(io.cwd, values.lock));
    const check = verifyMcpPinLock(parsed.irs, lock);
    if (values.json) {
      io.stdout.write(`${JSON.stringify(check, null, 2)}\n`);
    } else if (check.ok) {
      io.stdout.write(`MCP TOFU lock intact (${parsed.irs.length} server(s), 0 drift events)\n`);
    } else {
      io.stderr.write(`MCP RUG-PULL / DRIFT DETECTED (${check.driftEvents.length} event(s)):\n`);
      for (const d of check.driftEvents) {
        io.stderr.write(`  [${d.severity}] ${d.kind} @ ${d.serverSlug}${d.toolName ? `/${d.toolName}` : ''} — ${d.message}\n`);
      }
    }
    return check.exitCode;
  }

  return fail(io, `unknown mcp subcommand "${sub}" (expected scan, pin, or check-drift)`);
}
