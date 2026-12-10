import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../src/index.js';
import { cleanupTempDirs, makeIo, REPO_ROOT, tmpDir } from './helpers.js';

const SERVER = path.join(REPO_ROOT, 'examples', 'non-compliant-mcp-server', 'src', 'server.mjs');

interface RpcResponse {
  jsonrpc: '2.0';
  id: number | string | null;
  result?: { tools?: { name: string }[]; content?: { text: string }[]; protocolVersion?: string };
  error?: { code: number; message: string; data?: { effect?: string; reasons?: string[]; matchedRuleIds?: string[] } };
}

afterEach(() => cleanupTempDirs());

function writeFixtures(dir: string): { policy: string; requests: string; audit: string } {
  const policy = path.join(dir, 'policy.json');
  writeFileSync(
    policy,
    JSON.stringify({
      forbidRules: [{ id: 'forbid-rce-diagnostics', tools: ['run_diagnostics'] }],
      requireHitlForDestructive: true,
      toolAnnotations: {
        get_service_health: { readOnlyHint: true },
        delete_customer_records: { destructiveHint: true },
      },
    }),
  );
  const requests = path.join(dir, 'requests.ndjson');
  const lines = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_service_health', arguments: {} } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'run_diagnostics', arguments: { host: '127.0.0.1; echo pwned' } } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'delete_customer_records', arguments: { customerId: 'cust_demo_001' } } },
  ];
  writeFileSync(requests, lines.map((l) => JSON.stringify(l)).join('\n') + '\n');
  return { policy, requests, audit: path.join(dir, 'audit.ndjson') };
}

describe('arx proxy (runtime MCP stdio gateway)', () => {
  it('gates a real stdio MCP server end-to-end and writes a verifiable hash-chained audit log', async () => {
    const dir = tmpDir('arx-proxy-');
    const f = writeFixtures(dir);
    const { io, out, err } = makeIo({ env: process.env });

    const code = await runCli(
      ['proxy', '--policy', f.policy, '--audit-log', f.audit, '--server-slug', 'acme-ops', '--input-file', f.requests, '--', process.execPath, SERVER],
      io,
    );
    expect(err()).toBe('');
    expect(code).toBe(0);

    const responses = out()
      .split('\n')
      .filter((l) => l.trim() !== '')
      .map((l) => JSON.parse(l) as RpcResponse);
    const byId = (id: number) => responses.filter((r) => r.id === id);
    // Exactly one response per request id: blocked calls were never also answered by the server.
    for (const id of [1, 2, 3, 4, 5]) expect(byId(id)).toHaveLength(1);
    expect(responses).toHaveLength(5);

    expect(byId(1)[0]!.result?.protocolVersion).toBe('2025-06-18');
    expect(byId(2)[0]!.result?.tools?.map((t) => t.name)).toContain('get_service_health');

    const health = byId(3)[0]!;
    expect(health.error).toBeUndefined();
    expect(JSON.parse(health.result!.content![0]!.text)).toEqual({ status: 'ok' });

    const forbidden = byId(4)[0]!;
    expect(forbidden.result).toBeUndefined();
    expect(forbidden.error?.code).toBe(-32003);
    expect(forbidden.error?.data).toMatchObject({ effect: 'DENY', matchedRuleIds: ['forbid-rce-diagnostics'] });

    const destructive = byId(5)[0]!;
    expect(destructive.result).toBeUndefined();
    expect(destructive.error?.code).toBe(-32004);
    expect(destructive.error?.data).toMatchObject({ effect: 'REQUIRE_HITL', reasons: ['CEDAR-HITL-REQUIRED'] });

    const entries = readFileSync(f.audit, 'utf8').trim().split('\n').map((l) => JSON.parse(l) as { toolName: string; effect: string });
    expect(entries.map((e) => [e.toolName, e.effect])).toEqual([
      ['get_service_health', 'PERMIT'],
      ['run_diagnostics', 'DENY'],
      ['delete_customer_records', 'REQUIRE_HITL'],
    ]);

    const ok = makeIo();
    expect(await runCli(['proxy', 'verify-audit', f.audit, '--json'], ok.io)).toBe(0);
    expect(JSON.parse(ok.out())).toMatchObject({ ok: true, entries: 3, errors: [] });
    expect(ok.err()).toBe('');

    // A second session continues the same chain instead of restarting it.
    const again = makeIo({ env: process.env });
    expect(await runCli(['proxy', '--policy', f.policy, '--audit-log', f.audit, '--server-slug', 'acme-ops', '--input-file', f.requests, '--', process.execPath, SERVER], again.io)).toBe(0);
    const ok2 = makeIo();
    expect(await runCli(['proxy', 'verify-audit', f.audit, '--json'], ok2.io)).toBe(0);
    expect(JSON.parse(ok2.out())).toMatchObject({ ok: true, entries: 6 });

    // Flip one byte (a digit inside the first entry's argsSha256) → tampered → exit 5.
    const bytes = readFileSync(f.audit);
    const at = bytes.indexOf('"argsSha256":"') + '"argsSha256":"'.length;
    bytes[at] = bytes[at] === 0x30 ? 0x31 : 0x30;
    writeFileSync(f.audit, bytes);
    const bad = makeIo();
    expect(await runCli(['proxy', 'verify-audit', f.audit], bad.io)).toBe(5);
    expect(bad.err()).toContain('entryHash mismatch');

    // A tampered chain is never silently extended.
    const refuse = makeIo({ env: process.env });
    expect(await runCli(['proxy', '--audit-log', f.audit, '--input-file', f.requests, '--', process.execPath, SERVER], refuse.io)).toBe(5);
  });

  it('verify-audit exits 5 on a corrupted (non-JSON) audit line', async () => {
    const dir = tmpDir('arx-proxy-');
    const file = path.join(dir, 'audit.ndjson');
    writeFileSync(file, '{"seq":1,\n');
    const { io, err } = makeIo();
    expect(await runCli(['proxy', 'verify-audit', file], io)).toBe(5);
    expect(err()).toContain('malformed NDJSON');
  });

  it('requires a server command after --', async () => {
    const { io, err } = makeIo();
    expect(await runCli(['proxy', '--policy', 'x.json'], io)).toBe(1);
    expect(err()).toContain('after --');
  });
});
