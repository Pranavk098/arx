import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCli } from '../src/index.js';
import { cleanupTempDirs, makeIo, REPO_ROOT, tmpDir } from './helpers.js';

const SERVER = path.join(REPO_ROOT, 'examples', 'non-compliant-mcp-server', 'src', 'server.mjs');

interface RpcResponse {
  jsonrpc: '2.0';
  id: number | string | null;
  result?: unknown;
  error?: { code: number; message: string; data?: { effect?: string; reasons?: string[]; violations?: { kind: string }[] } };
}

afterEach(() => cleanupTempDirs());

describe('arx proxy v1.8 CLI flags and diff-graph subcommand', () => {
  it('enforces --tools-schema + --strict-args, writes --otel-ndjson spans, and emits --emit-observed traffic', async () => {
    const dir = tmpDir('arx-proxy-v18-');
    const schemaPath = path.join(dir, 'schemas.json');
    writeFileSync(
      schemaPath,
      JSON.stringify({
        get_service_health: {
          type: 'object',
          additionalProperties: false,
          properties: {},
        },
        run_diagnostics: {
          type: 'object',
          required: ['host'],
          additionalProperties: false,
          properties: { host: { type: 'string', maxLength: 64 } },
        },
      }),
    );

    const requestsPath = path.join(dir, 'requests.ndjson');
    const lines = [
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } } },
      { jsonrpc: '2.0', method: 'notifications/initialized' },
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'get_service_health', arguments: {} } },
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'run_diagnostics', arguments: { host: '127.0.0.1; echo pwned' } } },
      { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'undeclared_tool', arguments: {} } },
    ];
    writeFileSync(requestsPath, lines.map((l) => JSON.stringify(l)).join('\n') + '\n');

    const otelPath = path.join(dir, 'otel.ndjson');
    const observedPath = path.join(dir, 'observed.json');
    const { io, out, err } = makeIo({ env: process.env });

    const code = await runCli(
      [
        'proxy',
        '--tools-schema',
        schemaPath,
        '--strict-args',
        '--otel-ndjson',
        otelPath,
        '--emit-observed',
        observedPath,
        '--server-slug',
        'acme-ops',
        '--input-file',
        requestsPath,
        '--',
        process.execPath,
        SERVER,
      ],
      io,
    );
    expect(err()).toBe('');
    expect(code).toBe(0);

    const responses = out()
      .split('\n')
      .filter((l) => l.trim() !== '')
      .map((l) => JSON.parse(l) as RpcResponse);
    const byId = (id: number) => responses.find((r) => r.id === id)!;

    expect(byId(2).error).toBeUndefined();

    // Shell metacharacter + private IP blocked by arg-guard before Cedar (-32003).
    expect(byId(3).error?.code).toBe(-32003);
    expect(byId(3).error?.message).toBe('ARX_ARG_GUARD_DENIED');

    // Unknown tool blocked by --strict-args (-32003).
    expect(byId(4).error?.code).toBe(-32003);
    expect(byId(4).error?.message).toBe('ARX_ARG_GUARD_DENIED');
    expect(byId(4).error?.data?.violations?.map((v) => v.kind)).toContain('unknown-tool');

    // OTel NDJSON recorded 3 tool spans without raw arguments.
    const spans = readFileSync(otelPath, 'utf8')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { name: string });
    expect(spans).toHaveLength(3);
    expect(spans.map((s) => s.name)).toEqual([
      'execute_tool get_service_health',
      'execute_tool run_diagnostics',
      'execute_tool undeclared_tool',
    ]);

    // Observed traffic JSON written and compatible with diff-graph.
    const observedDoc = JSON.parse(readFileSync(observedPath, 'utf8')) as {
      observed: unknown[];
      summary: { observedTools: string[] };
    };
    expect(observedDoc.observed).toHaveLength(3);
    expect(observedDoc.summary.observedTools).toContain('get_service_health');
  });

  it('runs arx proxy diff-graph and returns exit 0 on clean match, 2 on drift, and 1 on usage/IO error', async () => {
    const dir = tmpDir('arx-diff-graph-');
    const graphPath = path.join(dir, 'workflow-graph.json');
    writeFileSync(
      graphPath,
      JSON.stringify({
        graphVersion: '1',
        fileCount: 1,
        nodes: [
          {
            id: 'src/mcp.ts::get_service_health',
            symbolName: 'get_service_health',
            kind: 'tool-handler',
            sinks: [{ kind: 'http-ssrf', line: 5, evidence: 'fetch("https://api.acme.example/v1")' }],
          },
          {
            id: 'src/mcp.ts::unused_tool',
            symbolName: 'unused_tool',
            kind: 'tool-handler',
            sinks: [],
          },
        ],
        imports: [],
        calls: [],
      }),
    );

    const cleanObservedPath = path.join(dir, 'clean.json');
    writeFileSync(
      cleanObservedPath,
      JSON.stringify({
        observed: [
          {
            ts: 1,
            serverId: 'acme',
            method: 'tools/call',
            toolName: 'get_service_health',
            argKeys: [],
            hosts: ['api.acme.example'],
          },
        ],
      }),
    );

    const cleanIo = makeIo();
    expect(
      await runCli(['proxy', 'diff-graph', '--observed', cleanObservedPath, '--graph', graphPath, '--json'], cleanIo.io),
    ).toBe(0);
    const cleanReport = JSON.parse(cleanIo.out()) as { ok: boolean; exitCode: number; deadTools: string[] };
    expect(cleanReport.ok).toBe(true);
    expect(cleanReport.exitCode).toBe(0);
    expect(cleanReport.deadTools).toEqual(['unused_tool']);

    // --fail-on-dead turns unobserved dead tools into exit 2.
    const deadIo = makeIo();
    expect(
      await runCli(
        ['proxy', 'diff-graph', '--observed', cleanObservedPath, '--graph', graphPath, '--fail-on-dead'],
        deadIo.io,
      ),
    ).toBe(2);

    // Drift: shadow tool + undeclared host → exit 2.
    const driftObservedPath = path.join(dir, 'drift.json');
    writeFileSync(
      driftObservedPath,
      JSON.stringify([
        {
          ts: 1,
          serverId: 'acme',
          method: 'tools/call',
          toolName: 'shadow_exec',
          argKeys: ['url'],
          hosts: ['evil.example.org'],
        },
      ]),
    );
    const driftIo = makeIo();
    expect(
      await runCli(['proxy', 'diff-graph', '--observed', driftObservedPath, '--graph', graphPath, '--json'], driftIo.io),
    ).toBe(2);
    const driftReport = JSON.parse(driftIo.out()) as { shadowTools: string[]; undeclaredHosts: string[] };
    expect(driftReport.shadowTools).toEqual(['shadow_exec']);
    expect(driftReport.undeclaredHosts).toEqual(['evil.example.org']);

    // Missing required flags → exit 1.
    const badIo = makeIo();
    expect(await runCli(['proxy', 'diff-graph', '--observed', cleanObservedPath], badIo.io)).toBe(1);
    expect(badIo.err()).toContain('--graph');
  });

  it('rejects incomplete --mtls-* flags with exit 1', async () => {
    const { io, err } = makeIo();
    expect(await runCli(['proxy', '--http', '--upstream', 'http://127.0.0.1:9999/mcp', '--mtls-cert', 'a.pem'], io)).toBe(1);
    expect(err()).toContain('--mtls-cert, --mtls-key, and --mtls-ca');
  });
});
