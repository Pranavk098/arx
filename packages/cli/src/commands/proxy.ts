/**
 * `arx proxy` — runtime MCP gateway. Default: stdio wrapper around any stdio MCP server (spawned
 * shell-free); `--http`: Streamable HTTP/SSE reverse proxy for `--upstream <url>`. Every client
 * `tools/call` runs through `@arx-sec/cedar-proxy` before it reaches the server: DENY → JSON-RPC
 * -32003, REQUIRE_HITL → -32004, both answered without forwarding. `--observe` is shadow mode
 * (forward everything, collect observed traffic) and `--emit-cedar` writes a synthesized
 * least-privilege Cedar policy on shutdown. Decisions go to a hash-chained NDJSON audit log;
 * `arx proxy verify-audit` re-verifies it offline (exit 0 / 5).
 */
import { spawn } from 'node:child_process';
import { appendFileSync, createReadStream, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import type { Readable } from 'node:stream';
import { parseArgs } from 'node:util';
import {
  AUDIT_GENESIS_HASH,
  CedarPolicyProxy,
  HashChainedAuditLog,
  HitlTokenAuthority,
  McpArgGuard,
  McpJsonRpcGate,
  ObservedTrafficCollector,
  OtelGenAiTracer,
  diffObservedVsStaticGraph,
  loadSchemasFromMcpLock,
  startHttpMcpProxy,
  summarizeObservedTraffic,
  verifyAuditChain,
  type AuditEntry,
  type AuditRecord,
  type ForbidRule,
  type GateOutcome,
  type HttpMcpProxyTlsOptions,
  type JsonSchemaObject,
  type McpJsonRpcGateOptions,
  type ObservedInvocation,
  type ObservedTrafficSummary,
  type PermitRule,
  type StaticWorkflowGraphLike,
  type ToolAnnotations,
} from '@arx-sec/cedar-proxy';
import { canonicalJson, sha256Hex } from '@arx-sec/ir';
import type { CliIo, ExitCode } from '../io.js';
import { fail, resolvePath } from './shared.js';

/** `--policy <file>` JSON shape (the serializable subset of `CedarPolicyOptions` plus gateway knobs). */
export interface ProxyPolicyFile {
  forbidRules?: ForbidRule[];
  permitRules?: PermitRule[];
  allowedDomains?: string[];
  /** `permit` (default) appends a catch-all permit rule after the explicit ones; `deny` keeps Cedar default-deny. */
  defaultEffect?: 'permit' | 'deny';
  /** Default `true`. `false` strips `destructiveHint` so destructive tools no longer require a HITL token. */
  requireHitlForDestructive?: boolean;
  requireHitlForUnannotated?: boolean;
  allowSampling?: boolean;
  /** Operator-declared annotations per tool name (server-declared hints are untrusted and ignored). */
  toolAnnotations?: Record<string, ToolAnnotations>;
}

const DEFAULT_PERMIT_RULE_ID = 'arx-default-permit';
const HITL_REQUIRED_CODE = -32004;

/** Audit log that continues an existing on-disk chain and appends each entry durably as it is made. */
class FileAuditLog extends HashChainedAuditLog {
  constructor(
    private readonly file: string,
    private seq: number,
    private prevHash: string,
  ) {
    super();
  }

  override append(record: AuditRecord): AuditEntry {
    const hashable = { seq: this.seq + 1, ts: Date.now(), prevHash: this.prevHash, ...record };
    const entry: AuditEntry = { ...hashable, entryHash: sha256Hex(canonicalJson(hashable)) };
    appendFileSync(this.file, `${canonicalJson(entry)}\n`);
    this.seq = entry.seq;
    this.prevHash = entry.entryHash;
    return entry;
  }
}

function openAuditLog(file: string): FileAuditLog | string {
  if (!existsSync(file)) return new FileAuditLog(file, 0, AUDIT_GENESIS_HASH);
  const text = readFileSync(file, 'utf8');
  const entries = text.split(/\r?\n/).filter((l) => l.trim() !== '');
  if (entries.length === 0) return new FileAuditLog(file, 0, AUDIT_GENESIS_HASH);
  let res;
  try {
    res = verifyAuditChain(`${text}\n`);
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
  if (!res.ok) return res.errors.join('; ');
  const last = JSON.parse(entries[entries.length - 1]!) as AuditEntry;
  return new FileAuditLog(file, last.seq, last.entryHash);
}

function loadPolicyFile(path: string): ProxyPolicyFile {
  const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`--policy ${path} must contain a JSON object`);
  }
  return parsed as ProxyPolicyFile;
}

function buildAnnotations(policy: ProxyPolicyFile): Map<string, ToolAnnotations> {
  const map = new Map<string, ToolAnnotations>();
  for (const [name, ann] of Object.entries(policy.toolAnnotations ?? {})) {
    const copy = { ...ann };
    if (policy.requireHitlForDestructive === false) delete copy.destructiveHint;
    map.set(name, copy);
  }
  return map;
}

/** REQUIRE_HITL is a distinct, actionable outcome for the client: surface it as -32004. */
function blockResponse(outcome: Extract<GateOutcome, { type: 'block' }>): string {
  const res = outcome.response;
  const data = res.error.data as { effect?: string } | undefined;
  if (data?.effect === 'REQUIRE_HITL') {
    return JSON.stringify({ ...res, error: { ...res.error, code: HITL_REQUIRED_CODE, message: 'CEDAR policy requires a HITL approval token' } });
  }
  return JSON.stringify(res);
}

async function verifyAuditCommand(args: string[], io: CliIo): Promise<ExitCode> {
  const { values, positionals } = parseArgs({ args, options: { json: { type: 'boolean' } }, allowPositionals: true });
  if (positionals.length !== 1) return fail(io, 'proxy verify-audit requires exactly one <audit.ndjson>');
  const file = resolvePath(io.cwd, positionals[0]!);
  if (!existsSync(file)) return fail(io, `audit log not found: ${file}`);
  const text = readFileSync(file, 'utf8');
  const entries = text.split(/\r?\n/).filter((l) => l.trim() !== '').length;
  let res: { ok: boolean; errors: string[] };
  try {
    res = verifyAuditChain(text.includes('\n') ? text : `${text}\n`);
  } catch (e) {
    res = { ok: false, errors: [e instanceof Error ? e.message : String(e)] };
  }
  if (values.json) {
    io.stdout.write(`${JSON.stringify({ ok: res.ok, file, entries, errors: res.errors }, null, 2)}\n`);
  } else if (res.ok) {
    io.stdout.write(`AUDIT CHAIN VERIFIED (${entries} entries): ${file}\n`);
  } else {
    io.stderr.write(`AUDIT CHAIN VERIFICATION FAILED (${res.errors.length} error(s)):\n`);
    for (const err of res.errors) io.stderr.write(`  - ${err}\n`);
  }
  return res.ok ? 0 : 5;
}

function loadToolsSchemaFile(filePath: string): Map<string, JsonSchemaObject> {
  const parsed: unknown = JSON.parse(readFileSync(filePath, 'utf8'));
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`--tools-schema ${filePath} must contain a JSON object`);
  }
  const obj = parsed as Record<string, unknown>;
  const source =
    obj.tools !== undefined &&
    typeof obj.tools === 'object' &&
    obj.tools !== null &&
    !Array.isArray(obj.tools) &&
    typeof obj.type !== 'string'
      ? (obj.tools as Record<string, unknown>)
      : obj;
  const map = new Map<string, JsonSchemaObject>();
  for (const [name, schema] of Object.entries(source)) {
    if (schema !== null && typeof schema === 'object' && !Array.isArray(schema)) {
      map.set(name, schema as JsonSchemaObject);
    }
  }
  return map;
}

function parseObservedFile(filePath: string): ObservedInvocation[] | ObservedTrafficSummary {
  const text = readFileSync(filePath, 'utf8').trim();
  if (text === '') return [];
  try {
    const parsed: unknown = JSON.parse(text);
    if (Array.isArray(parsed)) return parsed as ObservedInvocation[];
    if (parsed !== null && typeof parsed === 'object') {
      const rec = parsed as Record<string, unknown>;
      if (Array.isArray(rec.observed)) return rec.observed as ObservedInvocation[];
      if (Array.isArray(rec.entries)) return rec.entries as ObservedInvocation[];
      if (Array.isArray(rec.observedTools) && Array.isArray(rec.observedHosts)) {
        return rec as unknown as ObservedTrafficSummary;
      }
    }
    throw new Error('expected JSON array, { observed: [...] }, or ObservedTrafficSummary');
  } catch {
    // Fallback: NDJSON lines of ObservedInvocation.
    const lines = text.split(/\r?\n/).filter((l) => l.trim() !== '');
    return lines.map((line, i) => {
      try {
        return JSON.parse(line) as ObservedInvocation;
      } catch (err) {
        throw new Error(`invalid JSON at observed line ${i + 1}: ${err instanceof Error ? err.message : String(err)}`);
      }
    });
  }
}

function parseWorkflowGraphFile(filePath: string): StaticWorkflowGraphLike {
  const parsed: unknown = JSON.parse(readFileSync(filePath, 'utf8'));
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('workflow graph file must contain a JSON object');
  }
  const rec = parsed as Record<string, unknown>;
  const candidate =
    rec.graph !== undefined && typeof rec.graph === 'object' && rec.graph !== null && !Array.isArray(rec.graph)
      ? (rec.graph as Record<string, unknown>)
      : rec;
  if (candidate.graphVersion !== '1' || !Array.isArray(candidate.nodes)) {
    throw new Error('workflow graph must contain graphVersion "1" and a "nodes" array');
  }
  return candidate as unknown as StaticWorkflowGraphLike;
}

async function diffGraphCommand(args: string[], io: CliIo): Promise<ExitCode> {
  let values: {
    observed?: string;
    graph?: string;
    json?: boolean;
    'fail-on-dead'?: boolean;
  };
  let positionals: string[];
  try {
    const parsed = parseArgs({
      args,
      options: {
        observed: { type: 'string' },
        graph: { type: 'string' },
        json: { type: 'boolean' },
        'fail-on-dead': { type: 'boolean' },
      },
      allowPositionals: true,
    });
    values = parsed.values;
    positionals = parsed.positionals;
  } catch (e) {
    return fail(io, e instanceof Error ? e.message : String(e));
  }
  if (positionals.length > 0) return fail(io, `unexpected argument "${positionals[0]}"`);
  if (values.observed === undefined || values.graph === undefined) {
    return fail(io, 'proxy diff-graph requires --observed <file> and --graph <workflow-graph.json>');
  }

  const observedPath = resolvePath(io.cwd, values.observed);
  const graphPath = resolvePath(io.cwd, values.graph);
  if (!existsSync(observedPath)) return fail(io, `observed traffic file not found: ${observedPath}`);
  if (!existsSync(graphPath)) return fail(io, `workflow graph file not found: ${graphPath}`);

  let observed: ObservedInvocation[] | ObservedTrafficSummary;
  let graph: StaticWorkflowGraphLike;
  try {
    observed = parseObservedFile(observedPath);
    graph = parseWorkflowGraphFile(graphPath);
  } catch (e) {
    return fail(io, e instanceof Error ? e.message : String(e));
  }

  const report = diffObservedVsStaticGraph(observed, graph, {
    failOnDeadTools: values['fail-on-dead'] === true,
  });

  if (values.json === true) {
    io.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    io.stdout.write(
      `GRAPH DIFF ${report.ok ? 'CLEAN' : 'DRIFT DETECTED'} ` +
        `(shadowTools=${report.shadowTools.length}, undeclaredHosts=${report.undeclaredHosts.length}, deadTools=${report.deadTools.length})\n`,
    );
    for (const f of report.findings) {
      io.stdout.write(`  [${f.severity.toUpperCase()}] ${f.kind}: ${f.message}\n`);
    }
  }
  return report.exitCode;
}

export async function proxyCommand(args: string[], io: CliIo): Promise<ExitCode> {
  if (args[0] === 'verify-audit') return verifyAuditCommand(args.slice(1), io);
  if (args[0] === 'diff-graph') return diffGraphCommand(args.slice(1), io);

  const sep = args.indexOf('--');
  const cmd = sep >= 0 ? args.slice(sep + 1) : [];
  const { values, positionals } = parseArgs({
    args: sep >= 0 ? args.slice(0, sep) : args,
    options: {
      policy: { type: 'string' },
      'audit-log': { type: 'string' },
      'hitl-secret-env': { type: 'string' },
      tenant: { type: 'string' },
      'server-slug': { type: 'string' },
      principal: { type: 'string' },
      role: { type: 'string' },
      'input-file': { type: 'string' },
      http: { type: 'boolean' },
      port: { type: 'string' },
      upstream: { type: 'string' },
      observe: { type: 'boolean' },
      'emit-cedar': { type: 'string' },
      'emit-observed': { type: 'string' },
      'response-firewall': { type: 'string' },
      lock: { type: 'string' },
      'tools-schema': { type: 'string' },
      'strict-args': { type: 'boolean' },
      'otel-endpoint': { type: 'string' },
      'otel-ndjson': { type: 'string' },
      'mtls-cert': { type: 'string' },
      'mtls-key': { type: 'string' },
      'mtls-ca': { type: 'string' },
      'mtls-require-client': { type: 'boolean' },
    },
    allowPositionals: true,
  });
  if (positionals.length > 0) return fail(io, `unexpected argument "${positionals[0]}" (put the server command after --)`);
  if (values.http !== true && cmd.length === 0) return fail(io, 'proxy requires a server command after --: arx proxy [options] -- <cmd> [args...]');
  if (values.http === true && values.upstream === undefined) return fail(io, '--http requires --upstream <url> (the upstream Streamable HTTP/SSE MCP server)');

  const firewallMode = values['response-firewall'] ?? 'redact';
  if (firewallMode !== 'redact' && firewallMode !== 'block' && firewallMode !== 'off') {
    return fail(io, `invalid --response-firewall "${firewallMode}" (expected redact|block|off)`);
  }
  let port = 8787;
  if (values.port !== undefined) {
    port = Number(values.port);
    if (!Number.isInteger(port) || port < 0 || port > 65535) return fail(io, `invalid --port "${values.port}"`);
  }

  const policyFile = values.policy ? loadPolicyFile(resolvePath(io.cwd, values.policy)) : {};

  let hitlAuthority: HitlTokenAuthority | undefined;
  if (values['hitl-secret-env'] !== undefined) {
    const secret = io.env?.[values['hitl-secret-env']];
    if (!secret) return fail(io, `--hitl-secret-env ${values['hitl-secret-env']} is not set`);
    hitlAuthority = new HitlTokenAuthority({ algorithm: 'hmac-sha256', secret });
  }

  let auditLog: FileAuditLog | undefined;
  if (values['audit-log'] !== undefined) {
    const opened = openAuditLog(resolvePath(io.cwd, values['audit-log']));
    if (typeof opened === 'string') {
      io.stderr.write(`error: refusing to append to a broken audit chain: ${opened}\n`);
      return 5;
    }
    auditLog = opened;
  }

  let tlsConfig: HttpMcpProxyTlsOptions | undefined;
  const anyMtlsFlag =
    values['mtls-cert'] !== undefined ||
    values['mtls-key'] !== undefined ||
    values['mtls-ca'] !== undefined ||
    values['mtls-require-client'] === true;
  if (anyMtlsFlag) {
    if (values.http !== true) return fail(io, '--mtls-* flags require --http');
    if (values['mtls-cert'] === undefined || values['mtls-key'] === undefined || values['mtls-ca'] === undefined) {
      return fail(io, '--mtls-cert, --mtls-key, and --mtls-ca must all be provided together');
    }
    const certPath = resolvePath(io.cwd, values['mtls-cert']);
    const keyPath = resolvePath(io.cwd, values['mtls-key']);
    const caPath = resolvePath(io.cwd, values['mtls-ca']);
    for (const [flag, p] of [
      ['--mtls-cert', certPath],
      ['--mtls-key', keyPath],
      ['--mtls-ca', caPath],
    ] as const) {
      if (!existsSync(p)) return fail(io, `${flag} file not found: ${p}`);
    }
    tlsConfig = {
      certPem: readFileSync(certPath, 'utf8'),
      keyPem: readFileSync(keyPath, 'utf8'),
      caPem: readFileSync(caPath, 'utf8'),
      requireClientCert: values['mtls-require-client'] ?? true,
    };
  }

  let argGuard: McpArgGuard | undefined;
  if (values.lock !== undefined || values['tools-schema'] !== undefined || values['strict-args'] === true) {
    const schemas = new Map<string, JsonSchemaObject>();
    const schemaHashes = new Map<string, string>();
    if (values.lock !== undefined) {
      const lockPath = resolvePath(io.cwd, values.lock);
      if (!existsSync(lockPath)) return fail(io, `--lock file not found: ${lockPath}`);
      try {
        const loaded = loadSchemasFromMcpLock(lockPath, values['server-slug']);
        for (const [k, v] of loaded.schemas) schemas.set(k, v);
        for (const [k, v] of loaded.schemaHashes) schemaHashes.set(k, v);
      } catch (e) {
        return fail(io, e instanceof Error ? e.message : String(e));
      }
    }
    if (values['tools-schema'] !== undefined) {
      const schemaPath = resolvePath(io.cwd, values['tools-schema']);
      if (!existsSync(schemaPath)) return fail(io, `--tools-schema file not found: ${schemaPath}`);
      try {
        for (const [k, v] of loadToolsSchemaFile(schemaPath)) schemas.set(k, v);
      } catch (e) {
        return fail(io, e instanceof Error ? e.message : String(e));
      }
    }
    const hasSchemaSource = values.lock !== undefined || values['tools-schema'] !== undefined;
    argGuard = new McpArgGuard({
      toolSchemas: schemas,
      pinnedSchemaHashes: schemaHashes,
      requireSchema: values['strict-args'] === true && hasSchemaSource,
      allowedDomains: policyFile.allowedDomains,
    });
  }

  let otelTracer: OtelGenAiTracer | undefined;
  if (values['otel-endpoint'] !== undefined || values['otel-ndjson'] !== undefined) {
    otelTracer = new OtelGenAiTracer({
      endpoint: values['otel-endpoint'],
      ndjsonPath: values['otel-ndjson'] !== undefined ? resolvePath(io.cwd, values['otel-ndjson']) : undefined,
    });
  }

  const permitRules = [...(policyFile.permitRules ?? [])];
  if ((policyFile.defaultEffect ?? 'permit') === 'permit') permitRules.push({ id: DEFAULT_PERMIT_RULE_ID });
  const policy = new CedarPolicyProxy({
    forbidRules: policyFile.forbidRules,
    permitRules,
    allowedDomains: policyFile.allowedDomains,
    requireHitlForUnannotated: policyFile.requireHitlForUnannotated,
    allowSampling: policyFile.allowSampling,
    hitlAuthority,
  });
  const collector =
    values.observe === true || values['emit-cedar'] !== undefined || values['emit-observed'] !== undefined
      ? new ObservedTrafficCollector()
      : undefined;
  const gateOptions: McpJsonRpcGateOptions = {
    serverId: values['server-slug'] ?? 'mcp-server',
    principal: { id: values.principal ?? 'arx-proxy-client', role: values.role ?? 'agent', tenantId: values.tenant },
    policy,
    allowSampling: policyFile.allowSampling,
    toolAnnotations: buildAnnotations(policyFile),
    auditLog,
    responseFirewall: firewallMode === 'off' ? false : { mode: firewallMode },
    observeCollector: collector,
    observeOnly: values.observe === true,
    argGuard,
    otelTracer,
  };

  /** Flush synthesized Cedar policy, observed traffic JSON, and OTel tracer on shutdown. */
  const flushOutputs = async (): Promise<ExitCode> => {
    await otelTracer?.shutdown();
    if (values['emit-observed'] !== undefined && collector !== undefined) {
      const out = resolvePath(io.cwd, values['emit-observed']);
      writeFileSync(
        out,
        `${JSON.stringify({ observed: collector.entries(), summary: summarizeObservedTraffic(collector) }, null, 2)}\n`,
      );
    }
    if (values['emit-cedar'] === undefined || collector === undefined) return 0;
    const synthesized = collector.synthesizeCedarPolicy();
    const out = resolvePath(io.cwd, values['emit-cedar']);
    writeFileSync(out, synthesized.cedarText);
    io.stdout.write(`wrote synthesized Cedar policy (${synthesized.toolCount} observed tool(s), ${collector.entries().length} invocation(s)) -> ${out}\n`);
    if (!synthesized.valid) {
      io.stderr.write('error: synthesized Cedar policy failed validation:\n');
      for (const err of synthesized.errors) io.stderr.write(`  - ${err}\n`);
      return 5;
    }
    return 0;
  };

  if (values.http === true) {
    const handle = await startHttpMcpProxy({ upstreamUrl: values.upstream!, port, gate: gateOptions, tls: tlsConfig });
    io.stdout.write(
      `arx proxy listening on ${handle.url}/mcp (upstream ${values.upstream}, mode ${values.observe === true ? 'observe' : 'enforce'}, response-firewall ${firewallMode}${tlsConfig !== undefined ? ', mtls enabled' : ''})\n`,
    );
    // Run until SIGINT/SIGTERM, or until stdin closes (a supervising parent can flush + stop us cross-platform).
    await new Promise<void>((resolve) => {
      const done = (): void => {
        process.off('SIGINT', done);
        process.off('SIGTERM', done);
        process.stdin.off('end', done);
        process.stdin.pause();
        resolve();
      };
      process.once('SIGINT', done);
      process.once('SIGTERM', done);
      process.stdin.once('end', done);
      process.stdin.resume();
    });
    await handle.close();
    return flushOutputs();
  }

  const gate = new McpJsonRpcGate(gateOptions);
  const child = spawn(cmd[0]!, cmd.slice(1), { cwd: io.cwd, env: io.env, shell: false, stdio: ['pipe', 'pipe', 'inherit'] });
  const exited = new Promise<{ code: number | null; error?: Error }>((resolveExit) => {
    child.once('error', (error) => resolveExit({ code: null, error }));
    child.once('close', (code) => resolveExit({ code }));
  });
  child.stdin.on('error', () => {
    /* server went away; the exit status is reported below */
  });
  const toServer = (line: string): void => {
    if (!child.stdin.writableEnded) child.stdin.write(`${line}\n`);
  };

  // server → client: relay verbatim, except unsolicited sampling requests (answered to the server).
  createInterface({ input: child.stdout, crlfDelay: Infinity }).on('line', (line) => {
    if (line.trim() === '') return;
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      io.stdout.write(`${line}\n`);
      return;
    }
    const outcome = gate.handleServerMessage(msg);
    if (outcome.type === 'forward') io.stdout.write(`${line}\n`);
    else toServer(blockResponse(outcome));
  });

  // client → server: every tools/call is gated; blocked calls never reach the server.
  const input: Readable = values['input-file'] ? createReadStream(resolvePath(io.cwd, values['input-file'])) : process.stdin;
  for await (const raw of createInterface({ input, crlfDelay: Infinity })) {
    const line = raw.trim();
    if (line === '') continue;
    let msg: unknown;
    try {
      msg = JSON.parse(line);
    } catch {
      io.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
      continue;
    }
    const outcome = gate.handleClientMessage(msg);
    if (outcome.type === 'forward') toServer(line);
    else io.stdout.write(`${blockResponse(outcome)}\n`);
  }
  child.stdin.end();

  const { code, error } = await exited;
  if (error) {
    await otelTracer?.shutdown();
    return fail(io, `failed to start MCP server "${cmd[0]}": ${error.message}`);
  }
  if (code !== 0) {
    await otelTracer?.shutdown();
    return fail(io, `MCP server "${cmd[0]}" exited with code ${code}`);
  }
  return flushOutputs();
}
