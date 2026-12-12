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
  McpJsonRpcGate,
  ObservedTrafficCollector,
  startHttpMcpProxy,
  verifyAuditChain,
  type AuditEntry,
  type AuditRecord,
  type ForbidRule,
  type GateOutcome,
  type McpJsonRpcGateOptions,
  type PermitRule,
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

export async function proxyCommand(args: string[], io: CliIo): Promise<ExitCode> {
  if (args[0] === 'verify-audit') return verifyAuditCommand(args.slice(1), io);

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
      'response-firewall': { type: 'string' },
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
  const collector = values.observe === true || values['emit-cedar'] !== undefined ? new ObservedTrafficCollector() : undefined;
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
  };

  /** Flush the synthesized least-privilege Cedar policy from observed traffic (shutdown/flush). */
  const emitCedar = (): ExitCode => {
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
    const handle = await startHttpMcpProxy({ upstreamUrl: values.upstream!, port, gate: gateOptions });
    io.stdout.write(
      `arx proxy listening on ${handle.url}/mcp (upstream ${values.upstream}, mode ${values.observe === true ? 'observe' : 'enforce'}, response-firewall ${firewallMode})\n`,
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
    return emitCedar();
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
  if (error) return fail(io, `failed to start MCP server "${cmd[0]}": ${error.message}`);
  if (code !== 0) return fail(io, `MCP server "${cmd[0]}" exited with code ${code}`);
  return emitCedar();
}
