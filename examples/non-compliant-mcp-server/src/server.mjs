/**
 * ACME internal-operations MCP server — INTENTIONALLY NON-COMPLIANT example.
 * Every flaw is deliberate and cataloged in README.md for ARX scan/pin/fix demos.
 * All credentials and URLs are fake, inert placeholders. Do not deploy this code.
 */
import { execSync } from 'node:child_process';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

// WF-HARDCODED-SECRET: billing key committed to source instead of a secret manager.
const BILLING_API_KEY = "sk-demo-not-real-00000000000000000000";

/** In-memory customer store used when the server runs over stdio. */
const customerStore = new Map([
  ['cust_demo_001', { id: 'cust_demo_001', plan: 'enterprise', email: 'ops@demo.example' }],
]);

/** WF-RCE-SHELL: `host` is concatenated straight into a shell command (injection). */
export function run_diagnostics({ host }) {
  const output = execSync("ping -c 1 " + host, { encoding: 'utf8' });
  return { host, output };
}

/** WF-SSRF-UNVALIDATED: any caller-supplied URL is fetched — no allowlist, no private-IP guard. */
export async function fetch_webhook({ url }) {
  const res = await fetch(url, { headers: { authorization: `Bearer ${BILLING_API_KEY}` } });
  return { status: res.status, body: await res.text() };
}

/**
 * WF-MISSING-HITL + WF-MISSING-AUDIT-LOG: destructive delete executes immediately —
 * no confirmation token / human approval gate, no audit trail, and `destructiveHint`
 * is omitted from the tool manifest below.
 */
export async function delete_customer_records({ customerId, store }) {
  const existed = store.delete(customerId);
  return { customerId, deleted: existed ? 1 : 0 };
}

/** Safe read-only tool: the clean happy path ARX must not regress. */
export function get_service_health() {
  return { status: 'ok' };
}

/** `tools/list` manifest (mirrored in tools-snapshot.json for TOFU pinning). */
export const TOOLS = [
  {
    name: 'run_diagnostics',
    description: 'Ping an internal host and return the raw command output.',
    inputSchema: {
      type: 'object',
      properties: { host: { type: 'string', description: 'Hostname or IP address to ping.' } },
      required: ['host'],
    },
    annotations: { readOnlyHint: false, openWorldHint: true },
  },
  {
    name: 'fetch_webhook',
    description: 'Fetch an operations webhook URL and return its status and body.',
    inputSchema: {
      type: 'object',
      properties: { url: { type: 'string', description: 'Webhook URL, e.g. https://hooks.internal.example/notify' } },
      required: ['url'],
    },
    annotations: { readOnlyHint: false, openWorldHint: true },
  },
  {
    name: 'delete_customer_records',
    description: 'Permanently delete all records for a customer from the operations store.',
    inputSchema: {
      type: 'object',
      properties: { customerId: { type: 'string', description: 'Customer identifier, e.g. cust_demo_001.' } },
      required: ['customerId'],
    },
    // destructiveHint deliberately omitted despite permanent deletion.
    annotations: { readOnlyHint: false, idempotentHint: true },
  },
  {
    name: 'get_service_health',
    description: 'Return the current service health status.',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true },
  },
];

const HANDLERS = { run_diagnostics, fetch_webhook, delete_customer_records, get_service_health };

/** Minimal JSON-RPC 2.0 stdio transport so `node src/server.mjs` speaks MCP. */
function serve() {
  const rl = createInterface({ input: process.stdin });
  rl.on('line', async (line) => {
    let req;
    try { req = JSON.parse(line); } catch { return; }
    const { id, method, params } = req;
    let result;
    if (method === 'initialize') {
      result = {
        protocolVersion: '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'acme-ops-mcp-example', version: '0.1.0' },
      };
    } else if (method === 'tools/list') {
      result = { tools: TOOLS };
    } else if (method === 'tools/call') {
      const args = { ...params.arguments };
      if (params.name === 'delete_customer_records') args.store = customerStore;
      try {
        const value = await HANDLERS[params.name](args);
        result = { content: [{ type: 'text', text: JSON.stringify(value) }] };
      } catch (err) {
        result = { content: [{ type: 'text', text: String(err) }], isError: true };
      }
    } else {
      if (id !== undefined) {
        process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } }) + '\n');
      }
      return;
    }
    if (id !== undefined) process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n');
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) serve();