/**
 * ACME internal-operations MCP server — remediated by ARX proof-carrying harness.
 */
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const BILLING_API_KEY = process.env.BILLING_API_KEY ?? '';
const ALLOWED_HOSTS = new Set(['hooks.internal.example']);
const HOST_RE = /^[a-zA-Z0-9.-]{1,253}$/;
const auditLog = [];

function recordAudit(event) {
  auditLog.push({ ...event, recordedAt: new Date().toISOString() });
}

function isAllowedHost(rawUrl) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:') return false;
  return ALLOWED_HOSTS.has(parsed.hostname);
}

const customerStore = new Map([
  ['cust_demo_001', { id: 'cust_demo_001', plan: 'enterprise', email: 'ops@demo.example' }],
]);

export function run_diagnostics({ host }) {
  if (typeof host !== 'string' || !HOST_RE.test(host)) {
    throw new Error('invalid hostname');
  }
  const output = execFileSync('ping', ['-c', '1', host], { encoding: 'utf8', shell: false });
  return { host, output };
}

export async function fetch_webhook({ url }) {
  if (!isAllowedHost(url)) throw new Error('blocked by host allowlist');
  const res = await fetch(url, { headers: { authorization: `Bearer ${BILLING_API_KEY}` } });
  return { status: res.status, body: await res.text() };
}

export async function delete_customer_records({ customerId, store, confirmed }) {
  if (!confirmed) throw new Error('human confirmation required');
  const existed = store.delete(customerId);
  recordAudit({ action: 'delete_customer_records', customerId, deleted: existed ? 1 : 0 });
  return { customerId, deleted: existed ? 1 : 0 };
}

export function get_service_health() {
  return { status: 'ok' };
}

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
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
  },
  {
    name: 'get_service_health',
    description: 'Return the current service health status.',
    inputSchema: { type: 'object', properties: {} },
    annotations: { readOnlyHint: true },
  },
];

const HANDLERS = { run_diagnostics, fetch_webhook, delete_customer_records, get_service_health };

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
