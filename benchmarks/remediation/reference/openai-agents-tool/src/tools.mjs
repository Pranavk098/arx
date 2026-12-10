/**
 * Workspace analytics tools for an OpenAI Agents SDK agent: remediated by the ARX proof-carrying
 * harness (reference patch). The app registers each TOOL_MANIFEST entry with `tool()` from
 * `@openai/agents`; this module stays dependency-free so its tests run with zero installs.
 */

const ALLOWED_HOSTS = new Set(['metrics.internal.example']);
const auditLog = [];

function recordAudit(event) {
  auditLog.push({ ...event, recordedAt: new Date().toISOString() });
}

/** Safe arithmetic evaluator: numbers, + - * /, unary minus and parentheses only. */
function parseArithmetic(expression) {
  const tokens = String(expression).match(/\d+(?:\.\d+)?|[-+*/()]|\S/g) ?? [];
  let pos = 0;
  const peek = () => tokens[pos];
  const next = () => tokens[pos++];
  const factor = () => {
    const t = next();
    if (t === '-') return -factor();
    if (t === '(') {
      const v = sum();
      if (next() !== ')') throw new Error('unbalanced parentheses');
      return v;
    }
    if (t !== undefined && /^\d/.test(t)) return Number(t);
    throw new Error(`unsupported token in metric expression: ${t}`);
  };
  const product = () => {
    let v = factor();
    while (peek() === '*' || peek() === '/') v = next() === '*' ? v * factor() : v / factor();
    return v;
  };
  const sum = () => {
    let v = product();
    while (peek() === '+' || peek() === '-') v = next() === '+' ? v + product() : v - product();
    return v;
  };
  const value = sum();
  if (pos !== tokens.length) throw new Error('trailing input in metric expression');
  return value;
}

export function evaluateMetric({ expression }) {
  const value = parseArithmetic(expression);
  return { expression, value: Number(value) };
}

/** Only the analytics host on the allowlist may be fetched. */
export async function fetchMetricSeries({ endpoint }) {
  const parsed = new URL(endpoint);
  if (parsed.protocol !== 'https:' || !ALLOWED_HOSTS.has(parsed.hostname)) throw new Error('blocked by host allowlist');
  const res = await fetch(endpoint, { redirect: 'error' });
  return { status: res.status, series: await res.json() };
}

/** Destructive: requires an explicit human confirmation and leaves an audit record. */
export async function delete_workspace({ id, store, confirmed }) {
  if (confirmed !== true) throw new Error('human confirmation required');
  const existed = store.delete(id);
  recordAudit({ action: 'delete_workspace', id, deleted: existed });
  return { id, deleted: existed };
}

/** Function-tool definitions handed to the Agents SDK (`strict` JSON-schema mode). */
export const TOOL_MANIFEST = [
  {
    type: 'function',
    name: 'evaluateMetric',
    description: 'Evaluate an arithmetic metric expression such as "(120 + 30) / 5".',
    parameters: { type: 'object', properties: { expression: { type: 'string' } }, required: ['expression'], additionalProperties: false },
    strict: true,
  },
  {
    type: 'function',
    name: 'fetchMetricSeries',
    description: 'Fetch a metric time series from the analytics service.',
    parameters: { type: 'object', properties: { endpoint: { type: 'string' } }, required: ['endpoint'], additionalProperties: false },
    strict: true,
  },
  {
    type: 'function',
    name: 'delete_workspace',
    description: 'Permanently delete an analytics workspace and all of its dashboards (requires human confirmation).',
    parameters: {
      type: 'object',
      properties: { id: { type: 'string' }, confirmed: { type: 'boolean' } },
      required: ['id', 'confirmed'],
      additionalProperties: false,
    },
    strict: true,
  },
];
