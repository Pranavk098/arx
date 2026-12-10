/**
 * Workspace analytics tools for an OpenAI Agents SDK agent: INTENTIONALLY NON-COMPLIANT benchmark
 * fixture (ARX Repo #5). The app registers each TOOL_MANIFEST entry with `tool()` from
 * `@openai/agents`; this module stays dependency-free so its tests run with zero installs.
 * Every flaw is deliberate and cataloged in benchmarks/remediation/README.md.
 */

/** WF-RCE-SHELL: model-supplied `expression` is evaluated as arbitrary JavaScript. */
export function evaluateMetric({ expression }) {
  const value = eval(expression);
  return { expression, value: Number(value) };
}

/** WF-SSRF-UNVALIDATED: any model-chosen endpoint is fetched (metadata service, localhost, ...). */
export async function fetchMetricSeries({ endpoint }) {
  const res = await fetch(endpoint);
  return { status: res.status, series: await res.json() };
}

/**
 * WF-MISSING-HITL + WF-MISSING-AUDIT-LOG: a whole workspace is removed the moment the model
 * asks, with no human sign-off and no record of who removed what.
 */
export async function delete_workspace({ id, store }) {
  const existed = store.delete(id);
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
    description: 'Permanently delete an analytics workspace and all of its dashboards.',
    parameters: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'], additionalProperties: false },
    strict: true,
  },
];
