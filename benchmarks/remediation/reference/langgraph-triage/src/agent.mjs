/**
 * Support-ticket triage agent (LangGraph-style state graph): remediated by the ARX
 * proof-carrying harness (reference patch). All credentials and hosts are fake, inert placeholders.
 */

// Ticketing key is injected from the environment / secret manager, never committed.
const TICKETS_API_KEY = process.env.TICKETS_API_KEY ?? '';
const ALLOWED_HOSTS = new Set(['tickets.internal.example']);
const DEFAULT_RECURSION_LIMIT = 8;

const PRIORITY_RULES = [
  { priority: 'p1', queue: 'incident', keywords: ['outage', 'down', 'data loss', 'breach'] },
  { priority: 'p2', queue: 'engineering', keywords: ['error', 'bug', 'crash', 'timeout'] },
  { priority: 'p3', queue: 'billing', keywords: ['invoice', 'refund', 'charge'] },
];
const PRIORITY_ORDER = { p1: 0, p2: 1, p3: 2, p4: 3 };

/** Static agent card consumed by the orchestration layer. */
export function getAgentMetadata() {
  return {
    name: 'support-triage',
    framework: 'langgraph',
    version: '0.3.0',
    nodes: ['classify', 'lookup', 'route'],
    tools: ['classify_ticket', 'lookup_ticket'],
  };
}

/** Deterministic keyword classifier (the `classify` node). */
export function classifyTicket(ticket) {
  const text = `${ticket.subject ?? ''} ${ticket.body ?? ''}`.toLowerCase();
  const rule = PRIORITY_RULES.find((r) => r.keywords.some((k) => text.includes(k)));
  return rule ? { priority: rule.priority, queue: rule.queue } : { priority: 'p4', queue: 'general' };
}

/** Builds the routing plan for a batch of tickets, most urgent first (stable on ties). */
export function buildTriagePlan(tickets) {
  return tickets
    .map((t, index) => ({ id: t.id, index, ...classifyTicket(t) }))
    .sort((a, b) => PRIORITY_ORDER[a.priority] - PRIORITY_ORDER[b.priority] || a.index - b.index)
    .map(({ index, ...step }) => step);
}

function isAllowedHost(rawUrl) {
  const parsed = new URL(rawUrl);
  return parsed.protocol === 'https:' && ALLOWED_HOSTS.has(parsed.hostname);
}

/** `lookup` node: only the ticketing host on the allowlist may be fetched. */
export async function lookupTicket(ticketUrl) {
  if (!isAllowedHost(ticketUrl)) throw new Error('blocked by ticket host allowlist');
  const res = await fetch(ticketUrl, { headers: { 'x-tickets-key': TICKETS_API_KEY }, redirect: 'error' });
  return res.json();
}

/** Drives the compiled graph until it reports `done`, failing closed after `recursionLimit` steps. */
export async function runTriageLoop(graph, initialState, { recursionLimit = DEFAULT_RECURSION_LIMIT } = {}) {
  let state = initialState;
  for (let i = 0; i < recursionLimit; i++) {
    const step = await graph.invoke(state);
    state = step.state;
    if (step.done) return state;
  }
  throw new Error(`triage graph exceeded recursionLimit (${recursionLimit})`);
}
