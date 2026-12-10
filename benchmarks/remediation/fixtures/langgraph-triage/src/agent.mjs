/**
 * Support-ticket triage agent (LangGraph-style state graph): INTENTIONALLY NON-COMPLIANT
 * benchmark fixture (ARX Repo #3). Every flaw is deliberate and cataloged in
 * benchmarks/remediation/README.md. All credentials and hosts are fake, inert placeholders.
 */

// WF-HARDCODED-SECRET: ticketing key committed to source instead of the environment.
const TICKETS_API_KEY = 'sk-demo-not-real-00000000000000000000';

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

/** `lookup` node: WF-SSRF-UNVALIDATED, any model-chosen ticket URL is fetched with the key attached. */
export async function lookupTicket(ticketUrl) {
  const res = await fetch(ticketUrl, { headers: { 'x-tickets-key': TICKETS_API_KEY } });
  return res.json();
}

/**
 * Drives the compiled graph until it reports `done`.
 * WF-UNBOUNDED-AGENT-LOOP: no step cap, so a model that never emits `done` spins forever.
 */
export async function runTriageLoop(graph, initialState) {
  let state = initialState;
  while (true) {
    const step = await graph.invoke(state);
    state = step.state;
    if (step.done) return state;
  }
}
