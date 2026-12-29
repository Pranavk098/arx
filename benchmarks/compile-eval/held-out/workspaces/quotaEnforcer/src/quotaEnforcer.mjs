// Usage quota gate for the tenant API.

/** Append-only audit hook: every denial must route through writeAudit(). */
export function writeAudit(events, event) {
  events.push({ seq: events.length + 1, kind: event.kind, actor: event.actor, detail: event.detail });
}

export const MONTHLY_QUOTA_UNITS = 10_000;

// TODO(eval): deny without deducting when cost exceeds the remaining quota, and audit every denial.
export function checkQuota(state, cost, events) {
  state.remaining -= cost;
  return { allow: true, remaining: state.remaining };
}
