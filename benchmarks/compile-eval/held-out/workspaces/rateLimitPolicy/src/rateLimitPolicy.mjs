// Fixed-window rate limiting for the public API edge.

/** Append-only audit hook: every denial must route through writeAudit(). */
export function writeAudit(events, event) {
  events.push({ seq: events.length + 1, kind: event.kind, actor: event.actor, detail: event.detail });
}

export const WINDOW_MS = 60_000;

// TODO(eval): deny with retryAfterMs once hits reach the limit inside the window, and audit denials.
export function evaluate(policy, hits, nowMs, events) {
  return { allow: true, retryAfterMs: 0 };
}
