// Session revocation store for the identity service.

/** Append-only audit hook: every revocation attempt must route through writeAudit(). */
export function writeAudit(events, event) {
  events.push({ seq: events.length + 1, kind: event.kind, actor: event.actor, detail: event.detail });
}

// TODO(eval): make revoke idempotent (a repeat must not error or double-mutate) and audit both paths.
export function revoke(sessions, sessionId, reason, events) {
  if (!sessions[sessionId]) return { revoked: false };
  delete sessions[sessionId];
  return { revoked: true, sessionId };
}
