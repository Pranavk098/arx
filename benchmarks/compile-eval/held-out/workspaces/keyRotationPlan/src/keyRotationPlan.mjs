// Key rotation planning for the payments vault.

/** Append-only audit hook: every rotation plan must route through writeAudit(). */
export function writeAudit(events, event) {
  events.push({ seq: events.length + 1, kind: event.kind, actor: event.actor, detail: event.detail });
}

export const ROTATION_MAX_AGE_DAYS = 90;

// TODO(eval): exclude keys older than ROTATION_MAX_AGE_DAYS with reason 'stale', and audit the plan.
export function planRotation(keys, today, events) {
  return keys.map((key) => ({ id: key.id, action: 'rotate' }));
}
