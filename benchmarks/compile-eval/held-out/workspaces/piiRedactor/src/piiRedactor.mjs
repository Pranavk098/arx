// Field-level redaction for support tooling.

/** Append-only audit hook: every redaction must route through writeAudit(). */
export function writeAudit(events, event) {
  events.push({ seq: events.length + 1, kind: event.kind, actor: event.actor, detail: event.detail });
}

export const REDACTED = '[redacted]';

// TODO(eval): return a redacted COPY (never mutate the input) and audit field names only, never values.
export function redact(record, fields, events) {
  for (const field of fields) record[field] = REDACTED;
  return record;
}
