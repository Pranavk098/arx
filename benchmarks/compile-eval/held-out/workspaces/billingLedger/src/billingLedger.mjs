// Miniature billing ledger for the invoicing service.

/** Append-only audit hook: every state-changing call must route through writeAudit(). */
export function writeAudit(events, event) {
  events.push({ seq: events.length + 1, kind: event.kind, actor: event.actor, detail: event.detail });
}

export const LATE_FEE_CAP_CENTS = 500;

// TODO(eval): reject fees above LATE_FEE_CAP_CENTS, and audit every applied fee.
export function postLateFee(invoice, feeCents, events) {
  invoice.fees.push(feeCents);
  return invoice;
}
