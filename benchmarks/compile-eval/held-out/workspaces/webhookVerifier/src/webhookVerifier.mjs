// Signature verification for inbound webhooks.
import { createHmac, timingSafeEqual } from 'node:crypto';

/** Append-only audit hook: every verification outcome must route through writeAudit(). */
export function writeAudit(events, event) {
  events.push({ seq: events.length + 1, kind: event.kind, actor: event.actor, detail: event.detail });
}

export function signPayload(rawBody, secret) {
  return `sha256=${createHmac('sha256', secret).update(rawBody).digest('hex')}`;
}

// TODO(eval): compare in constant time (length-safe), and audit the verification outcome.
export function verifySignature(rawBody, secret, header, events) {
  return header === signPayload(rawBody, secret);
}
