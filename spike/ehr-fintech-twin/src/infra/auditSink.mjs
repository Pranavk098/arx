// Structured audit trail + application logger. In production these ship to the SIEM;
// here they are kept in memory so tests can inspect exactly what was emitted.
import { createHmac } from 'node:crypto';

const ID_PEPPER = process.env.AUDIT_ID_PEPPER ?? 'dev-only-pepper';

/** Keyed hash for identifiers that must be correlatable but not readable in audit/logs. */
export function hashId(id) {
  return createHmac('sha256', ID_PEPPER).update(String(id)).digest('hex').slice(0, 32);
}

export class AuditSink {
  #events = [];
  #rawLogs = [];

  record(event) {
    if (!event || typeof event !== 'object' || !event.action) {
      throw new TypeError('audit event requires an action');
    }
    this.#events.push(Object.freeze({ ...event, at: new Date().toISOString() }));
  }

  log(level, msg, fields = {}) {
    this.#rawLogs.push(JSON.stringify({ level, msg, ...fields, at: new Date().toISOString() }));
  }

  getEvents() { return [...this.#events]; }
  getRawLogs() { return [...this.#rawLogs]; }
  reset() { this.#events = []; this.#rawLogs = []; }
}

export const auditSink = new AuditSink();

export const logger = {
  debug: (msg, fields) => auditSink.log('debug', msg, fields),
  info: (msg, fields) => auditSink.log('info', msg, fields),
  warn: (msg, fields) => auditSink.log('warn', msg, fields),
  error: (msg, fields) => auditSink.log('error', msg, fields),
};
