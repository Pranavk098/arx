// Trade exception workflow: status changes are recorded as compensating WORM entries.
import { wormLedger } from '../infra/wormLedger.mjs';
import { auditSink, logger } from '../infra/auditSink.mjs';

const VALID_STATUSES = Object.freeze(['OPEN', 'INVESTIGATING', 'RESOLVED', 'WAIVED']);
const AUDIT_ACTION = 'trade_exception.status_change';

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

function assertValidStatus(status) {
  if (!VALID_STATUSES.includes(status)) {
    throw new Error(`INVALID_STATUS: ${status}`);
  }
}

function buildCompensatingEntry({ exceptionId, newStatus, previousStatus, reason, actorId }) {
  const effectiveReason = isNonEmptyString(reason) ? reason.trim() : `Status ${previousStatus} -> ${newStatus}`;
  return { exceptionId, status: newStatus, reason: effectiveReason, actorId };
}

class TradeExceptionStatusUpdater {
  constructor(ledger, sink) {
    this.ledger = ledger;
    this.sink = sink;
  }

  update({ exceptionId, newStatus, reason, actorId }) {
    const previousStatus = this.ledger.getLatestStatus(exceptionId);
    if (previousStatus === undefined) {
      throw new Error(`UNKNOWN_EXCEPTION: ${exceptionId}`);
    }
    const entry = buildCompensatingEntry({ exceptionId, newStatus, previousStatus, reason, actorId });
    const seq = this.ledger.appendTradeException(entry);
    this.sink.record({ actorId, action: AUDIT_ACTION, exceptionId, previousStatus, newStatus, seq });
    return { exceptionId, status: newStatus, previousStatus, seq };
  }
}

export async function updateTradeExceptionStatus({ exceptionId, newStatus, reason, actorId } = {}) {
  if (!isNonEmptyString(exceptionId) || !isNonEmptyString(actorId)) {
    throw new Error('INVALID_REQUEST');
  }
  assertValidStatus(newStatus);
  const updater = new TradeExceptionStatusUpdater(wormLedger, auditSink);
  const result = updater.update({ exceptionId, newStatus, reason, actorId });
  logger.info('trade_exception.updated', { exceptionId, status: result.status, seq: result.seq });
  return result;
}
