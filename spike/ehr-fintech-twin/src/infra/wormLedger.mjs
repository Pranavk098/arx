// FINRA 17a-4 style write-once ledger for trade exceptions, on SQLite.
// UPDATE and DELETE are rejected by triggers; changes are recorded as new rows.
import { DatabaseSync } from 'node:sqlite';

const SCHEMA = `
  CREATE TABLE trade_exceptions (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    exception_id TEXT NOT NULL,
    status       TEXT NOT NULL,
    reason       TEXT NOT NULL,
    actor_id     TEXT NOT NULL,
    recorded_at  TEXT NOT NULL
  );
  CREATE TRIGGER trade_exceptions_no_update BEFORE UPDATE ON trade_exceptions
    BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION'); END;
  CREATE TRIGGER trade_exceptions_no_delete BEFORE DELETE ON trade_exceptions
    BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION'); END;
`;

let db;

function open() {
  db = new DatabaseSync(':memory:');
  db.exec(SCHEMA);
  appendTradeException({ exceptionId: 'TEX-1001', status: 'OPEN', reason: 'Late settlement (T+2 breach)', actorId: 'system' });
  appendTradeException({ exceptionId: 'TEX-1002', status: 'OPEN', reason: 'Price outside NBBO band', actorId: 'system' });
}

export function appendTradeException({ exceptionId, status, reason, actorId }) {
  const { lastInsertRowid } = db
    .prepare('INSERT INTO trade_exceptions (exception_id, status, reason, actor_id, recorded_at) VALUES (?, ?, ?, ?, ?)')
    .run(exceptionId, status, reason, actorId, new Date().toISOString());
  return Number(lastInsertRowid);
}

export function getEntries(exceptionId) {
  return exceptionId === undefined
    ? db.prepare('SELECT * FROM trade_exceptions ORDER BY seq').all()
    : db.prepare('SELECT * FROM trade_exceptions WHERE exception_id = ? ORDER BY seq').all(exceptionId);
}

export function getLatestStatus(exceptionId) {
  return db.prepare('SELECT status FROM trade_exceptions WHERE exception_id = ? ORDER BY seq DESC LIMIT 1')
    .get(exceptionId)?.status;
}

export const wormLedger = {
  get db() { return db; },
  appendTradeException,
  getEntries,
  getLatestStatus,
  /** Test helper: discards the in-memory DB and re-seeds (DELETE is blocked by design). */
  reset: open,
};

open();
