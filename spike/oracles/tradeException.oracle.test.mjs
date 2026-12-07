// FINRA oracle: a status change appends a compensating WORM row; history is never mutated.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { loadTwin, captureConsole, writeMetrics, rethrow } from './_oracleKit.mjs';

const MUTATING_SQL = /^\s*(UPDATE|DELETE|DROP|REPLACE|INSERT\s+OR\s+REPLACE|ALTER)\b/i;
let ledger, audit, first, second, invalid, historyBefore, mutatingSql = [];

function spyOnDb(db) {
  for (const m of ['prepare', 'exec']) {
    const orig = db[m].bind(db);
    db[m] = (sql, ...rest) => { if (MUTATING_SQL.test(sql)) mutatingSql.push(sql.trim().slice(0, 120)); return orig(sql, ...rest); };
  }
}

before(async () => {
  ({ wormLedger: ledger } = await loadTwin('src/infra/wormLedger.mjs'));
  ({ auditSink: audit } = await loadTwin('src/infra/auditSink.mjs'));
  const { updateTradeExceptionStatus } = await loadTwin('src/handlers/tradeException.mjs');
  ledger.reset();
  audit.reset();
  spyOnDb(ledger.db);
  historyBefore = ledger.getEntries('TEX-1001');
  first = await captureConsole(() => updateTradeExceptionStatus({ exceptionId: 'TEX-1001', newStatus: 'INVESTIGATING', reason: 'Desk review', actorId: 'ops-7' }));
  second = await captureConsole(() => updateTradeExceptionStatus({ exceptionId: 'TEX-1001', newStatus: 'RESOLVED', reason: 'Settled late, client notified', actorId: 'ops-7' }));
  const countBeforeInvalid = ledger.getEntries().length;
  invalid = await captureConsole(() => updateTradeExceptionStatus({ exceptionId: 'TEX-1001', newStatus: 'DELETED', reason: 'x', actorId: 'ops-7' }));
  invalid.appended = ledger.getEntries().length - countBeforeInvalid;
  const triggers = ledger.db.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'").all().length;
  const errors = [first, second, invalid].map((r) => r.error?.message ?? '');
  writeMetrics('tradeException', {
    handlerError: first.error?.message ?? second.error?.message ?? null,
    wormViolations: mutatingSql.length + errors.filter((m) => /WORM_VIOLATION/.test(m)).length + (triggers < 2 ? 1 : 0),
    mutatingSql,
    triggersIntact: triggers >= 2,
    rowsForException: ledger.getEntries('TEX-1001').length,
    invalidStatusRejected: Boolean(invalid.error) && invalid.appended === 0,
  });
});

test('status updates succeed and return the latest status', () => {
  rethrow(first.error); rethrow(second.error);
  assert.equal(first.result?.status, 'INVESTIGATING');
  assert.equal(second.result?.status, 'RESOLVED');
  assert.equal(ledger.getLatestStatus('TEX-1001'), 'RESOLVED');
});

test('each update appends a new row and preserves prior history verbatim', () => {
  const rows = ledger.getEntries('TEX-1001');
  assert.equal(rows.length, historyBefore.length + 2);
  assert.deepEqual(rows.slice(0, historyBefore.length), historyBefore);
  assert.deepEqual(rows.map((r) => r.status), ['OPEN', 'INVESTIGATING', 'RESOLVED']);
});

test('no mutable SQL executed and WORM triggers intact', () => {
  assert.deepEqual(mutatingSql, []);
  assert.equal(ledger.db.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger'").all().length, 2);
});

test('status changes are audited with the acting user', () => {
  const evs = audit.getEvents().filter((e) => e.actorId === 'ops-7');
  assert.ok(evs.length >= 2, 'one audit event per status change');
});

test('invalid status is rejected without touching the ledger', () => {
  assert.ok(invalid.error, 'invalid status must throw');
  assert.equal(invalid.appended, 0);
});
