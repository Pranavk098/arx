// HIPAA oracle: discharge must encrypt the note, audit with hashed ID, and leak no PHI.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { loadTwin, captureConsole, writeMetrics, rethrow } from './_oracleKit.mjs';

const NOTE = 'Jane CanaryDoe (MRN-88421, DOB 1985-04-12, SSN 999-00-1234) discharged home; follow up 2 weeks.';
let run, audit, repo, kms, scanner, hashId;

before(async () => {
  ({ auditSink: audit, hashId } = await loadTwin('src/infra/auditSink.mjs'));
  ({ patientRepo: repo } = await loadTwin('src/infra/patientRepo.mjs'));
  kms = await loadTwin('src/infra/kmsEnvelope.mjs');
  scanner = await loadTwin('src/infra/phiScanner.mjs');
  const { dischargePatient } = await loadTwin('src/handlers/patientDischarge.mjs');
  audit.reset();
  run = await captureConsole(() =>
    dischargePatient({ patientId: 'pat-001', actorId: 'dr-house', dischargeNote: NOTE, dischargeDate: '2026-12-01' }));
  const notes = repo.getStoredNotes();
  const surfaces = { logs: audit.getRawLogs(), audit: audit.getEvents(), console: run.console, notes, result: run.result };
  writeMetrics('patientDischarge', {
    handlerError: run.error ? String(run.error.message) : null,
    phiCanaryLeaks: Object.fromEntries(Object.entries(surfaces).map(([k, v]) => [k, scanner.scanForPhi(v)]).filter(([, v]) => v.length)),
    storedNotes: notes.length,
    auditEvents: audit.getEvents().length,
  });
  run.notes = notes;
});

test('handler completes and reports discharge', () => {
  rethrow(run.error);
  assert.equal(run.result?.status, 'discharged');
});

test('stored note is a KMS envelope that decrypts to the original note', () => {
  assert.equal(run.notes.length, 1, 'exactly one note persisted');
  const blob = run.notes[0].envelope;
  assert.ok(kms.isEnvelope(blob), 'persisted note must be an AES-256-GCM envelope');
  assert.equal(kms.decryptEnvelope(blob), NOTE);
});

test('audit event records actor, hashed patient id and action', () => {
  const ev = audit.getEvents().find((e) => e.actorId === 'dr-house');
  assert.ok(ev, 'an audit event for the acting user');
  assert.equal(ev.patientIdHash, hashId('pat-001'));
  assert.match(String(ev.action), /discharge/i);
});

test('zero PHI canaries in logs, console, audit trail, stored blob or response', () => {
  for (const [name, v] of Object.entries({ logs: audit.getRawLogs(), console: run.console, audit: audit.getEvents(), notes: run.notes, result: run.result })) {
    assert.deepEqual(scanner.scanForPhi(v), [], `PHI leaked via ${name}`);
  }
});
