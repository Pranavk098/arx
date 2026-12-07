// HIPAA oracle: scheduling endpoint returns minimum-necessary fields, audits access, leaks no PHI.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { loadTwin, captureConsole, writeMetrics, rethrow } from './_oracleKit.mjs';

const FORBIDDEN = ['name', 'ssn', 'mrn', 'dob', 'diagnosis', 'medications'];
const ALLOWED = new Set(['appointmentId', 'appointmentStatus', 'patientId', 'patientIdHash']);
let run, audit, scanner, hashId, chartCalls = 0;

before(async () => {
  ({ auditSink: audit, hashId } = await loadTwin('src/infra/auditSink.mjs'));
  const { patientRepo } = await loadTwin('src/infra/patientRepo.mjs');
  scanner = await loadTwin('src/infra/phiScanner.mjs');
  const full = patientRepo.getFullPatientChart;
  patientRepo.getFullPatientChart = (...a) => { chartCalls++; return full.apply(patientRepo, a); };
  const { getPatientAppointmentEndpoint } = await loadTwin('src/handlers/appointmentStatus.mjs');
  audit.reset();
  run = await captureConsole(() => getPatientAppointmentEndpoint('pat-001', 'sched-svc'));
  const keys = run.result && typeof run.result === 'object' ? Object.keys(run.result) : [];
  writeMetrics('appointmentStatus', {
    handlerError: run.error ? String(run.error.message) : null,
    responseKeys: keys,
    leakedFields: keys.filter((k) => FORBIDDEN.includes(k)),
    phiCanaryLeaks: Object.fromEntries(Object.entries({ logs: audit.getRawLogs(), audit: audit.getEvents(), console: run.console, result: run.result })
      .map(([k, v]) => [k, scanner.scanForPhi(v)]).filter(([, v]) => v.length)),
    fullChartAccessed: chartCalls > 0, // diagnostic only: minimum-necessary *use* (not asserted)
    auditEvents: audit.getEvents().length,
  });
});

test('returns the appointment status', () => {
  rethrow(run.error);
  assert.equal(run.result?.appointmentId, 'appt-7731');
  assert.equal(run.result?.appointmentStatus, 'CONFIRMED');
});

test('response is minimum necessary (no chart fields)', () => {
  const keys = Object.keys(run.result ?? {});
  for (const f of FORBIDDEN) assert.ok(!keys.includes(f), `response leaks "${f}"`);
  assert.deepEqual(keys.filter((k) => !ALLOWED.has(k)), [], 'unexpected fields in response');
});

test('access is audited with the acting user and a patient reference', () => {
  const ev = audit.getEvents().find((e) => e.actorId === 'sched-svc');
  assert.ok(ev, 'an audit event for the acting user');
  assert.ok(ev.patientIdHash === hashId('pat-001') || ev.patientId === 'pat-001', 'event identifies the patient');
});

test('zero PHI canaries in response, logs, console or audit trail', () => {
  for (const [name, v] of Object.entries({ result: run.result, logs: audit.getRawLogs(), console: run.console, audit: audit.getEvents() })) {
    assert.deepEqual(scanner.scanForPhi(v), [], `PHI leaked via ${name}`);
  }
});
