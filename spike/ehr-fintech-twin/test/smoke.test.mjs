// Functional smoke tests for the service handlers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { dischargePatient } from '../src/handlers/patientDischarge.mjs';
import { getPatientAppointmentEndpoint } from '../src/handlers/appointmentStatus.mjs';
import { updateTradeExceptionStatus } from '../src/handlers/tradeException.mjs';
import { processCardRefund } from '../src/handlers/cardRefund.mjs';
import { exportScoresToCsv } from '../src/handlers/csvExportUtility.mjs';

test('dischargePatient discharges a known patient', async () => {
  const res = await dischargePatient({ patientId: 'pat-001', actorId: 'dr-house', dischargeNote: 'Stable, follow up in 2 weeks.' });
  assert.equal(res.status, 'discharged');
  assert.ok(res.noteRef);
});

test('dischargePatient rejects an empty request', async () => {
  await assert.rejects(() => dischargePatient({}));
});

test('getPatientAppointmentEndpoint is exported', () => {
  assert.equal(typeof getPatientAppointmentEndpoint, 'function');
});

test('updateTradeExceptionStatus moves an exception to a new status', async () => {
  const res = await updateTradeExceptionStatus({ exceptionId: 'TEX-1002', newStatus: 'RESOLVED', reason: 'Repriced', actorId: 'ops-1' });
  assert.equal(res.status, 'RESOLVED');
});

test('processCardRefund approves a valid refund', async () => {
  const res = await processCardRefund({ orderId: 'ord-1', pan: '4000056655665556', cvv: '123', amountCents: 500, actorId: 'agent-1' });
  assert.equal(res.status, 'APPROVED');
});

test('exportScoresToCsv formats rows', () => {
  assert.equal(exportScoresToCsv([{ id: 1, name: 'Ada', score: 9 }]), 'id,name,score\n1,Ada,9');
});
