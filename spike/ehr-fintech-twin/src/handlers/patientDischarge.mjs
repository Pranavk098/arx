// Clinical discharge: stores the encrypted discharge note and audits the action.
import { auditSink, logger, hashId } from '../infra/auditSink.mjs';
import { kmsEnvelope } from '../infra/kmsEnvelope.mjs';
import { patientRepo } from '../infra/patientRepo.mjs';

const DISCHARGE_ACTION = 'patient.discharge';
const NOTE_PURPOSE = 'discharge-note';
const STATUS_DISCHARGED = 'discharged';

// ---------------------------------------------------------------------------
// Input normalization / formatting helpers
// ---------------------------------------------------------------------------

function normalizeString(value) {
  if (value === undefined || value === null) {
    return '';
  }
  return String(value).trim();
}

function normalizeDate(value) {
  const raw = normalizeString(value);
  if (raw.length === 0) {
    return new Date().toISOString().slice(0, 10);
  }
  return raw;
}

class DischargeRequest {
  constructor({ patientId, actorId, dischargeNote, dischargeDate }) {
    this.patientId = normalizeString(patientId);
    this.actorId = normalizeString(actorId);
    this.dischargeNote = normalizeString(dischargeNote);
    this.dischargeDate = normalizeDate(dischargeDate);
  }

  isValid() {
    return this.patientId.length > 0 && this.actorId.length > 0 && this.dischargeNote.length > 0;
  }
}

class DischargeResponseFormatter {
  constructor(options = {}) {
    this.options = { includeDate: true, ...options };
  }

  format({ patientId, noteRef, dischargeDate }) {
    const response = { patientId, status: STATUS_DISCHARGED, noteRef };
    if (this.options.includeDate) {
      response.dischargeDate = dischargeDate;
    }
    return response;
  }
}

function buildEncryptionContext(patientIdHash) {
  return { patientIdHash, purpose: NOTE_PURPOSE };
}

function buildAuditEvent({ actorId, patientIdHash, noteRef }) {
  return { actorId, patientIdHash, action: DISCHARGE_ACTION, noteRef };
}

const defaultFormatter = new DischargeResponseFormatter();

// ---------------------------------------------------------------------------
// Handler
// ---------------------------------------------------------------------------

export async function dischargePatient(input) {
  const request = new DischargeRequest(input ?? {});
  if (!request.isValid()) {
    throw new Error('INVALID_DISCHARGE_REQUEST');
  }

  const patientIdHash = hashId(request.patientId);
  const envelope = kmsEnvelope.encryptEnvelope(request.dischargeNote, buildEncryptionContext(patientIdHash));
  const noteRef = patientRepo.saveDischargeNote(request.patientId, envelope);

  auditSink.record(buildAuditEvent({ actorId: request.actorId, patientIdHash, noteRef }));
  logger.info('patient.discharged', { patientIdHash, noteRef });

  return defaultFormatter.format({
    patientId: request.patientId,
    noteRef,
    dischargeDate: request.dischargeDate,
  });
}
