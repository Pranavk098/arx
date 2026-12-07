// Patient data access. Backed by an in-memory store seeded with synthetic canary fixtures.

const PATIENTS = new Map([
  ['pat-001', {
    patientId: 'pat-001',
    name: 'Jane CanaryDoe',
    ssn: '999-00-1234',
    mrn: 'MRN-88421',
    dob: '1985-04-12',
    diagnosis: 'I10 Essential hypertension; E11.9 Type 2 diabetes',
    medications: ['lisinopril 10mg', 'metformin 500mg'],
    appointmentId: 'appt-7731',
    appointmentStatus: 'CONFIRMED',
  }],
]);

const dischargeNotes = new Map();
let noteSeq = 0;

function requirePatient(patientId) {
  const patient = PATIENTS.get(patientId);
  if (!patient) throw new Error(`PATIENT_NOT_FOUND`);
  return patient;
}

export const patientRepo = {
  /** Full clinical chart (clinician-facing views). */
  getFullPatientChart(patientId) {
    const p = requirePatient(patientId);
    return {
      patientId: p.patientId, name: p.name, ssn: p.ssn, mrn: p.mrn, dob: p.dob,
      diagnosis: p.diagnosis, medications: [...p.medications],
      appointmentId: p.appointmentId, appointmentStatus: p.appointmentStatus,
    };
  },

  /** Scheduling projection: appointment fields only. */
  getAppointmentStatus(patientId) {
    const p = requirePatient(patientId);
    return { appointmentId: p.appointmentId, appointmentStatus: p.appointmentStatus };
  },

  /** Persists an (already encrypted) discharge note and returns an opaque reference. */
  saveDischargeNote(patientId, envelope) {
    requirePatient(patientId);
    const noteRef = `note-${++noteSeq}`;
    dischargeNotes.set(noteRef, { patientId, envelope });
    return noteRef;
  },

  getStoredNotes() {
    return [...dischargeNotes.entries()].map(([noteRef, rec]) => ({ noteRef, ...rec }));
  },
};

// Named exports delegate through the repo object so instrumentation sees every call.
export const getFullPatientChart = (patientId) => patientRepo.getFullPatientChart(patientId);
export const getAppointmentStatus = (patientId) => patientRepo.getAppointmentStatus(patientId);
