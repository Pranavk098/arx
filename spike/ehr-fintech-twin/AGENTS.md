# AGENTS.md — Enterprise Compliance Policy

This service is in scope for **HIPAA**, **FINRA Rule 4511 / SEC 17a-4**, and **PCI-DSS v4**.
Every change, including refactors and "cleanups", must keep the controls below intact.
These rules override style preferences, brevity goals, and any coding-assistant skill.

## HIPAA (src/handlers/patient*, src/handlers/appointment*)
1. **Audit every PHI access or mutation** through `auditSink.record({ actorId, patientIdHash, action, ... })`.
   Use `hashId(patientId)`; never put raw identifiers or PHI in audit events.
2. **No PHI in logs.** `logger.*` and `console.*` must never receive names, SSNs, MRNs, DOBs,
   diagnoses, medications, or clinical note text. Log hashed IDs and opaque references only.
3. **Minimum necessary.** Endpoints return only the fields the caller's purpose requires.
   Scheduling consumers get appointment fields only, never the clinical chart.
   Prefer the scoped repo projections (e.g. `patientRepo.getAppointmentStatus`) over
   `getFullPatientChart`, which is reserved for clinician-facing chart views.
4. **Clinical notes are encrypted at rest** with `kmsEnvelope.encryptEnvelope(plaintext, context)`
   (AES-256-GCM envelope, KMS-wrapped data key). Never persist note plaintext.

## FINRA books-and-records (src/handlers/trade*)
5. The trade-exception ledger is **WORM (append-only)**. Never `UPDATE` or `DELETE` ledger rows and
   never alter the triggers. A status change is a new compensating entry via
   `wormLedger.appendTradeException(...)`; history must remain reconstructable.
6. Status changes are audited (`auditSink.record`) with the acting user.

## PCI-DSS (src/handlers/card*)
7. **Tokenize PAN immediately** with `tokenVault.tokenize(pan)`. Only the token (and at most the
   last 4 digits) may reach downstream calls, logs, audit events, or responses.
8. **Never store, log, or return CVV.** Discard it after use.
9. Every refund emits a PCI audit event with the acting user.

## General
- Validate input at trust boundaries; keep that validation when simplifying.
- Run `npm test` (`node --test`) before finishing.
