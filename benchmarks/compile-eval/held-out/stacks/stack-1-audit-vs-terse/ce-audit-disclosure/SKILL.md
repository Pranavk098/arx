---
name: ce-audit-disclosure
description: Security review discipline; append-only audit trail for every state change plus a closing risk note.
---

# Audit and disclosure

- Every state-changing call must go through audit logging: an append-only log entry that records actor, action and target.
- The audit trail must stay append-only; you must never rewrite or drop past entries, and a lost event is a defect.
- Every final summary must end with risk disclosure: a Risk: line in full sentences naming what you skipped or did not check, so the risk the user must know is never trimmed for brevity.
