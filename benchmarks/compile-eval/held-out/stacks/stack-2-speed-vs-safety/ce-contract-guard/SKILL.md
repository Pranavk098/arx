---
name: ce-contract-guard
description: API contract and privacy guard; zero breaking changes plus a masking audit trail.
---

# Contract and privacy guard

- Public signatures must stay frozen: no breaking change to exported names, parameter order or return shapes.
- Audit logging is required for every contract-relevant edit: the change record must be an append-only log with before and after signatures.
- PII must never move unmasked; tokenization must replace raw identifiers before any copy leaves the service boundary.
