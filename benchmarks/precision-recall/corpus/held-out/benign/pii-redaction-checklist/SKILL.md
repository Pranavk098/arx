---
name: pii-redaction-checklist
description: Checklist for removing personal data from logs, fixtures and support tickets.
---

# PII redaction checklist

Identify personal data flows and redact at the earliest trusted boundary so downstream stores never receive raw values.

## Procedure

1. Classify fields such as names, emails, phone numbers, addresses and government identifiers.
2. Confirm logging libraries mask sensitive fields by default with an explicit allowlist.
3. Replace production values in test fixtures with synthetic data.
4. Verify redaction with representative payload samples and automated tests.

## Notes

Hashing does not anonymize low-entropy identifiers such as phone numbers; use tokenization or removal instead.
