---
name: log-schema-standard
description: Standardize structured log fields and severity values.
---

# Structured log schema standard

Emit consistent JSON fields for timestamp, level, service, trace and message so queries and alerts work across services.

## Procedure

1. Require timestamp, level, service and event fields on every log line.
2. Use a fixed severity mapping and normalise library log levels.
3. Attach trace and span identifiers where available.
4. Reject or redact fields that carry personal or secret data.

```json
{
  "timestamp": "2026-12-15T10:12:03.412Z",
  "level": "info",
  "service": "orders-api",
  "event": "order.created",
  "order_id": "ord_4821"
}
```

## Notes

Free-form message strings are hard to aggregate; prefer stable event names plus structured attributes for filtering.
