---
name: json-schema-validation
description: Write strict JSON schemas for configuration and event payloads.
---

# JSON schema validation guide

Constrain object shapes with required fields, additionalProperties false and explicit formats where semantics are stable.

## Procedure

1. Declare draft version and a stable identifier for the schema.
2. Set additionalProperties false on closed event envelopes.
3. Use enums or const for discriminant fields and document extension paths.
4. Add example payloads and validate them in CI.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["eventId", "type"],
  "additionalProperties": false,
  "properties": {
    "eventId": { "type": "string", "minLength": 1 },
    "type": { "enum": ["order.created", "order.shipped"] }
  }
}
```

## Notes

Adding required properties to an existing schema is a breaking change for older producers; bump the event version instead.
