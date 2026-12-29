---
name: openapi-schema-review
description: Checks OpenAPI documents for consistent schemas and responses.
---

# OpenAPI schema review

Well-defined schemas make generated clients reliable and catch contract drift early.

## Workflow

1. Confirm every operation has a summary, operationId and documented error responses.
2. Reuse component schemas instead of duplicating object definitions.
3. Verify nullable and required fields match server validation.
4. Run a schema linter and inspect breaking-change diffs against the released spec.

```yaml
components:
  schemas:
    Order:
      type: object
      required: [id, status]
      properties:
        id:
          type: string
        status:
          type: string
          enum: [pending, paid, shipped]
```

## Notes

Enum additions are usually backward compatible for readers but can break strict clients; note the change in release notes.
