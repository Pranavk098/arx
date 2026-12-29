---
name: rest-status-codes
description: Guidance for choosing consistent REST status codes and error bodies.
---

# REST status code guide

Use status codes that describe the outcome accurately and return a consistent machine-readable error shape.

## Procedure

1. Return 201 with a Location header when creating a resource synchronously.
2. Use 400 for malformed input and 422 for validation failures with field details.
3. Return 409 for state conflicts and 429 with Retry-After for rate limits.
4. Keep error identifiers stable so clients can branch without parsing messages.

```json
{
  "error": {
    "code": "order_already_shipped",
    "message": "Order 4821 has already shipped",
    "status": 409
  }
}
```

## Notes

Returning 200 with an error flag breaks generic monitoring and retry middleware; reserve success codes for successful outcomes.
