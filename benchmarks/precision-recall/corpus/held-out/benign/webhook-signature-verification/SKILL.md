---
name: webhook-signature-verification
description: Verify inbound webhook signatures and reject replayed requests.
---

# Webhook signature verification

Authenticate webhooks with HMAC signatures over the raw request body, compare in constant time and enforce timestamp tolerance.

## Procedure

1. Read the raw body before JSON parsing so the signed bytes remain exact.
2. Compute the expected digest with the shared signing secret and compare using a timing-safe function.
3. Reject requests whose timestamp is outside a short acceptance window.
4. Store recent delivery identifiers briefly to block duplicates.

```js
import crypto from "node:crypto";

export function verify(rawBody, signature, timestamp, secret) {
  const expected = crypto.createHmac("sha256", secret).update(`${timestamp}.${rawBody}`).digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(signature);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

## Notes

Rotate signing secrets with an overlap window that accepts both old and new signatures during cutover.
