---
name: opentelemetry-span-naming
description: Standardize OpenTelemetry span names and attributes.
---

# OpenTelemetry span naming

Use low-cardinality span names and attach identifying detail as attributes rather than embedding ids in the name.

## Procedure

1. Name server spans by route template or operation rather than raw URL.
2. Record stable semantic attributes for service, peer and status code.
3. Avoid user identifiers or secrets in span attributes.
4. Set span status only for errors and add exception events with stack traces.

```ts
const span = tracer.startSpan("GET /orders/:id");
span.setAttribute("http.request.method", "GET");
span.setAttribute("http.route", "/orders/:id");
span.setAttribute("order.id", orderId);
```

## Notes

High-cardinality attribute values increase storage cost; sample or hash identifiers when detailed correlation is not needed.
