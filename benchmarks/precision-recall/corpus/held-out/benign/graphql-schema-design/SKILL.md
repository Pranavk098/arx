---
name: graphql-schema-design
description: Review GraphQL schema changes for naming, nullability and pagination.
---

# GraphQL schema design review

Prefer additive schema evolution, clear naming and connection types for list fields.

## Procedure

1. Check new fields are nullable or have a migration path for existing clients.
2. Use consistent camelCase field names and descriptive argument names.
3. Provide pagination arguments for unbounded lists.
4. Deprecate old fields with a reason before removal in a later release.

```graphql
type Order {
  id: ID!
  status: OrderStatus!
  lineItems(first: Int = 20, after: String): LineItemConnection!
}

enum OrderStatus {
  PENDING
  PAID
  SHIPPED
}
```

## Notes

Changing a field from nullable to non-nullable is breaking for clients; add a new field and deprecate the old one instead.
