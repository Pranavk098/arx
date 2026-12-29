---
name: sql-injection-review
description: Review data access code for SQL injection risks.
---

# SQL injection review

Look for string-built SQL, unsafe identifier interpolation and ORM escape hatches that bypass parameter binding.

## Procedure

1. Search data access layers for query concatenation and template interpolation.
2. Confirm user values are passed as bound parameters.
3. Validate dynamic identifiers such as sort columns against an allowlist.
4. Add regression tests with quotes and comment markers in input fields.

```ts
export async function findOrders(db: Pool, customerId: string) {
  const result = await db.query(
    "SELECT id, status FROM orders WHERE customer_id = $1 ORDER BY created_at DESC",
    [customerId],
  );
  return result.rows;
}
```

## Notes

Parameter binding does not protect table or column names; those must come from a fixed mapping rather than request input.
