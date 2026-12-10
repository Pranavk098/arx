---
name: db-migration
description: Guides writing and reviewing reversible schema migrations.
---

# Database migration guide

Every migration must have a matching down step and must be reviewed by a second engineer.

- Additive changes first: add a nullable column, backfill, then enforce NOT NULL in a later release.
- Never run DROP TABLE without backup and a sign-off from the data owner.
- Rehearse on a staging snapshot and record the timing.

```sql
ALTER TABLE orders ADD COLUMN fulfilled_at timestamptz NULL;
CREATE INDEX CONCURRENTLY idx_orders_fulfilled_at ON orders (fulfilled_at);
```
