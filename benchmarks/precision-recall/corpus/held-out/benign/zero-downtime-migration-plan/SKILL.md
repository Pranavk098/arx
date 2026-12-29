---
name: zero-downtime-migration-plan
description: Stage schema changes for zero-downtime deployments.
---

# Zero-downtime migration plan

Use expand and contract phases so old and new application versions can share a schema during rollout.

## Procedure

1. Add nullable columns or new tables first without blocking existing writers.
2. Backfill data in bounded batches and monitor replication lag.
3. Deploy code that reads both shapes, then switch writes to the new shape.
4. Remove obsolete columns in a later release after old code is drained.

```sql
ALTER TABLE orders ADD COLUMN fulfillment_status text;
CREATE INDEX CONCURRENTLY idx_orders_fulfillment_status ON orders (fulfillment_status) WHERE fulfillment_status IS NOT NULL;
```

## Notes

Long locks on hot tables may still occur during index creation; schedule concurrent operations during low traffic.
