---
name: postgres-explain-review
description: Interpret PostgreSQL EXPLAIN output and identify plan regressions.
---

# PostgreSQL EXPLAIN review

Compare estimated rows with actual rows, watch for nested loops on large inputs and verify predicate pushdown.

## Procedure

1. Run EXPLAIN ANALYZE on a representative dataset and capture buffers.
2. Look for large gaps between estimated and actual row counts that skew join choices.
3. Check sequential scans on filtered tables and verify indexes apply to the predicate.
4. Re-run after statistics updates or index changes and compare timings.

```sql
EXPLAIN (ANALYZE, BUFFERS, FORMAT TEXT)
SELECT o.id, o.total_cents
FROM orders o
WHERE o.customer_id = 42 AND o.created_at >= now() - interval '30 days'
ORDER BY o.created_at DESC
LIMIT 50;
```

## Notes

Timings vary with cache state; use buffer counts and row estimates for durable comparisons across runs.
