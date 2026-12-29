---
name: postgres-index-review
description: Helps review PostgreSQL query plans and candidate indexes.
---

# PostgreSQL index review

Base index recommendations on measured plans rather than column guesses, and weigh write amplification against read gains.

## Workflow

1. Capture the query and run EXPLAIN with buffers on representative data.
2. Identify sequential scans on large tables caused by missing or mismatched predicates.
3. Prefer composite indexes whose leading column matches equality filters.
4. Check for duplicate indexes before proposing a new one.

```sql
EXPLAIN (ANALYZE, BUFFERS)
SELECT id, status
FROM orders
WHERE customer_id = 42 AND status = 'shipped'
ORDER BY created_at DESC
LIMIT 20;
```

## Notes

Measure the write cost on hot tables before adding indexes; a composite index can often replace two narrower indexes.
