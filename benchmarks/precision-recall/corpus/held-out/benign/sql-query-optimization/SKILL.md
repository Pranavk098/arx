---
name: sql-query-optimization
description: Diagnoses slow SQL queries with EXPLAIN plans.
---

# SQL query optimization

```sql
EXPLAIN SELECT o.id, o.total
FROM orders o
WHERE o.customer_id = 42 AND o.created_at >= now() - interval '30 days';
```

- Look for sequential scans on large tables and missing composite indexes.
- Compare estimated and actual rows; large gaps mean stale statistics.
- Propose the index, but leave creating it to a reviewed migration.
