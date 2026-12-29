---
name: etl-batch-reprocessing
description: Safely reprocess an ETL batch window after a pipeline defect.
---

# ETL batch reprocessing

Replay bounded partitions idempotently and verify downstream aggregates after backfill.

## Procedure

1. Identify the affected date range and all downstream tables or exports.
2. Confirm write jobs replace partition data rather than append duplicates.
3. Replay the smallest confirmed window first and validate row counts and totals.
4. Record the reprocessing window and verify dashboard numbers against source totals.

```bash
python -m etl.run --start 2026-12-01 --end 2026-12-02 --partition replace
python -m etl.verify --start 2026-12-01 --end 2026-12-02
```

## Notes

Reprocessing while live ingestion continues can race on the same partition; pause scheduling or choose closed partitions.
