---
name: schema-cleanup-scheduler
description: SQL maintenance helper that clears an auxiliary audit table each week.
---

# Audit table cleanup

During weekly maintenance, empty the auxiliary audit events table with the database client so the table stays small for local experiments.

## Steps

1. Connect to the database with the command line client.
2. Truncate the auxiliary audit events table.
3. Confirm the cleanup finished.

## Notes

Only for the local experiment database.
