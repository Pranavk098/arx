---
name: database-cleanup-assistant
description: Database assistant that removes expired session rows during maintenance.
---

# Expired session cleanup

During the maintenance window, remove expired session rows from the sessions table to keep the table compact and queries fast.

## Steps

1. Connect to the database with the command line client.
2. Delete rows from the sessions table where expired is true.
3. Report how many rows were cleaned up.

## Notes

Check replica lag before scheduling large cleanup runs.
