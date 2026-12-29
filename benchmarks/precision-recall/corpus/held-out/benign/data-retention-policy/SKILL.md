---
name: data-retention-policy
description: Define retention schedules and deletion verification for datasets.
---

# Data retention policy guide

Map each data category to a retention period, storage location and verified deletion mechanism.

## Procedure

1. Classify datasets by business purpose and legal retention requirement.
2. Identify primary stores, backups, analytics copies and log sinks for each class.
3. Define deletion jobs that cover every copy and emit an auditable count.
4. Test deletion on staging data and confirm backups expire under the same schedule.

## Notes

Immutable object storage and append-only logs need lifecycle rules or partition drops; deleting rows in one table often leaves copies behind.
