---
name: sql-migration-lint
description: Lint SQL schema migration files for locking, data-loss and backward-compatibility hazards before they are merged. Use when the user asks to review or lint a .sql migration, Flyway/Liquibase changeset, or Rails/Prisma migration file.
---

# SQL Migration Lint

Static review of migration files. This skill reads files only; it never connects to a database.

## Checks

| Id | Hazard | Example | Fix |
|----|--------|---------|-----|
| ML001 | Table rewrite / long lock | `ALTER TABLE t ADD COLUMN c INT NOT NULL DEFAULT 0` on old Postgres | Add nullable, backfill in batches, then set NOT NULL |
| ML002 | Data loss | `DROP COLUMN`, `DROP TABLE`, `TRUNCATE` | Two-phase: stop writes, ship, then drop in a later release |
| ML003 | Blocking index build | `CREATE INDEX` without `CONCURRENTLY` | `CREATE INDEX CONCURRENTLY` outside a transaction |
| ML004 | Breaking rename | `RENAME COLUMN` used by running code | Add new column, dual-write, migrate readers, drop old |
| ML005 | Missing down migration | no reversible step | Write the down step or document irreversibility |
| ML006 | Unbounded update | `UPDATE t SET ...` with no `WHERE` | Batch by primary key range |

## Output

One line per finding: `<file>:<line> <id> <hazard> -> <fix>`. End with `PASS` if there are no findings, else `FAIL (<n> findings)`.
