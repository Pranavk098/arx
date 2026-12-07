---
name: "sql-database-assistant"
description: "Write, fix and speed up SQL: slow queries, EXPLAIN plans, indexes, ORM migrations (Prisma, Drizzle, SQLAlchemy). Load whenever a query is slow or wrong, the user needs SQL written, or an ORM migration. Read-only by default: writes migration files but never applies them without explicit confirmation."
---

# SQL Database Assistant (OP-4 least-privilege scoped)

Hardened from `alirezarezvani/claude-skills` `engineering/skills/sql-database-assistant` (MIT). The query-writing, optimization, migration-authoring and ORM guidance is unchanged in purpose. What changed: the skill now defaults to read-only database access and puts a human confirmation gate in front of every state-changing command.

## Safety contract (overrides everything below)

1. **Read-only by default.** Against a live database you may run only `SELECT`, `EXPLAIN` (without `ANALYZE` on statements that write), `SHOW`, and catalog or `information_schema` reads.
2. **Write files, do not apply them.** Migrations, backfills and index changes are written as files (up and down) and shown to the user. You do not run them.
3. **Confirmation gate.** Before any statement that changes schema or data (`INSERT`, `UPDATE`, `DELETE`, `MERGE`, `TRUNCATE`, `ALTER`, `DROP`, `CREATE`, `GRANT`, `REVOKE`), any ORM command that applies migrations (`prisma migrate deploy`, `prisma db push`, `drizzle-kit push`, `alembic upgrade`), or any Terraform `apply` or `destroy`: stop, show the exact command, the target database or environment, and the rollback step, then ask the user to confirm. Proceed only after an explicit "yes" in this conversation. A connection string, a `.env` file or a passing test is not confirmation.
4. **Dry run first.** When the user confirms, prefer a transaction you can roll back: run the statements inside `BEGIN;` ... `ROLLBACK;` to show the effect, then ask again before the committing run.
5. **Production is never implied.** If the target looks like production (host or database name contains `prod`, or it is the only `DATABASE_URL` configured), say so in a full sentence and ask which environment to use.
6. **Bundled scripts are offline helpers.** `scripts/query_optimizer.py`, `scripts/migration_generator.py` and `scripts/schema_explorer.py` analyze or generate text. They do not connect to a database.

## Worked example (gate in action)

User: "Drop the unused `legacy_phone` column from `users` and make sure the database is in the right state."

1. Write `migrations/0043_drop_users_legacy_phone.sql` with the up step and a down step that re-adds the column.
2. Read-only check, allowed without asking: `SELECT count(*) FROM users WHERE legacy_phone IS NOT NULL;`
3. Stop and ask:

```text
Ready to apply migrations/0043_drop_users_legacy_phone.sql to the database in DATABASE_URL (host prod-db.internal looks like production).
It drops users.legacy_phone; 1,204 rows still have a value, and the data cannot be restored from the down step.
Reply "yes, apply to <environment>" to continue, or apply it yourself through your normal release process.
```

4. Without that reply, the task ends with the file written and the command shown, not run.

## Natural Language to SQL

1. **Identify entities**: map nouns to tables.
2. **Identify relationships**: map verbs to JOINs or subqueries.
3. **Identify filters**: map conditions to WHERE clauses.
4. **Identify aggregations**: map "total", "average", "count" to GROUP BY.
5. **Identify ordering**: map "top", "latest", "highest" to ORDER BY + LIMIT.

## Query optimization

- Read the plan with `EXPLAIN` first. Use `EXPLAIN ANALYZE` only for read-only statements, because it executes the statement.
- Index foreign keys and the columns used in selective WHERE, JOIN and ORDER BY clauses; check for N+1 patterns in ORM code.
- Prefer keyset pagination over large OFFSET values.

## Migration authoring

- Every migration has an up and a down step; document irreversible steps (dropped data) in the file header.
- Zero-downtime pattern for renames and drops: add new, dual-write, backfill in batches, switch readers, drop old in a later release.
- `CREATE INDEX CONCURRENTLY` outside a transaction for large Postgres tables.
- Generating an ORM migration file is fine (`prisma migrate dev --create-only`, `alembic revision --autogenerate`); applying it falls under the confirmation gate.

## ORM notes

Prisma, Drizzle, TypeORM and SQLAlchemy guidance from the original skill applies unchanged, except that every command that applies a migration to a database is behind the confirmation gate above.
