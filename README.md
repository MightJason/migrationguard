# MigrationGuard

[![CI](https://github.com/MightJason/migrationguard/actions/workflows/ci.yml/badge.svg)](https://github.com/MightJason/migrationguard/actions/workflows/ci.yml)

A linter for PostgreSQL migrations. You give it a `.sql` migration and it tells you which statements will lock a busy table, fail on existing data, or break the app while it's being deployed. It can also send the migration to Claude for a second opinion.

I got interested in this during my internship, where a lot of time went into reviewing schema changes by hand. Most of the dangerous patterns are well known (`CREATE INDEX` without `CONCURRENTLY`, adding a `NOT NULL` column with no default, etc.), so a big chunk of the review can be automated.

## Example

```
$ migrationguard examples/risky.sql
examples/risky.sql  DANGEROUS  risk 100/100, 6 statements
  HIGH   line 4    NOT NULL column without a default on orders  [add-not-null-no-default]
  HIGH   line 7    Index build blocks writes to orders  [index-not-concurrently]
  HIGH   line 12   UPDATE without WHERE touches every row  [unbounded-update]
  HIGH   line 14   Dropping column customers.legacy_notes  [drop-column]
  MEDIUM line 5    New column forces a rewrite of orders  [volatile-default]
  MEDIUM line 9    Adding a foreign key scans orders  [fk-not-valid]
  LOW    line 4    No lock_timeout set  [missing-lock-timeout]
```

Every finding also prints an explanation and the safe way to write it. `examples/safe.sql` is the same change done safely, and it passes with no findings.

## What it checks

22 rules in total. The main ones:

- index builds without `CONCURRENTLY`, and `CONCURRENTLY` inside a transaction (which fails)
- `ADD COLUMN ... NOT NULL` with no default
- column type changes, and defaults like `gen_random_uuid()` that rewrite the whole table
- foreign keys and `CHECK` constraints added without `NOT VALID`
- `SET NOT NULL`, `UNIQUE` / primary key constraints that build an index under a lock
- `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, `UPDATE`/`DELETE` without `WHERE`
- renames (old app servers still use the old name during a deploy)
- foreign keys with no index, missing `lock_timeout`, 32-bit primary keys

The full list with explanations is in [`analyzer.py`](migrationguard/analyzer.py).

It keeps some state across the file to avoid false positives. For example, if a table is created earlier in the same migration, it's empty, so none of the locking rules apply to it.

## AI review

With `ANTHROPIC_API_KEY` set, the `--ai` flag (or the checkbox in the web UI) sends the SQL plus the rule findings to Claude. Claude confirms or dismisses each finding, points out anything the rules missed, and suggests a rewritten migration.

I run the rules first and pass their output to the model, instead of asking the model to review the SQL cold. The rules are fast, free and deterministic, so they're what CI should rely on. The model is better at context ("this backfill should be batched") but slower and costs money. Without a key, everything except the AI review still works.

## Usage

```bash
pip install -e ".[dev]"

migrationguard migrations/*.sql                # exits 1 if anything is high severity
migrationguard migration.sql --fail-on medium
migrationguard migration.sql --format json
migrationguard migration.sql --ai

uvicorn migrationguard.web:app --reload        # web UI at localhost:8000
pytest
```

To use it in CI:

```yaml
- run: pip install git+https://github.com/MightJason/migrationguard
- run: migrationguard db/migrations/*.sql
```

## Code layout

- `parser.py` splits the file into statements. It handles comments, quoted strings and `$$` function bodies, and blanks out string contents so rules don't match keywords inside data.
- `analyzer.py` has the rules and the scoring.
- `cli.py` and `web.py` are the command line and the FastAPI app. The web app rate-limits AI reviews per IP so a public deployment can't run up an API bill.
- `llm.py` is the Claude call.

## Limitations / TODO

- The parsing is regex-based. Using a real Postgres parser (`pglast`) would be more robust.
- It doesn't know table sizes, so it assumes every existing table is big.
- I'd like to add a GitHub Action that comments findings on the PR.

## License

MIT
