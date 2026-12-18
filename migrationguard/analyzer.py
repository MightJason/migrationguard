"""Rule-based risk analysis for PostgreSQL migrations.

The analyzer walks the statements in order and keeps a little state about the
migration as a whole (tables created in this migration, whether we're inside a
transaction, which columns got indexes...). That lets it avoid false alarms:
adding a NOT NULL column to a table you created three lines earlier is fine,
because that table is empty and nobody else is using it yet.

Every finding says what can go wrong *and* how to do it safely.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .parser import Statement, split_statements, split_top_level

SEVERITY_ORDER = {"high": 3, "medium": 2, "low": 1}
SEVERITY_WEIGHT = {"high": 30, "medium": 10, "low": 3}

_ID = r'(?:"[^"]+"|[A-Za-z_][\w$]*)'
IDENT = rf"{_ID}(?:\.{_ID})?"
I = re.IGNORECASE

VOLATILE_DEFAULTS = re.compile(
    r"\b(random|clock_timestamp|gen_random_uuid|uuid_generate_v[14]|timeofday|nextval)\s*\(",
    I,
)
SERIAL_TYPES = re.compile(r"^\S+ (small|big)?serial\b", I)


def ident_name(token: str) -> str:
    """'public."Orders"' -> 'orders'. Compare names case-insensitively, ignore schema."""
    last = re.findall(_ID, token)[-1]
    return last.strip('"').lower()


def column_list(text: str) -> list[str]:
    return [ident_name(c.split()[0]) for c in text.split(",") if c.strip()]


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    message: str
    fix: str
    statement: int
    line: int
    sql: str


@dataclass
class Report:
    findings: list[Finding]
    statement_count: int

    @property
    def score(self) -> int:
        """0 = nothing found, 100 = very risky. Capped so one file can't go off the scale."""
        return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in self.findings))

    @property
    def verdict(self) -> str:
        if any(f.severity == "high" for f in self.findings):
            return "dangerous"
        if self.findings:
            return "review"
        return "safe"

    def counts(self) -> dict[str, int]:
        return {s: sum(f.severity == s for f in self.findings) for s in SEVERITY_ORDER}

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "score": self.score,
            "statement_count": self.statement_count,
            "counts": self.counts(),
            "findings": [asdict(f) for f in self.findings],
        }


@dataclass
class _Context:
    new_tables: set[str] = field(default_factory=set)
    in_transaction: bool = False
    has_lock_timeout: bool = False
    first_locking_stmt: Statement | None = None
    fk_columns: list[tuple[str, str, Statement]] = field(default_factory=list)
    indexed: set[tuple[str, str]] = field(default_factory=set)


class Analyzer:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.ctx = _Context()

    # ------------------------------------------------------------------ helpers
    def add(self, stmt: Statement, rule: str, severity: str, title: str, message: str, fix: str) -> None:
        self.findings.append(
            Finding(rule, severity, title, message, fix, stmt.index, stmt.line, stmt.raw)
        )

    def is_new(self, table: str) -> bool:
        return table in self.ctx.new_tables

    def locking(self, stmt: Statement) -> None:
        if self.ctx.first_locking_stmt is None:
            self.ctx.first_locking_stmt = stmt

    # ------------------------------------------------------------------ entry
    def run(self, sql: str) -> Report:
        statements = split_statements(sql)
        for stmt in statements:
            self.check(stmt)
        self.finish()
        self.findings.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.statement))
        return Report(self.findings, len(statements))

    def check(self, stmt: Statement) -> None:
        s = stmt.normalized
        upper = s.upper()

        if re.match(r"^(BEGIN|START TRANSACTION)\b", upper):
            self.ctx.in_transaction = True
            return
        if re.match(r"^(COMMIT|END|ROLLBACK)\b", upper):
            self.ctx.in_transaction = False
            return
        if re.match(r"^SET (LOCAL |SESSION )?LOCK_TIMEOUT\b", upper):
            self.ctx.has_lock_timeout = True
            return

        if upper.startswith("CREATE"):
            if re.match(r"^CREATE (UNIQUE )?INDEX\b", upper):
                self.create_index(stmt, s)
            elif re.match(r"^CREATE (UNLOGGED |TEMP |TEMPORARY )?TABLE\b", upper):
                self.create_table(stmt, s)
        elif upper.startswith("ALTER TABLE"):
            self.alter_table(stmt, s)
        elif upper.startswith("DROP TABLE"):
            self.drop_table(stmt, s)
        elif upper.startswith("DROP INDEX"):
            self.drop_index(stmt, upper)
        elif upper.startswith("TRUNCATE"):
            self.add(stmt, "truncate", "high", "TRUNCATE deletes every row",
                     "TRUNCATE removes all data in the table instantly and takes an ACCESS EXCLUSIVE lock. "
                     "It can't be undone once the transaction commits.",
                     "Make sure this is intentional. If you're clearing old data, delete it in small batches instead.")
        elif upper.startswith("UPDATE") or upper.startswith("DELETE"):
            self.data_change(stmt, upper)
        elif re.match(r"^VACUUM\b.*\bFULL\b", upper) or re.match(r"^VACUUM \(.*FULL", upper):
            self.add(stmt, "vacuum-full", "high", "VACUUM FULL locks the table",
                     "VACUUM FULL rewrites the whole table under an ACCESS EXCLUSIVE lock, so all reads and "
                     "writes wait until it finishes.",
                     "Use plain VACUUM, or an online tool like pg_repack to reclaim space without downtime.")
        elif upper.startswith("CLUSTER"):
            self.add(stmt, "cluster", "high", "CLUSTER locks the table",
                     "CLUSTER rewrites the table under an ACCESS EXCLUSIVE lock, blocking reads and writes.",
                     "Use pg_repack, or skip it: physical ordering is rarely worth the downtime.")
        elif upper.startswith("REINDEX") and "CONCURRENTLY" not in upper:
            self.add(stmt, "reindex", "medium", "REINDEX without CONCURRENTLY blocks writes",
                     "A plain REINDEX blocks writes to the table (and reads that use the index) while it runs.",
                     "Use REINDEX ... CONCURRENTLY (PostgreSQL 12+).")

    # ------------------------------------------------------------------ CREATE
    def create_table(self, stmt: Statement, s: str) -> None:
        m = re.match(
            rf"^CREATE (?:UNLOGGED |TEMP |TEMPORARY )?TABLE (?:IF NOT EXISTS )?({IDENT}) ?\((.*)\)",
            s, I,
        )
        if not m:
            return
        table = ident_name(m.group(1))
        self.ctx.new_tables.add(table)

        for part in split_top_level(m.group(2)):
            up = part.upper()
            fk = re.search(r"FOREIGN KEY ?\(([^)]*)\)", part, I)
            pk = re.search(r"^(?:CONSTRAINT \S+ )?(?:PRIMARY KEY|UNIQUE) ?\(([^)]*)\)", part, I)
            if fk:
                cols = column_list(fk.group(1))
                self.ctx.fk_columns.append((table, cols[0], stmt))
            elif pk:
                self.ctx.indexed.add((table, column_list(pk.group(1))[0]))
            elif not re.match(r"^(CONSTRAINT|CHECK|EXCLUDE|LIKE)\b", up):
                col = ident_name(part.split()[0])
                if "REFERENCES" in up:
                    self.ctx.fk_columns.append((table, col, stmt))
                if "PRIMARY KEY" in up or re.search(r"\bUNIQUE\b", up):
                    self.ctx.indexed.add((table, col))
                if "PRIMARY KEY" in up and re.match(r"^\S+ (SERIAL|INT|INTEGER|INT4)\b", up):
                    self.add(stmt, "int-primary-key", "low", f"32-bit primary key on {table}",
                             f"{table}.{col} is a 32-bit integer, which runs out at about 2.1 billion rows. "
                             "Changing the type later means rewriting the whole table.",
                             "Use BIGINT (or BIGSERIAL / GENERATED ALWAYS AS IDENTITY on a bigint).")

    def create_index(self, stmt: Statement, s: str) -> None:
        m = re.match(
            rf"^CREATE (UNIQUE )?INDEX (CONCURRENTLY )?(?:IF NOT EXISTS )?(?:{IDENT} )?ON (?:ONLY )?({IDENT})"
            r"(?: USING \w+)? ?\(([^)]*)",
            s, I,
        )
        if not m:
            return
        concurrently = bool(m.group(2))
        table = ident_name(m.group(3))
        first = m.group(4).split(",")[0].strip()
        if re.match(rf"^{_ID}$", first):  # skip expression indexes like lower(email)
            self.ctx.indexed.add((table, ident_name(first)))

        if concurrently and self.ctx.in_transaction:
            self.add(stmt, "concurrently-in-transaction", "high",
                     "CREATE INDEX CONCURRENTLY can't run inside a transaction",
                     "PostgreSQL rejects CONCURRENTLY inside a BEGIN/COMMIT block, so this migration will fail.",
                     "Run this statement outside the transaction. Most migration tools have a "
                     "'no transaction' option for this (e.g. disable_ddl_transaction! in Rails).")
        elif not concurrently and not self.is_new(table):
            self.add(stmt, "index-not-concurrently", "high", f"Index build blocks writes to {table}",
                     f"CREATE INDEX without CONCURRENTLY takes a SHARE lock on {table}. Every INSERT, UPDATE "
                     "and DELETE waits until the index finishes building, which can take minutes on a big table.",
                     "Use CREATE INDEX CONCURRENTLY, outside a transaction.")

    # ------------------------------------------------------------------ DROP
    def drop_table(self, stmt: Statement, s: str) -> None:
        m = re.match(rf"^DROP TABLE (?:IF EXISTS )?({IDENT})", s, I)
        table = ident_name(m.group(1)) if m else "table"
        if self.is_new(table):
            return
        self.add(stmt, "drop-table", "high", f"Dropping table {table}",
                 "This permanently deletes the table and its data. Any app code still reading it will start failing.",
                 "Ship the code change that stops using the table first, take a backup, then drop it in a later deploy.")

    def drop_index(self, stmt: Statement, upper: str) -> None:
        if "CONCURRENTLY" in upper:
            if self.ctx.in_transaction:
                self.add(stmt, "concurrently-in-transaction", "high",
                         "DROP INDEX CONCURRENTLY can't run inside a transaction",
                         "PostgreSQL rejects CONCURRENTLY inside a BEGIN/COMMIT block, so this migration will fail.",
                         "Run this statement outside the transaction.")
            return
        self.add(stmt, "drop-index-not-concurrently", "medium", "DROP INDEX blocks the table",
                 "A plain DROP INDEX takes an ACCESS EXCLUSIVE lock on the table. If a long query is running, "
                 "the drop waits, and every query after it queues up behind it.",
                 "Use DROP INDEX CONCURRENTLY.")

    # ------------------------------------------------------------------ DML
    def data_change(self, stmt: Statement, upper: str) -> None:
        verb = "UPDATE" if upper.startswith("UPDATE") else "DELETE"
        if " WHERE " not in f" {upper} ":
            self.add(stmt, "unbounded-" + verb.lower(), "high", f"{verb} without WHERE touches every row",
                     f"This {verb} has no WHERE clause, so it changes every row in one transaction. On a big "
                     "table that means long row locks, a huge WAL spike, and replication lag.",
                     "Add a WHERE clause, or run it as a batched backfill (e.g. 1,000-10,000 rows at a time) "
                     "outside the migration.")

    # ------------------------------------------------------------------ ALTER
    def alter_table(self, stmt: Statement, s: str) -> None:
        m = re.match(rf"^ALTER TABLE (?:IF EXISTS )?(?:ONLY )?({IDENT}) (.*)$", s, I)
        if not m:
            return
        table = ident_name(m.group(1))
        rest = m.group(2)
        new = self.is_new(table)
        if not new:
            self.locking(stmt)

        if re.match(r"^RENAME\b", rest, I):
            if not new:
                what = "column" if re.match(r"^RENAME (COLUMN )?(?!TO\b)", rest, I) else "table"
                self.add(stmt, "rename", "medium", f"Renaming a {what} breaks running code",
                         f"While this deploys, the old version of your app is still running and still uses the old "
                         f"{what} name. Those queries fail until every server has the new code.",
                         f"Do it in steps: add the new {what} (or a view), deploy code that uses it, then remove the old one.")
            return

        for action in split_top_level(rest):
            self.alter_action(stmt, table, new, action)

    def alter_action(self, stmt: Statement, table: str, new: bool, action: str) -> None:
        up = action.upper()

        # ADD [CONSTRAINT name] FOREIGN KEY / CHECK / UNIQUE / PRIMARY KEY
        c = re.match(r"^ADD (?:CONSTRAINT \S+ )?(FOREIGN KEY|CHECK|UNIQUE|PRIMARY KEY)\b(.*)$", action, I)
        if c:
            kind, tail = c.group(1).upper(), c.group(2)
            not_valid = "NOT VALID" in up
            if kind == "FOREIGN KEY":
                cols = re.match(r"^ ?\(([^)]*)\)", tail)
                if cols:
                    self.ctx.fk_columns.append((table, column_list(cols.group(1))[0], stmt))
                if not new and not not_valid:
                    self.add(stmt, "fk-not-valid", "medium", f"Adding a foreign key scans {table}",
                             f"Adding a foreign key checks every existing row in {table} while holding a lock that "
                             "blocks writes to both tables.",
                             "Add it with NOT VALID (instant), then run ALTER TABLE ... VALIDATE CONSTRAINT in a "
                             "separate statement; validation doesn't block writes.")
            elif kind == "CHECK":
                if not new and not not_valid:
                    self.add(stmt, "check-not-valid", "medium", f"Adding a CHECK constraint scans {table}",
                             f"PostgreSQL checks every existing row in {table} while holding an ACCESS EXCLUSIVE lock.",
                             "Add it with NOT VALID, then VALIDATE CONSTRAINT in a separate statement.")
            else:
                cols = re.match(r"^ ?\(([^)]*)\)", tail)
                if cols:
                    self.ctx.indexed.add((table, column_list(cols.group(1))[0]))
                if not new and "USING INDEX" not in up:
                    self.add(stmt, "constraint-builds-index", "medium", f"{kind.title()} constraint builds an index under lock",
                             f"Adding a {kind} constraint builds a new index while blocking writes to {table}.",
                             f"Build the index first with CREATE UNIQUE INDEX CONCURRENTLY, then "
                             f"ADD CONSTRAINT ... {kind} USING INDEX that_index.")
            return

        # ADD [COLUMN] name type ...
        a = re.match(rf"^ADD (?:COLUMN )?(?:IF NOT EXISTS )?({_ID}) (.*)$", action, I)
        if a and a.group(1).upper() not in {"CONSTRAINT", "EXCLUDE"}:
            col = ident_name(a.group(1))
            definition = f"{a.group(1)} {a.group(2)}"
            if "REFERENCES" in up:
                self.ctx.fk_columns.append((table, col, stmt))
            if new:
                return
            if "NOT NULL" in up and " DEFAULT " not in f" {up} ":
                self.add(stmt, "add-not-null-no-default", "high", f"NOT NULL column without a default on {table}",
                         f"{table} already has rows, and they'd all get NULL in {col}, so this statement fails "
                         "on any non-empty table.",
                         "Add the column as nullable (or with a DEFAULT), backfill it, then add the NOT NULL "
                         "constraint safely.")
            if VOLATILE_DEFAULTS.search(action) or SERIAL_TYPES.match(definition) or re.search(r"\bSTORED\b", up):
                self.add(stmt, "volatile-default", "medium", f"New column forces a rewrite of {table}",
                         "A column whose default changes per row (random(), gen_random_uuid(), clock_timestamp(), "
                         "serial, or a STORED generated column) makes PostgreSQL rewrite every row while holding "
                         "an ACCESS EXCLUSIVE lock.",
                         "Add the column with no default (or a constant one), backfill in batches, then set the default.")
            return

        # DROP [COLUMN] name   (but not DROP CONSTRAINT)
        d = re.match(rf"^DROP (?:COLUMN )?(?:IF EXISTS )?({_ID})", action, I)
        if d and d.group(1).upper() not in {"CONSTRAINT"}:
            if not new:
                col = ident_name(d.group(1))
                self.add(stmt, "drop-column", "high", f"Dropping column {table}.{col}",
                         "The data in this column is gone for good, and any running code that still selects or "
                         "writes it starts throwing errors.",
                         "Deploy code that no longer uses the column first (in ORMs, mark it ignored), then drop it "
                         "in a later release.")
            return

        # ALTER [COLUMN] name ...
        col_match = re.match(rf"^ALTER (?:COLUMN )?({_ID}) (.*)$", action, I)
        if col_match and not new:
            col = ident_name(col_match.group(1))
            what = col_match.group(2).upper()
            if re.match(r"^(SET DATA )?TYPE\b", what):
                self.add(stmt, "alter-column-type", "high", f"Changing the type of {table}.{col}",
                         "Most type changes rewrite the entire table and rebuild its indexes under an ACCESS "
                         "EXCLUSIVE lock, so the table is unavailable until it finishes. (Exceptions: varchar -> "
                         "text, or making a varchar longer.)",
                         "Add a new column with the new type, backfill it in batches, switch the app over, then "
                         "drop the old column.")
            elif what.startswith("SET NOT NULL"):
                self.add(stmt, "set-not-null", "medium", f"SET NOT NULL scans {table}",
                         "PostgreSQL scans every row to check for NULLs while holding an ACCESS EXCLUSIVE lock.",
                         "First add CHECK (col IS NOT NULL) NOT VALID and VALIDATE it. Then SET NOT NULL "
                         "is instant (PostgreSQL 12+), and you can drop the CHECK.")

    # ------------------------------------------------------------------ whole-file checks
    def finish(self) -> None:
        for table, col, stmt in self.ctx.fk_columns:
            if (table, col) not in self.ctx.indexed:
                existing = "" if self.is_new(table) else " (unless one already exists outside this migration)"
                self.add(stmt, "fk-missing-index", "low", f"No index on foreign key {table}.{col}",
                         f"PostgreSQL doesn't index foreign key columns automatically, and this migration doesn't "
                         f"create one{existing}. Without it, joins on {table}.{col}, and deletes from the parent "
                         f"table, have to scan all of {table}.",
                         f"CREATE INDEX CONCURRENTLY ON {table} ({col});")

        first = self.ctx.first_locking_stmt
        if first is not None and not self.ctx.has_lock_timeout:
            self.add(first, "missing-lock-timeout", "low", "No lock_timeout set",
                     "ALTER TABLE needs a lock on the table. If a long-running query holds it, the ALTER waits, "
                     "and every other query on that table queues up behind it, which can take your app down.",
                     "Start the migration with SET lock_timeout = '5s'; and retry if it times out.")


def analyze(sql: str) -> Report:
    return Analyzer().run(sql)
