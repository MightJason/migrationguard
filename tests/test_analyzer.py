import pytest

from migrationguard import analyze
from migrationguard.parser import split_statements


def rules(sql: str) -> set[str]:
    return {f.rule for f in analyze(sql).findings}


# Every test that alters an existing table also triggers "missing-lock-timeout";
# this prefix turns that off when we want to test one rule on its own.
LT = "SET lock_timeout = '5s';\n"


# --------------------------------------------------------------------- parser
class TestSplitter:
    def test_splits_on_semicolons(self):
        stmts = split_statements("SELECT 1; SELECT 2;\nSELECT 3")
        assert [s.normalized for s in stmts] == ["SELECT 1", "SELECT 2", "SELECT 3"]

    def test_ignores_semicolons_in_strings_and_comments(self):
        sql = "INSERT INTO t VALUES ('a;b'); -- not; a statement\n/* also; not */ SELECT 1;"
        assert len(split_statements(sql)) == 2

    def test_dollar_quoted_function_body_is_one_statement(self):
        sql = """
        CREATE FUNCTION f() RETURNS void AS $$
        BEGIN
            DROP TABLE users;
        END;
        $$ LANGUAGE plpgsql;
        SELECT 1;
        """
        stmts = split_statements(sql)
        assert len(stmts) == 2
        assert "DROP TABLE" not in stmts[0].masked  # body is masked out
        assert "DROP TABLE" in stmts[0].raw

    def test_tracks_line_numbers(self):
        stmts = split_statements("SELECT 1;\n\n-- comment\nSELECT 2;")
        assert [s.line for s in stmts] == [1, 4]

    def test_escaped_quote_in_string(self):
        stmts = split_statements("SELECT 'it''s; fine'; SELECT 2;")
        assert len(stmts) == 2


# --------------------------------------------------------------------- rules
@pytest.mark.parametrize(
    "sql, rule",
    [
        ("CREATE INDEX idx ON orders (customer_id);", "index-not-concurrently"),
        ("CREATE UNIQUE INDEX idx ON public.orders USING btree (email);", "index-not-concurrently"),
        ("DROP INDEX idx_orders;", "drop-index-not-concurrently"),
        ("DROP TABLE orders;", "drop-table"),
        ("TRUNCATE orders;", "truncate"),
        ("UPDATE orders SET status = 'x';", "unbounded-update"),
        ("DELETE FROM orders;", "unbounded-delete"),
        ("VACUUM FULL orders;", "vacuum-full"),
        ("REINDEX TABLE orders;", "reindex"),
        (LT + "ALTER TABLE orders DROP COLUMN notes;", "drop-column"),
        (LT + "ALTER TABLE orders ADD COLUMN status text NOT NULL;", "add-not-null-no-default"),
        (LT + "ALTER TABLE orders ADD COLUMN pid uuid DEFAULT gen_random_uuid();", "volatile-default"),
        (LT + "ALTER TABLE orders ADD COLUMN seq bigserial;", "volatile-default"),
        (LT + "ALTER TABLE orders ALTER COLUMN total TYPE numeric(12,2);", "alter-column-type"),
        (LT + "ALTER TABLE orders ALTER COLUMN email SET NOT NULL;", "set-not-null"),
        (LT + "ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (cid) REFERENCES c (id);", "fk-not-valid"),
        (LT + "ALTER TABLE orders ADD CONSTRAINT positive CHECK (total > 0);", "check-not-valid"),
        (LT + "ALTER TABLE orders ADD CONSTRAINT uq UNIQUE (email);", "constraint-builds-index"),
        (LT + "ALTER TABLE orders RENAME COLUMN a TO b;", "rename"),
        (LT + "ALTER TABLE orders RENAME TO purchases;", "rename"),
        ("ALTER TABLE orders ADD COLUMN note text;", "missing-lock-timeout"),
        ("CREATE TABLE t (id serial PRIMARY KEY);", "int-primary-key"),
        ("BEGIN; CREATE INDEX CONCURRENTLY idx ON orders (a); COMMIT;", "concurrently-in-transaction"),
    ],
)
def test_rule_fires(sql, rule):
    assert rule in rules(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "CREATE INDEX CONCURRENTLY idx ON orders (customer_id);",
        "DROP INDEX CONCURRENTLY idx;",
        "UPDATE orders SET status = 'x' WHERE id < 1000;",
        LT + "ALTER TABLE orders ADD COLUMN note text;",
        LT + "ALTER TABLE orders ADD COLUMN status text NOT NULL DEFAULT 'pending';",
        LT + "ALTER TABLE orders ADD COLUMN created_at timestamptz DEFAULT now();",  # now() is stable, no rewrite
        LT + "ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (cid) REFERENCES c (id) NOT VALID;"
        "CREATE INDEX CONCURRENTLY ON orders (cid);",
        LT + "ALTER TABLE orders ALTER COLUMN note SET DEFAULT 'x';",
        LT + "ALTER TABLE orders DROP CONSTRAINT old_check;",
        "INSERT INTO settings (k, v) VALUES ('mode', 'DROP TABLE users');",  # keywords inside strings
    ],
)
def test_safe_sql_has_no_findings(sql):
    assert analyze(sql).findings == []


def test_new_tables_are_exempt_from_lock_rules():
    sql = """
    CREATE TABLE events (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        user_id bigint NOT NULL REFERENCES users (id),
        kind text
    );
    CREATE INDEX idx_events_user ON events (user_id);
    ALTER TABLE events ADD COLUMN source text NOT NULL;
    ALTER TABLE events ALTER COLUMN kind TYPE varchar(50);
    """
    assert analyze(sql).findings == []


def test_foreign_key_without_index():
    sql = "CREATE TABLE events (id bigint PRIMARY KEY, user_id bigint REFERENCES users (id));"
    assert rules(sql) == {"fk-missing-index"}


def test_foreign_key_index_created_later_counts():
    sql = """
    CREATE TABLE events (id bigint PRIMARY KEY, user_id bigint, FOREIGN KEY (user_id) REFERENCES users (id));
    CREATE INDEX ON events (user_id);
    """
    assert analyze(sql).findings == []


def test_multiple_actions_in_one_alter():
    sql = LT + "ALTER TABLE orders ADD COLUMN a int NOT NULL, ALTER COLUMN b TYPE text, DROP COLUMN c;"
    assert rules(sql) == {"add-not-null-no-default", "alter-column-type", "drop-column"}


def test_quoted_and_schema_qualified_names():
    sql = 'CREATE TABLE "Events" (id bigint PRIMARY KEY); CREATE INDEX ON public."Events" (id);'
    assert analyze(sql).findings == []


# --------------------------------------------------------------------- report
def test_report_verdict_and_score():
    report = analyze("DROP TABLE a; DROP INDEX b;")
    assert report.verdict == "dangerous"
    assert report.score == 40  # high (30) + medium (10)
    assert report.counts() == {"high": 1, "medium": 1, "low": 0}
    # most severe first
    assert [f.severity for f in report.findings] == ["high", "medium"]


def test_safe_report():
    report = analyze("SELECT 1;")
    assert report.verdict == "safe"
    assert report.score == 0


def test_score_is_capped():
    assert analyze("DROP TABLE a; DROP TABLE b; DROP TABLE c; DROP TABLE d;").score == 100


def test_finding_points_to_right_line():
    report = analyze("SELECT 1;\n\nDROP TABLE users;")
    assert report.findings[0].line == 3
    assert report.findings[0].statement == 2
