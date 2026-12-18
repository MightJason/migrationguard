"""Split a SQL migration into statements.

The splitter understands enough PostgreSQL syntax to avoid the classic
"split on semicolons" bugs: it skips comments, and it does not split inside
string literals, quoted identifiers, or dollar-quoted bodies (functions, DO
blocks).

Each statement is returned twice:
  * ``raw``    - the original text, for showing to the user
  * ``masked`` - the same text with string literals and dollar-quoted bodies
                 blanked out, so the rules never match keywords that only
                 appear inside data (e.g. DEFAULT 'drop table').
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_DOLLAR_TAG = re.compile(r"\$[A-Za-z_]*\$")
_WHITESPACE = re.compile(r"\s+")


@dataclass
class Statement:
    index: int  # 1-based position in the migration
    line: int  # line where the statement starts
    raw: str
    masked: str

    @property
    def normalized(self) -> str:
        """Masked text with whitespace collapsed to single spaces."""
        return _WHITESPACE.sub(" ", self.masked).strip()


def split_statements(sql: str) -> list[Statement]:
    statements: list[Statement] = []
    raw: list[str] = []
    masked: list[str] = []
    start_line: int | None = None
    line = 1
    i, n = 0, len(sql)

    def flush() -> None:
        text = "".join(masked).strip()
        if text:
            statements.append(
                Statement(
                    index=len(statements) + 1,
                    line=start_line or line,
                    raw="".join(raw).strip(),
                    masked=text,
                )
            )
        raw.clear()
        masked.clear()

    while i < n:
        c = sql[i]

        # -- line comment
        if sql.startswith("--", i):
            end = sql.find("\n", i)
            i = n if end == -1 else end
            continue

        # /* block comment */
        if sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            end = n if end == -1 else end + 2
            line += sql.count("\n", i, end)
            raw.append(" ")
            masked.append(" ")
            i = end
            continue

        if start_line is None and not c.isspace() and c != ";":
            start_line = line

        # 'string literal' ('' is an escaped quote)
        if c == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'":
                    if j + 1 < n and sql[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            j = min(j + 1, n)
            literal = sql[i:j]
            raw.append(literal)
            masked.append("''")
            line += literal.count("\n")
            i = j
            continue

        # "quoted identifier" - kept as-is, rules need table/column names
        if c == '"':
            end = sql.find('"', i + 1)
            end = n if end == -1 else end + 1
            raw.append(sql[i:end])
            masked.append(sql[i:end])
            line += sql.count("\n", i, end)
            i = end
            continue

        # $tag$ dollar-quoted body $tag$
        if c == "$":
            m = _DOLLAR_TAG.match(sql, i)
            if m:
                tag = m.group(0)
                end = sql.find(tag, m.end())
                end = n if end == -1 else end + len(tag)
                body = sql[i:end]
                raw.append(body)
                masked.append("$$ $$")
                line += body.count("\n")
                i = end
                continue

        if c == ";":
            flush()
            start_line = None
            i += 1
            continue

        if c == "\n":
            line += 1
        raw.append(c)
        masked.append(c)
        i += 1

    flush()
    return statements


def split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split on ``sep`` only where it is not inside parentheses."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(depth - 1, 0)
        if ch == sep and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(ch)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    return parts
