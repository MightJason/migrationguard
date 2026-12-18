"""Command-line interface.

    migrationguard migrations/*.sql
    migrationguard --ai --fail-on medium migrations/0042_orders.sql
    migrationguard --format json migration.sql

Exits with status 1 when a finding is at or above --fail-on, so it can gate a CI job.
"""

from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path

from .analyzer import SEVERITY_ORDER, analyze

COLORS = {"high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "dim": "\033[2m", "bold": "\033[1m", "reset": "\033[0m"}


def _c(text: str, color: str, enabled: bool) -> str:
    return f"{COLORS[color]}{text}{COLORS['reset']}" if enabled else text


def expand(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        matches = glob.glob(p) or [p]  # Windows shells don't expand globs
        files.extend(Path(m) for m in sorted(matches))
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="migrationguard", description="Catch risky PostgreSQL migrations.")
    parser.add_argument("files", nargs="+", help="migration .sql files (globs allowed); use - for stdin")
    parser.add_argument("--ai", action="store_true", help="add a written review from Claude (needs ANTHROPIC_API_KEY)")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "never"], default="high",
                        help="exit 1 if any finding is at least this severe (default: high)")
    parser.add_argument("--no-color", action="store_true")
    args = parser.parse_args(argv)

    color = sys.stdout.isatty() and not args.no_color
    threshold = SEVERITY_ORDER.get(args.fail_on, 99)
    failed = False
    json_out = []

    for path in expand(args.files):
        if str(path) == "-":
            sql = sys.stdin.read()
        else:
            try:
                sql = path.read_text(encoding="utf-8")
            except OSError as e:
                print(f"error: can't read {path}: {e.strerror}", file=sys.stderr)
                return 2

        report = analyze(sql)
        failed |= any(SEVERITY_ORDER[f.severity] >= threshold for f in report.findings)
        result = report.to_dict()

        if args.ai:
            from .llm import AIReviewError, ai_review  # imported lazily: the SDK is optional for rule checks

            try:
                result["ai_review"] = ai_review(sql, report)
            except AIReviewError as e:
                result["ai_error"] = str(e)

        if args.format == "json":
            json_out.append({"file": str(path), **result})
            continue

        verdict_color = {"dangerous": "high", "review": "medium", "safe": "dim"}[report.verdict]
        print(_c(f"{path}", "bold", color) + f"  {_c(report.verdict.upper(), verdict_color, color)}"
              f"  risk {report.score}/100, {report.statement_count} statements")
        for f in report.findings:
            print(f"  {_c(f.severity.upper().ljust(6), f.severity, color)} line {f.line:<4} {f.title}  "
                  + _c(f"[{f.rule}]", "dim", color))
            print(f"         {f.message}")
            print(f"         {_c('fix:', 'bold', color)} {f.fix}")
        if not report.findings:
            print("  no risky patterns found")
        if "ai_review" in result:
            print("\n" + _c("AI review", "bold", color) + "\n" + result["ai_review"])
        elif "ai_error" in result:
            print("\n" + _c(f"AI review unavailable: {result['ai_error']}", "medium", color))
        print()

    if args.format == "json":
        print(json.dumps(json_out, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
