"""Optional AI review with Claude.

The rule engine is fast and predictable, but it only knows the patterns it was
written for. The AI review reads the migration *and* the rule findings, then
confirms or dismisses each one, catches things the rules missed, and suggests
a safer rewrite.

It only runs when credentials are available (ANTHROPIC_API_KEY), so the tool
works fine without it.
"""

from __future__ import annotations

import json
import os

import anthropic

from .analyzer import Report

MODEL = os.environ.get("MIGRATIONGUARD_MODEL", "claude-opus-5-5")

SYSTEM_PROMPT = """\
You are a senior PostgreSQL DBA reviewing a schema migration before it runs \
against a production database. Assume existing tables are large and serve live \
traffic, unless the migration creates them.

You'll receive the migration SQL and the findings from a rule-based linter. Write \
a short review in Markdown:

1. **Verdict**: one sentence. Is it safe to run as written?
2. **Risks**: most serious first. For each: what lock is taken or what breaks, \
and what users would notice. Confirm or dismiss each linter finding (linters \
have false positives), and add anything the linter missed.
3. **Safer version**: a rewritten migration in a ```sql code block. Skip this \
section if no changes are needed.

Be concrete and brief; a busy engineer will read this in a pull request. Don't \
make up table sizes or facts that aren't in the SQL."""


class AIReviewError(Exception):
    pass


def ai_available() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))


def ai_review(sql: str, report: Report, client: anthropic.Anthropic | None = None) -> str:
    """Return a Markdown review of the migration from Claude."""
    client = client or anthropic.Anthropic()
    findings = json.dumps(
        [
            {k: f[k] for k in ("rule", "severity", "title", "statement", "line")}
            for f in report.to_dict()["findings"]
        ],
        indent=2,
    )
    user_message = (
        f"<migration>\n{sql}\n</migration>\n\n"
        f"<linter_findings>\n{findings}\n</linter_findings>"
    )

    try:
        response = client.beta.messages.create(
            model=MODEL,
            max_tokens=16000,
            # If a safety classifier declines, retry on a fallback model in the same call.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            output_config={"effort": "medium"},
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_message}],
        )
    except anthropic.AuthenticationError as e:
        raise AIReviewError("Claude API credentials are missing or invalid.") from e
    except anthropic.RateLimitError as e:
        raise AIReviewError("Claude API rate limit hit. Try again in a minute.") from e
    except anthropic.APIStatusError as e:
        raise AIReviewError(f"Claude API error ({e.status_code}).") from e
    except anthropic.APIConnectionError as e:
        raise AIReviewError("Couldn't reach the Claude API.") from e

    if response.stop_reason == "refusal":
        raise AIReviewError("The AI review was declined for this input.")

    text = "".join(block.text for block in response.content if block.type == "text").strip()
    if not text:
        raise AIReviewError("The AI review came back empty.")
    return text
