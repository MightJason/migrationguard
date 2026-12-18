"""FastAPI app: a JSON API plus a one-page web UI.

Run locally:  uvicorn migrationguard.web:app --reload
"""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import __version__
from .analyzer import analyze
from .llm import AIReviewError, ai_available, ai_review

STATIC_DIR = Path(__file__).parent / "static"
MAX_SQL_CHARS = 50_000

# A public demo with an API key behind it needs a spending guard.
AI_LIMIT_PER_HOUR = int(os.environ.get("AI_REVIEWS_PER_HOUR", "10"))
_ai_calls: dict[str, deque[float]] = defaultdict(deque)

app = FastAPI(
    title="MigrationGuard",
    version=__version__,
    description="Catch risky PostgreSQL migrations before they hit production.",
)


class ReviewRequest(BaseModel):
    sql: str = Field(..., max_length=MAX_SQL_CHARS, description="The migration SQL to review.")
    ai: bool = Field(False, description="Also ask Claude for a written review.")


def _allow_ai_call(client_id: str) -> bool:
    now = time.monotonic()
    calls = _ai_calls[client_id]
    while calls and now - calls[0] > 3600:
        calls.popleft()
    if len(calls) >= AI_LIMIT_PER_HOUR:
        return False
    calls.append(now)
    return True


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "version": __version__, "ai_available": ai_available()}


@app.post("/api/review")
def review(body: ReviewRequest, request: Request) -> dict:
    if not body.sql.strip():
        raise HTTPException(status_code=400, detail="Paste a migration to review.")

    report = analyze(body.sql)
    result = report.to_dict()
    result["ai_review"] = None
    result["ai_error"] = None

    if body.ai:
        client_id = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )
        if not ai_available():
            result["ai_error"] = "AI review isn't set up on this server."
        elif not _allow_ai_call(client_id):
            result["ai_error"] = f"AI review limit reached ({AI_LIMIT_PER_HOUR} per hour). The rule checks still work."
        else:
            try:
                result["ai_review"] = ai_review(body.sql, report)
            except AIReviewError as e:
                result["ai_error"] = str(e)

    return result
