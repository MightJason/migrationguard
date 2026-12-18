import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from migrationguard import cli, llm, web


@pytest.fixture
def client(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    web._ai_calls.clear()
    return TestClient(web.app)


# --------------------------------------------------------------------- web
def test_index_page(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "MigrationGuard" in res.text


def test_health_reports_ai_off(client):
    assert client.get("/api/health").json()["ai_available"] is False


def test_review_returns_findings(client):
    res = client.post("/api/review", json={"sql": "DROP TABLE users;"})
    data = res.json()
    assert res.status_code == 200
    assert data["verdict"] == "dangerous"
    assert data["findings"][0]["rule"] == "drop-table"
    assert data["ai_review"] is None


def test_review_rejects_empty_sql(client):
    assert client.post("/api/review", json={"sql": "   "}).status_code == 400


def test_review_rejects_huge_sql(client):
    assert client.post("/api/review", json={"sql": "x" * 60_000}).status_code == 422


def test_ai_requested_without_key(client):
    data = client.post("/api/review", json={"sql": "DROP TABLE users;", "ai": True}).json()
    assert data["ai_review"] is None
    assert "isn't set up" in data["ai_error"]


def test_ai_review_and_rate_limit(client, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setattr(web, "AI_LIMIT_PER_HOUR", 2)
    monkeypatch.setattr(web, "ai_review", lambda sql, report: "**Verdict:** don't run this.")

    for _ in range(2):
        data = client.post("/api/review", json={"sql": "DROP TABLE users;", "ai": True}).json()
        assert data["ai_review"].startswith("**Verdict:**")

    data = client.post("/api/review", json={"sql": "DROP TABLE users;", "ai": True}).json()
    assert data["ai_review"] is None
    assert "limit" in data["ai_error"]


# --------------------------------------------------------------------- llm
class FakeMessages:
    def __init__(self, response):
        self.response = response
        self.kwargs = None

    def create(self, **kwargs):
        self.kwargs = kwargs
        return self.response


def fake_client(response):
    messages = FakeMessages(response)
    return SimpleNamespace(beta=SimpleNamespace(messages=messages)), messages


def test_ai_review_sends_sql_and_findings():
    from migrationguard import analyze

    response = SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text="Looks bad.")])
    client, messages = fake_client(response)
    sql = "DROP TABLE users;"
    assert llm.ai_review(sql, analyze(sql), client=client) == "Looks bad."
    prompt = messages.kwargs["messages"][0]["content"]
    assert sql in prompt and "drop-table" in prompt
    assert messages.kwargs["model"] == llm.MODEL


def test_ai_review_handles_refusal():
    from migrationguard import analyze

    client, _ = fake_client(SimpleNamespace(stop_reason="refusal", content=[]))
    with pytest.raises(llm.AIReviewError):
        llm.ai_review("SELECT 1;", analyze("SELECT 1;"), client=client)


# --------------------------------------------------------------------- cli
def test_cli_exit_codes(tmp_path, capsys):
    risky = tmp_path / "risky.sql"
    risky.write_text("DROP TABLE users;")
    ok = tmp_path / "ok.sql"
    ok.write_text("SELECT 1;")

    assert cli.main([str(ok), "--no-color"]) == 0
    assert cli.main([str(risky), "--no-color"]) == 1
    assert cli.main([str(risky), "--fail-on", "never"]) == 0
    assert "drop-table" in capsys.readouterr().out


def test_cli_json_output(tmp_path, capsys):
    f = tmp_path / "m.sql"
    f.write_text("DROP INDEX idx;")
    assert cli.main([str(f), "--format", "json"]) == 0  # medium is below the default --fail-on high
    out = json.loads(capsys.readouterr().out)
    assert out[0]["findings"][0]["rule"] == "drop-index-not-concurrently"


def test_cli_missing_file(capsys):
    assert cli.main(["does-not-exist.sql"]) == 2
