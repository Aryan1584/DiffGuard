from fastapi.testclient import TestClient

from app.github_integration import GitHubAPIError, fetch_pull_request_diff
from app.main import app


client = TestClient(app)
_SQL_DIFF = (
    "diff --git a/migrations/drop.sql b/migrations/drop.sql\n"
    "--- a/migrations/drop.sql\n"
    "+++ b/migrations/drop.sql\n"
    "@@ -1 +1 @@\n"
    "-SELECT 1;\n"
    "+DROP TABLE users;\n"
)


def test_github_pr_diff_fetch_supports_public_unauthenticated_repos(monkeypatch) -> None:
    for variable in (
        "GITHUB_TOKEN",
        "GITHUB_APP_ID",
        "GITHUB_INSTALLATION_ID",
        "GITHUB_PRIVATE_KEY",
    ):
        monkeypatch.delenv(variable, raising=False)
    calls: list[tuple[str, str, int | None, str]] = []

    def fake_request(method, path, *, token, accept):
        calls.append((method, path, token, accept))
        return _SQL_DIFF

    monkeypatch.setattr("app.github_integration.github_request", fake_request)

    assert fetch_pull_request_diff("example", "project", 42) == _SQL_DIFF
    assert calls == [
        (
            "GET",
            "/repos/example/project/pulls/42",
            None,
            "application/vnd.github.v3.diff",
        )
    ]


def test_github_pr_audit_fetches_diff_and_returns_audit_response(monkeypatch) -> None:
    fetches: list[tuple[str, str, int]] = []

    def fake_fetch(owner: str, repo: str, number: int) -> str:
        fetches.append((owner, repo, number))
        return _SQL_DIFF

    monkeypatch.setattr("app.main.fetch_pull_request_diff", fake_fetch)

    response = client.post(
        "/api/v1/audit/github-pr",
        json={
            "pr_url": " https://github.com/example/project/pull/42 ",
            "use_llm": False,
        },
    )

    assert response.status_code == 200
    assert fetches == [("example", "project", 42)]
    assert set(response.json()) == {
        "risk_level",
        "breaking_change_detected",
        "findings",
        "latency_ms",
        "rules_triggered",
    }
    assert response.json()["risk_level"] == "CRITICAL"
    assert response.json()["findings"][0]["rule_id"] == "DG-SQL-001"


def test_github_pr_audit_accepts_repo_and_number(monkeypatch) -> None:
    fetches: list[tuple[str, str, int]] = []
    monkeypatch.setattr(
        "app.main.fetch_pull_request_diff",
        lambda owner, repo, number: fetches.append((owner, repo, number)) or _SQL_DIFF,
    )

    response = client.post(
        "/api/v1/audit/github-pr",
        json={"repo": "example/project", "pr_number": 42},
    )

    assert response.status_code == 200
    assert fetches == [("example", "project", 42)]


def test_github_pr_audit_rejects_invalid_url(monkeypatch) -> None:
    monkeypatch.setattr(
        "app.main.fetch_pull_request_diff",
        lambda *_: (_ for _ in ()).throw(AssertionError("should not fetch invalid URL")),
    )

    response = client.post(
        "/api/v1/audit/github-pr",
        json={"pr_url": "https://example.com/example/project/pull/42"},
    )

    assert response.status_code == 400
    assert "GitHub" in response.json()["detail"]


def test_github_pr_audit_maps_not_found_and_rate_limit_errors(monkeypatch) -> None:
    def not_found(*_):
        raise GitHubAPIError(404, "Pull request not found or repository is private.")

    monkeypatch.setattr("app.main.fetch_pull_request_diff", not_found)
    not_found_response = client.post(
        "/api/v1/audit/github-pr",
        json={"pr_url": "https://github.com/example/project/pull/404"},
    )
    assert not_found_response.status_code == 404
    assert "private" in not_found_response.json()["detail"]

    def rate_limited(*_):
        raise GitHubAPIError(429, "GitHub API rate limit exceeded. Try again later.")

    monkeypatch.setattr("app.main.fetch_pull_request_diff", rate_limited)
    rate_limited_response = client.post(
        "/api/v1/audit/github-pr",
        json={"pr_url": "https://github.com/example/project/pull/42"},
    )
    assert rate_limited_response.status_code == 429
