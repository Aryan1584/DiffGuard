import hashlib
import hmac
import json
import uuid

from fastapi.testclient import TestClient

from app import github_integration
from app.main import app


client = TestClient(app)
_SECRET = "test-webhook-secret"


def _signature(body: bytes, secret: str = _SECRET) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _post_webhook(body: bytes, delivery_id: str | None = None):
    headers = {
        "Content-Type": "application/json",
        "X-Hub-Signature-256": _signature(body),
        "X-GitHub-Event": "pull_request",
    }
    if delivery_id:
        headers["X-GitHub-Delivery"] = delivery_id
    return client.post("/api/v1/webhooks/github", content=body, headers=headers)


def test_webhook_rejects_missing_or_invalid_signature(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", _SECRET)
    body = json.dumps({"action": "opened"}).encode("utf-8")

    missing = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={"X-GitHub-Event": "pull_request"},
    )
    invalid = client.post(
        "/api/v1/webhooks/github",
        content=body,
        headers={
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": "sha256=" + "0" * 64,
        },
    )

    assert missing.status_code == 401
    assert invalid.status_code == 401


def test_webhook_accepts_valid_signature_and_skips_without_credentials(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", _SECRET)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_APP_ID", raising=False)
    monkeypatch.delenv("GITHUB_INSTALLATION_ID", raising=False)
    monkeypatch.delenv("GITHUB_PRIVATE_KEY", raising=False)
    body = json.dumps({"action": "opened"}).encode("utf-8")

    response = _post_webhook(body, str(uuid.uuid4()))

    assert response.status_code == 202
    assert response.json() == {
        "status": "skipped",
        "reason": "github_credentials_not_configured",
    }


def test_webhook_duplicate_delivery_is_ignored(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", _SECRET)
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    processed: list[dict[str, object]] = []
    monkeypatch.setattr(
        "app.main.process_pull_request_webhook",
        lambda payload: processed.append(payload),
    )
    delivery_id = str(uuid.uuid4())
    body = json.dumps(
        {
            "action": "opened",
            "number": 12,
            "repository": {"full_name": "example/project"},
            "pull_request": {"number": 12},
        }
    ).encode("utf-8")

    first = _post_webhook(body, delivery_id)
    second = _post_webhook(body, delivery_id)

    assert first.status_code == 202
    assert first.json()["status"] == "accepted"
    assert second.status_code == 202
    assert second.json()["reason"] == "duplicate_delivery"
    assert len(processed) == 1


def test_sticky_comment_updates_existing_comment(monkeypatch) -> None:
    calls: list[tuple[str, str, dict | None]] = []

    def fake_request(method, path, *, token, accept="application/vnd.github+json", body=None):
        calls.append((method, path, body))
        if method == "GET":
            return [{"id": 321, "body": "<!-- diffguard-audit -->\nprevious audit"}]
        return None

    monkeypatch.setattr(github_integration, "github_request", fake_request)

    github_integration.upsert_review_comment(
        "example",
        "project",
        12,
        "test-token",
        "<!-- diffguard-audit -->\nupdated audit",
    )

    assert calls[0][0] == "GET"
    assert calls[1] == (
        "PATCH",
        "/repos/example/project/issues/12/comments/321",
        {"body": "<!-- diffguard-audit -->\nupdated audit"},
    )
    assert not any(method == "POST" for method, _, _ in calls)


def test_sticky_comment_creates_comment_when_marker_is_absent(monkeypatch) -> None:
    calls: list[tuple[str, str, dict | None]] = []

    def fake_request(method, path, *, token, accept="application/vnd.github+json", body=None):
        calls.append((method, path, body))
        if method == "GET":
            return [{"id": 55, "body": "a human comment"}]
        return None

    monkeypatch.setattr(github_integration, "github_request", fake_request)
    comment = "<!-- diffguard-audit -->\nfirst audit"

    github_integration.upsert_review_comment(
        "example",
        "project",
        12,
        "test-token",
        comment,
    )

    assert calls[-1] == (
        "POST",
        "/repos/example/project/issues/12/comments",
        {"body": comment},
    )
