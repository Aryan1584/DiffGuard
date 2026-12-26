"""GitHub API helpers and safe pull-request webhook processing."""

import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlsplit
from urllib.request import Request, urlopen

from dotenv import load_dotenv

from app.parser.diff_parser import parse_diff
from app.rules.engine import RuleEngine

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

logger = logging.getLogger(__name__)
_GITHUB_API = "https://api.github.com"
_REQUEST_TIMEOUT_SECONDS = 12
_DELIVERY_LIMIT = 10_000
_delivery_lock = threading.Lock()
_processed_deliveries: set[str] = set()
_delivery_order: deque[str] = deque()


class GitHubAPIError(RuntimeError):
    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code


def parse_pull_request_url(pr_url: str) -> tuple[str, str, int]:
    """Validate a canonical GitHub pull-request URL and return its identity."""
    try:
        parsed = urlsplit(pr_url.strip())
        path = unquote(parsed.path)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Enter a valid GitHub pull request URL.") from exc

    if (
        parsed.scheme != "https"
        or parsed.hostname != "github.com"
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Enter a public GitHub URL in https://github.com/owner/repo/pull/123 format.")

    match = re.fullmatch(r"/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/([0-9]+)/?", path)
    if match is None:
        raise ValueError("Enter a GitHub pull request URL in https://github.com/owner/repo/pull/123 format.")

    owner, repo, number = match.groups()
    if owner in {".", ".."} or repo in {".", ".."}:
        raise ValueError("Enter a valid GitHub owner and repository.")
    return owner, repo, int(number)


def verify_webhook_signature(payload: bytes, signature: str | None, secret: str | None) -> bool:
    """Verify GitHub's SHA-256 HMAC signature in constant time."""
    if not secret or not signature:
        return False
    if not re.fullmatch(r"sha256=[0-9a-fA-F]{64}", signature):
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"), payload, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


def has_github_credentials() -> bool:
    if os.getenv("GITHUB_TOKEN"):
        return True
    return all(
        os.getenv(name)
        for name in (
            "GITHUB_APP_ID",
            "GITHUB_INSTALLATION_ID",
            "GITHUB_PRIVATE_KEY",
        )
    )


def _github_app_token() -> str:
    import jwt

    app_id = os.environ["GITHUB_APP_ID"]
    installation_id = os.environ["GITHUB_INSTALLATION_ID"]
    private_key = os.environ["GITHUB_PRIVATE_KEY"].replace("\\n", "\n")
    now = int(time.time())
    app_jwt = jwt.encode(
        {"iat": now - 60, "exp": now + 540, "iss": app_id},
        private_key,
        algorithm="RS256",
    )
    token_payload = github_request(
        "POST",
        f"/app/installations/{quote(installation_id, safe='')}/access_tokens",
        token=app_jwt,
        accept="application/vnd.github+json",
    )
    token = token_payload.get("token") if isinstance(token_payload, dict) else None
    if not isinstance(token, str) or not token:
        raise RuntimeError("GitHub App installation token response was invalid.")
    return token


def get_github_token() -> str:
    """Return a configured app installation token or PAT."""
    if all(
        os.getenv(name)
        for name in (
            "GITHUB_APP_ID",
            "GITHUB_INSTALLATION_ID",
            "GITHUB_PRIVATE_KEY",
        )
    ):
        return _github_app_token()
    token = os.getenv("GITHUB_TOKEN")
    if token:
        return token
    raise RuntimeError("GitHub credentials are not configured.")


def github_request(
    method: str,
    path: str,
    *,
    token: str | None,
    accept: str = "application/vnd.github+json",
    body: dict[str, Any] | None = None,
) -> Any:
    request = Request(
        f"{_GITHUB_API}{path}",
        data=json.dumps(body).encode("utf-8") if body is not None else None,
        headers={
            "Accept": accept,
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        method=method,
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urlopen(request, timeout=_REQUEST_TIMEOUT_SECONDS) as response:
            content = response.read()
    except HTTPError as exc:
        try:
            error_payload = json.loads(exc.read().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            error_payload = {}
        api_message = (
            error_payload.get("message", "")
            if isinstance(error_payload, dict)
            else ""
        )
        rate_limited = exc.code == 429 or (
            exc.code == 403
            and (
                exc.headers.get("X-RateLimit-Remaining") == "0"
                or "rate limit" in str(api_message).lower()
            )
        )
        if exc.code == 404:
            status_code = 404
            message = "Pull request not found or repository is private."
        elif rate_limited:
            status_code = 429
            message = "GitHub API rate limit exceeded. Try again later."
        elif 400 <= exc.code < 500:
            status_code = exc.code
            message = "GitHub rejected the request. Check repository access and credentials."
        else:
            status_code = 502
            message = "GitHub API is temporarily unavailable."
        raise GitHubAPIError(status_code, message) from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise GitHubAPIError(502, "Unable to reach the GitHub API.") from exc
    if not content:
        return None
    if accept == "application/vnd.github.v3.diff":
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GitHubAPIError(502, "GitHub returned a diff that was not valid UTF-8.") from exc
    try:
        return json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GitHubAPIError(502, "GitHub API returned an invalid response.") from exc


def fetch_pull_request_diff(owner: str, repo: str, number: int) -> str:
    try:
        token = get_github_token()
    except Exception as exc:
        token = os.getenv("GITHUB_TOKEN")
        if not token and all(
            os.getenv(name)
            for name in (
                "GITHUB_APP_ID",
                "GITHUB_INSTALLATION_ID",
                "GITHUB_PRIVATE_KEY",
            )
        ):
            raise GitHubAPIError(502, "Could not obtain a GitHub App access token.") from exc
    result = github_request(
        "GET",
        f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}/pulls/{number}",
        token=token,
        accept="application/vnd.github.v3.diff",
    )
    if not isinstance(result, str) or not result.strip():
        raise GitHubAPIError(502, "GitHub returned an empty pull-request diff.")
    return result


def _markdown_inline(value: str) -> str:
    return value.replace("\\", "\\\\").replace("`", "\\`").replace("|", "\\|").replace("\n", " ")


def format_review_comment(result: Any) -> str:
    lines = [
        "<!-- diffguard-audit -->",
        "## DiffGuard audit",
        "",
        f"**Risk:** {result.risk_level}  ",
        f"**Breaking change:** {'Detected' if result.breaking_change_detected else 'Not detected'}  ",
        f"**Rules triggered:** {result.rules_triggered}",
    ]
    if result.findings:
        lines.extend(["", "| Risk | Rule | Location | Finding |", "| --- | --- | --- | --- |"])
        for finding in result.findings:
            location = finding.file_path
            if finding.line_number is not None:
                location += f":{finding.line_number}"
            lines.append(
                "| "
                + " | ".join(
                    (
                        _markdown_inline(finding.risk_level),
                        _markdown_inline(finding.rule_id),
                        f"`{_markdown_inline(location)}`",
                        _markdown_inline(finding.message),
                    )
                )
                + " |"
            )
    else:
        lines.extend(["", "No deterministic findings."])
    lines.extend(["", "_Generated by DiffGuard._"])
    return "\n".join(lines)


def upsert_review_comment(
    owner: str,
    repo: str,
    issue_number: int,
    token: str,
    comment_body: str,
) -> None:
    base_path = f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}/issues/{issue_number}/comments"
    existing = None
    for page in range(1, 101):
        comments = github_request(
            "GET",
            f"{base_path}?per_page=100&page={page}",
            token=token,
        )
        if not isinstance(comments, list):
            raise RuntimeError("GitHub comments response was invalid.")
        existing = next(
            (
                comment
                for comment in comments
                if isinstance(comment, dict)
                and "<!-- diffguard-audit -->" in str(comment.get("body", ""))
            ),
            None,
        )
        if existing is not None or len(comments) < 100:
            break

    if existing is not None:
        comment_id = existing.get("id")
        if not isinstance(comment_id, int):
            raise RuntimeError("Existing DiffGuard comment had no valid id.")
        github_request(
            "PATCH",
            f"{base_path}/{comment_id}",
            token=token,
            body={"body": comment_body},
        )
    else:
        github_request(
            "POST",
            base_path,
            token=token,
            body={"body": comment_body},
        )


def claim_delivery(delivery_id: str) -> bool:
    """Reserve a delivery id once per running process."""
    with _delivery_lock:
        if delivery_id in _processed_deliveries:
            return False
        _processed_deliveries.add(delivery_id)
        _delivery_order.append(delivery_id)
        if len(_delivery_order) > _DELIVERY_LIMIT:
            expired = _delivery_order.popleft()
            _processed_deliveries.discard(expired)
        return True


def process_pull_request_webhook(payload: dict[str, Any]) -> None:
    """Fetch, audit, and update the sticky comment for a pull-request event."""
    try:
        repository = payload.get("repository")
        pull_request = payload.get("pull_request")
        if not isinstance(repository, dict) or not isinstance(pull_request, dict):
            logger.warning("DiffGuard webhook skipped: repository or pull request data missing.")
            return
        full_name = repository.get("full_name")
        number = pull_request.get("number") or payload.get("number")
        if (
            not isinstance(full_name, str)
            or not re.fullmatch(r"[^/\s]+/[^/\s]+", full_name)
            or not isinstance(number, int)
            or number < 1
        ):
            logger.warning("DiffGuard webhook skipped: invalid repository or pull request identity.")
            return
        if not has_github_credentials():
            logger.warning("DiffGuard webhook skipped: GitHub credentials are not configured.")
            return

        owner, repo = full_name.split("/", 1)
        token = get_github_token()
        diff = github_request(
            "GET",
            f"/repos/{quote(owner, safe='')}/{quote(repo, safe='')}/pulls/{number}",
            token=token,
            accept="application/vnd.github.v3.diff",
        )
        if not isinstance(diff, str) or not diff.strip():
            logger.warning("DiffGuard webhook skipped: GitHub returned an empty pull-request diff.")
            return

        result = RuleEngine().run(parse_diff(diff))
        comment_body = format_review_comment(result)
        upsert_review_comment(
            owner,
            repo,
            number,
            token,
            comment_body,
        )
        logger.info("DiffGuard audit comment updated for %s#%s.", full_name, number)
    except Exception:
        logger.exception("DiffGuard webhook processing failed safely.")
