"""FastAPI application entry point for DiffGuard."""

import json
import logging
import os
import re
from pathlib import Path
from time import perf_counter
from typing import Final

from dotenv import load_dotenv
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.github_integration import (
    GitHubAPIError,
    claim_delivery,
    fetch_pull_request_diff,
    has_github_credentials,
    parse_pull_request_url,
    process_pull_request_webhook,
    verify_webhook_signature,
)
from app.parser.diff_parser import parse_diff
from app.llm.validator import verify_findings
from app.rules.engine import RuleEngine
from app.schemas import AuditRequest, AuditResponse, GitHubAuditRequest

APP_DIR: Final = Path(__file__).resolve().parent
PROJECT_DIR: Final = APP_DIR.parent
load_dotenv(PROJECT_DIR / ".env")
logger = logging.getLogger(__name__)
app: Final = FastAPI(title="DiffGuard")
rule_engine: Final = RuleEngine()
app.mount("/static", StaticFiles(directory=APP_DIR / "static"), name="static")


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    """Serve the DiffGuard web interface."""
    return FileResponse(APP_DIR / "static" / "index.html")


@app.get("/health")
def health() -> dict[str, str]:
    """Return the service health status."""
    return {"status": "ok", "service": "diffguard"}


@app.get("/api/v1/benchmarks")
def benchmarks() -> JSONResponse:
    """Return the latest benchmark summary, if available."""
    results_path = PROJECT_DIR / "benchmarks" / "results.json"
    try:
        with results_path.open(encoding="utf-8") as results_file:
            summary = json.load(results_file)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Benchmark results are not available.") from None

    return JSONResponse(content=summary)


@app.post("/api/v1/webhooks/github", status_code=202)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
) -> JSONResponse:
    """Verify GitHub webhook deliveries and queue supported PR audits."""
    raw_payload = await request.body()
    if not verify_webhook_signature(
        raw_payload,
        request.headers.get("X-Hub-Signature-256"),
        os.getenv("GITHUB_WEBHOOK_SECRET"),
    ):
        raise HTTPException(status_code=401, detail="Invalid or missing GitHub webhook signature.")

    try:
        payload = json.loads(raw_payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Webhook payload must be valid JSON.") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object.")

    event = request.headers.get("X-GitHub-Event")
    action = payload.get("action")
    if event != "pull_request" or action not in ("opened", "synchronize", "reopened"):
        return JSONResponse(
            status_code=202,
            content={"status": "skipped", "reason": "unsupported_event"},
        )

    if not has_github_credentials():
        logger.warning("GitHub webhook skipped: GitHub credentials are not configured.")
        return JSONResponse(
            status_code=202,
            content={"status": "skipped", "reason": "github_credentials_not_configured"},
        )

    delivery_id = request.headers.get("X-GitHub-Delivery")
    if not delivery_id:
        logger.warning("GitHub webhook skipped: X-GitHub-Delivery header is missing.")
        return JSONResponse(
            status_code=202,
            content={"status": "skipped", "reason": "delivery_id_missing"},
        )
    if not claim_delivery(delivery_id):
        return JSONResponse(
            status_code=202,
            content={"status": "ignored", "reason": "duplicate_delivery"},
        )

    background_tasks.add_task(process_pull_request_webhook, payload)
    return JSONResponse(
        status_code=202,
        content={"status": "accepted", "delivery_id": delivery_id},
    )


@app.post("/api/v1/audit", response_model=AuditResponse)
def audit(request: AuditRequest) -> AuditResponse:
    """Audit a unified diff using deterministic rules."""
    return _audit_diff(request.diff_text, request.use_llm, perf_counter())


@app.post("/api/v1/audit/github-pr", response_model=AuditResponse)
def audit_github_pr(request: GitHubAuditRequest) -> AuditResponse:
    """Fetch and audit a GitHub pull-request diff."""
    started_at = perf_counter()
    try:
        if request.pr_url is not None:
            owner, repo, number = parse_pull_request_url(request.pr_url)
        else:
            if request.repo is None or request.pr_number is None:
                raise ValueError("Provide either pr_url or both repo and pr_number.")
            if not re.fullmatch(
                r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
                request.repo.strip(),
            ):
                raise ValueError("repo must be in OWNER/REPO format.")
            owner, repo = request.repo.strip().split("/", 1)
            if owner in {".", ".."} or repo in {".", ".."}:
                raise ValueError("Provide a valid GitHub owner and repository.")
            number = request.pr_number
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        diff_text = fetch_pull_request_diff(owner, repo, number)
    except GitHubAPIError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    return _audit_diff(diff_text, request.use_llm, started_at)


def _audit_diff(diff_text: str, use_llm: bool, started_at: float) -> AuditResponse:
    try:
        parsed_files = parse_diff(diff_text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = rule_engine.run(parsed_files)
    if use_llm:
        result = rule_engine.summarize(
            verify_findings(diff_text, result.findings, use_llm=True)
        )

    return AuditResponse(
        risk_level=result.risk_level,
        breaking_change_detected=result.breaking_change_detected,
        findings=result.findings,
        latency_ms=(perf_counter() - started_at) * 1000,
        rules_triggered=result.rules_triggered,
    )
