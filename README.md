# DiffGuard

DiffGuard is a deterministic pull-request risk and breaking-change auditor. It
provides a FastAPI API, a unified-diff parser, and an optional LLM-assisted
verification step.

## Architecture

- **FastAPI + Pydantic v2** provide the HTTP API and strict request/response
  models.
- **`unidiff.PatchSet` parser** converts unified diff text into changed files,
  hunks, and line-numbered additions/removals. Empty or malformed diffs receive
  a clear HTTP 400 response.
- **Zero-LLM deterministic rule engine** checks added SQL for destructive
  operations, access-control changes, hardcoded credentials, and removed
  Python public signatures. It runs without provider keys.
- **Opt-in LLM verifier** runs only when `use_llm` is enabled and findings
  exist or a diff appears ambiguous. It can use `GEMINI_API_KEY` or
  `GROQ_API_KEY`; sensitive values in diff context are redacted. Missing keys,
  provider/network errors, or invalid responses fall back to the original
  deterministic findings.

## Run Locally

From the project root:

```powershell
python -m pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
```

If `uvicorn` is not on `PATH`, run:

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
```

The Web UI is at <http://127.0.0.1:8080/> and Swagger Docs are at
<http://127.0.0.1:8080/docs>. The API endpoints are:

- Health: `GET http://127.0.0.1:8080/health`
- Audit: `POST http://127.0.0.1:8080/api/v1/audit`
- Benchmarks: `GET http://127.0.0.1:8080/api/v1/benchmarks`

Run the container with port 8080 mapped:

```powershell
docker run -p 8080:8080 -e PORT=8080 diffguard
```

Run tests and the synthetic benchmark suite:

```powershell
pytest -v
python benchmarks/run_benchmarks.py
```

The benchmark runner writes its JSON summary to `benchmarks/results.json`. LLM
verification is optional and can be requested with
`python benchmarks/run_benchmarks.py --with-llm`.

## CLI and GitHub integration

Install DiffGuard as an editable package to enable the `diffguard` command:

```powershell
python -m pip install -e .
git diff | diffguard check
git diff --staged | diffguard check --fail-on HIGH
git diff | diffguard check --json
diffguard check --file .\change.patch
diffguard check --repo owner/repository --pr 42
```

The CLI reads from stdin by default. `--repo` / `--pr` fetch a pull-request diff
from GitHub using `GITHUB_TOKEN` or the GitHub App credentials below. `--use-llm`
opts into the existing verifier. Exit codes are 0 for below-threshold risk, 1
when the selected `--fail-on` level is met, and 2 for usage, fetch, or parse
errors.

### GitHub App webhook

Configure a GitHub App with repository **Pull requests: Read** and **Issues:
Write** permissions, subscribe it to `pull_request` events, and point its
webhook URL to `https://<your-host>/api/v1/webhooks/github`. Set
`GITHUB_WEBHOOK_SECRET` to the webhook secret. For API access, either set
`GITHUB_TOKEN` with the required repository permissions, or set
`GITHUB_APP_ID`, `GITHUB_INSTALLATION_ID`, and `GITHUB_PRIVATE_KEY` (PEM
contents; literal `\n` sequences are also accepted). Keep these values in the
ignored `.env` file locally or in deployment secrets; never commit them.

The webhook verifies `X-Hub-Signature-256`, queues supported pull-request
events (`opened`, `synchronize`, `reopened`) for background auditing, and
updates one sticky issue comment marked `<!-- diffguard-audit -->`. Duplicate
`X-GitHub-Delivery` IDs are ignored by each running application process.
Without GitHub API credentials, valid webhook deliveries return HTTP 202 with
a skipped reason and are logged.

## API example

PowerShell:

```powershell
$body = @{
    diff_text = @'
diff --git a/migrations/001.sql b/migrations/001.sql
--- a/migrations/001.sql
+++ b/migrations/001.sql
@@ -1 +1 @@
-SELECT 1;
+DROP TABLE users;
'@
    use_llm = $false
} | ConvertTo-Json

Invoke-RestMethod `
    -Uri http://127.0.0.1:8080/api/v1/audit `
    -Method Post `
    -ContentType "application/json" `
    -Body $body
```

Equivalent `curl` request:

```sh
curl -X POST http://127.0.0.1:8080/api/v1/audit \
  -H "Content-Type: application/json" \
  -d '{"diff_text":"diff --git a/migrations/001.sql b/migrations/001.sql\n--- a/migrations/001.sql\n+++ b/migrations/001.sql\n@@ -1 +1 @@\n-SELECT 1;\n+DROP TABLE users;\n","use_llm":false}'
```

## Synthetic benchmark results

These measurements are from the synthetic PR benchmark suite in
[`benchmarks/results.json`](benchmarks/results.json), covering destructive SQL,
hardcoded secrets, authentication/CORS bypasses, Python signature changes, and
safe diffs. Latencies are reported in milliseconds.

| Metric | Result |
| --- | ---: |
| Precision | 1.0000 |
| Recall | 1.0000 |
| False Positives | 0 |
| Rules Triggered | 5 |
| p50 Latency | 0.257 ms |
| p95 Latency | 0.387 ms |
