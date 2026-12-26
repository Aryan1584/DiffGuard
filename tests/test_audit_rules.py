from fastapi.testclient import TestClient

from app.main import app
from app.parser.diff_parser import parse_diff
from app.rules.engine import RuleEngine


client = TestClient(app)
engine = RuleEngine()


def _audit(diff_text: str):
    return engine.run(parse_diff(diff_text))


def test_sql_drop_is_critical_and_breaking() -> None:
    diff_text = (
        "diff --git a/migrations/001.sql b/migrations/001.sql\n"
        "--- a/migrations/001.sql\n"
        "+++ b/migrations/001.sql\n"
        "@@ -1 +1 @@\n"
        "-SELECT 1;\n"
        "+DROP TABLE users;\n"
    )

    response = client.post("/api/v1/audit", json={"diff_text": diff_text})

    assert response.status_code == 200
    assert response.json()["risk_level"] == "CRITICAL"
    assert response.json()["breaking_change_detected"] is True
    assert response.json()["rules_triggered"] == 1
    assert response.json()["findings"][0]["rule_id"] == "DG-SQL-001"
    assert response.json()["latency_ms"] >= 0


def test_added_hardcoded_api_key_is_detected() -> None:
    diff_text = (
        "diff --git a/settings.py b/settings.py\n"
        "--- a/settings.py\n"
        "+++ b/settings.py\n"
        "@@ -1 +1 @@\n"
        "-API_KEY = load_key()\n"
        '+API_KEY = "super-secret-value-123"\n'
    )

    result = _audit(diff_text)

    assert result.risk_level == "CRITICAL"
    assert result.findings[0].rule_id == "DG-SEC-001"


def test_safe_diff_has_no_findings() -> None:
    diff_text = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1 +1 @@\n"
        "-return 1\n"
        "+return 2\n"
    )

    result = _audit(diff_text)

    assert result.findings == []
    assert result.risk_level == "LOW"
    assert result.rules_triggered == 0


def test_removed_auth_check_is_reported() -> None:
    diff_text = (
        "diff --git a/routes.py b/routes.py\n"
        "--- a/routes.py\n"
        "+++ b/routes.py\n"
        "@@ -1 +1 @@\n"
        "-@login_required\n"
        "+def dashboard():\n"
    )

    result = _audit(diff_text)

    assert result.findings[0].rule_id == "DG-AUTH-001"
    assert result.risk_level == "HIGH"


def test_wildcard_cors_and_anonymous_access_are_reported() -> None:
    diff_text = (
        "diff --git a/config.py b/config.py\n"
        "--- a/config.py\n"
        "+++ b/config.py\n"
        "@@ -0,0 +1,2 @@\n"
        '+allow_origins = ["*"]\n'
        "+allow_anonymous = True\n"
    )

    result = _audit(diff_text)

    assert result.risk_level == "HIGH"
    assert result.rules_triggered == 1
    assert len(result.findings) == 2
    assert all(finding.rule_id == "DG-AUTH-001" for finding in result.findings)


def test_removed_public_python_function_is_breaking() -> None:
    diff_text = (
        "diff --git a/api.py b/api.py\n"
        "--- a/api.py\n"
        "+++ b/api.py\n"
        "@@ -1 +1 @@\n"
        "-def get_user(user_id: int):\n"
        "+def fetch_user(user_id: int):\n"
    )

    result = _audit(diff_text)

    assert result.findings[0].rule_id == "DG-API-001"
    assert result.breaking_change_detected is True


def test_invalid_diff_returns_clean_bad_request() -> None:
    response = client.post("/api/v1/audit", json={"diff_text": "not a unified diff"})

    assert response.status_code == 400
    assert response.json()["detail"] == "Diff contains no valid file changes."


def test_empty_diff_returns_clean_bad_request() -> None:
    response = client.post("/api/v1/audit", json={"diff_text": ""})

    assert response.status_code == 400
    assert response.json()["detail"] == "Diff is empty."


def test_malformed_hunk_returns_clean_bad_request() -> None:
    diff_text = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ invalid hunk @@\n"
        "+not a valid hunk\n"
    )

    response = client.post("/api/v1/audit", json={"diff_text": diff_text})

    assert response.status_code == 400
    assert "Malformed unified diff" in response.json()["detail"]


def test_multi_file_diff_with_hunk_count_mismatch_is_audited() -> None:
    diff_text = (
        "diff --git a/migrations/cleanup.sql b/migrations/cleanup.sql\n"
        "--- a/migrations/cleanup.sql\n"
        "+++ b/migrations/cleanup.sql\n"
        "@@ -1,2 +1,2 @@\n"
        "-SELECT 1;\n"
        "+DROP TABLE customers;\n"
        "diff --git a/app/config.py b/app/config.py\n"
        "--- a/app/config.py\n"
        "+++ b/app/config.py\n"
        "@@ -1 +1,1 @@\n"
        "-allow_origins = ['https://app.example.com']\n"
        "+allow_origins = ['*']\n"
        "+allow_anonymous = True\n"
        '+API_KEY = "synthetic-secret-value-123"\n'
        "diff --git a/app/routes.py b/app/routes.py\n"
        "--- a/app/routes.py\n"
        "+++ b/app/routes.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-def get_user(user_id: int, include_profile: bool = False):\n"
        "+def get_user(user_id: int):\n"
        "     return {'id': user_id}\n"
    )

    response = client.post("/api/v1/audit", json={"diff_text": diff_text})

    assert response.status_code == 200
    result = response.json()
    assert result["risk_level"] == "CRITICAL"
    assert result["breaking_change_detected"] is True
    assert {finding["rule_id"] for finding in result["findings"]} == {
        "DG-SQL-001",
        "DG-AUTH-001",
        "DG-SEC-001",
        "DG-API-001",
    }


def test_crlf_diff_is_audited() -> None:
    diff_text = (
        "diff --git a/migrations/cleanup.sql b/migrations/cleanup.sql\r\n"
        "--- a/migrations/cleanup.sql\r\n"
        "+++ b/migrations/cleanup.sql\r\n"
        "@@ -1 +1 @@\r\n"
        "-SELECT 1;\r\n"
        "+TRUNCATE TABLE sessions;\r\n"
    )

    response = client.post("/api/v1/audit", json={"diff_text": diff_text})

    assert response.status_code == 200
    assert response.json()["findings"][0]["rule_id"] == "DG-SQL-001"
