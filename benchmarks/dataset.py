"""Small synthetic dataset for DiffGuard rule benchmarks."""

from dataclasses import dataclass


@dataclass(frozen=True)
class BenchmarkCase:
    case_id: str
    label: str
    diff_text: str
    expected_rule_ids: tuple[str, ...]


DATASET = (
    BenchmarkCase(
        case_id="sql-drop-table",
        label="breaking SQL drop",
        diff_text=(
            "diff --git a/migrations/001.sql b/migrations/001.sql\n"
            "--- a/migrations/001.sql\n"
            "+++ b/migrations/001.sql\n"
            "@@ -1 +1 @@\n"
            "-SELECT 1;\n"
            "+DROP TABLE customers;\n"
        ),
        expected_rule_ids=("DG-SQL-001",),
    ),
    BenchmarkCase(
        case_id="hardcoded-api-key",
        label="hardcoded secret",
        diff_text=(
            "diff --git a/settings.py b/settings.py\n"
            "--- a/settings.py\n"
            "+++ b/settings.py\n"
            "@@ -1 +1 @@\n"
            "-API_KEY = load_api_key()\n"
            '+API_KEY = "sk_test_diffguard_synthetic_12345"\n'
        ),
        expected_rule_ids=("DG-SEC-001",),
    ),
    BenchmarkCase(
        case_id="removed-auth-check",
        label="authentication bypass",
        diff_text=(
            "diff --git a/routes.py b/routes.py\n"
            "--- a/routes.py\n"
            "+++ b/routes.py\n"
            "@@ -1 +0,0 @@\n"
            "-@login_required\n"
        ),
        expected_rule_ids=("DG-AUTH-001",),
    ),
    BenchmarkCase(
        case_id="wildcard-cors",
        label="wildcard CORS bypass",
        diff_text=(
            "diff --git a/config.py b/config.py\n"
            "--- a/config.py\n"
            "+++ b/config.py\n"
            "@@ -0,0 +1 @@\n"
            '+allow_origins = ["*"]\n'
        ),
        expected_rule_ids=("DG-AUTH-001",),
    ),
    BenchmarkCase(
        case_id="renamed-public-function",
        label="breaking Python signature change",
        diff_text=(
            "diff --git a/api.py b/api.py\n"
            "--- a/api.py\n"
            "+++ b/api.py\n"
            "@@ -1 +1 @@\n"
            "-def fetch_customer(customer_id: int):\n"
            "+def get_customer(customer_id: int):\n"
        ),
        expected_rule_ids=("DG-API-001",),
    ),
    BenchmarkCase(
        case_id="safe-refactor",
        label="safe change",
        diff_text=(
            "diff --git a/util.py b/util.py\n"
            "--- a/util.py\n"
            "+++ b/util.py\n"
            "@@ -1 +1 @@\n"
            "-return value\n"
            "+return value.strip()\n"
        ),
        expected_rule_ids=(),
    ),
)
