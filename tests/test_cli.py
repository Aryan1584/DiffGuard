import json
from pathlib import Path
import subprocess
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]
_SQL_DIFF = (
    "diff --git a/migrations/drop.sql b/migrations/drop.sql\n"
    "--- a/migrations/drop.sql\n"
    "+++ b/migrations/drop.sql\n"
    "@@ -1 +1 @@\n"
    "-SELECT 1;\n"
    "+DROP TABLE users;\n"
)
_SAFE_DIFF = (
    "diff --git a/app.py b/app.py\n"
    "--- a/app.py\n"
    "+++ b/app.py\n"
    "@@ -1 +1 @@\n"
    "-return value\n"
    "+return value.strip()\n"
)


def _run_cli(*arguments: str, input_text: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "cli.main", "check", *arguments],
        cwd=PROJECT_ROOT,
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_reads_diff_from_stdin() -> None:
    completed = _run_cli(input_text=_SAFE_DIFF)

    assert completed.returncode == 0
    assert "Risk: LOW" in completed.stdout
    assert "No findings." in completed.stdout


def test_cli_fail_on_threshold_returns_one() -> None:
    completed = _run_cli("--fail-on", "HIGH", input_text=_SQL_DIFF)

    assert completed.returncode == 1
    assert "Risk: CRITICAL" in completed.stdout


def test_cli_json_output_is_machine_readable() -> None:
    completed = _run_cli("--json", input_text=_SQL_DIFF)

    assert completed.returncode == 1
    result = json.loads(completed.stdout)
    assert result["risk_level"] == "CRITICAL"
    assert result["findings"][0]["rule_id"] == "DG-SQL-001"


def test_cli_invalid_diff_returns_two() -> None:
    completed = _run_cli(input_text="not a unified diff")

    assert completed.returncode == 2
    assert "Diff contains no valid file changes." in completed.stderr


def test_cli_reads_patch_file(tmp_path: Path) -> None:
    patch_path = tmp_path / "safe.patch"
    patch_path.write_text(_SAFE_DIFF, encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, "-m", "cli.main", "check", "--file", str(patch_path)],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0
    assert "Risk: LOW" in completed.stdout
