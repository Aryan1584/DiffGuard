import json
from pathlib import Path
import subprocess
import sys


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_benchmark_runner_reports_valid_metrics(tmp_path: Path) -> None:
    output_path = tmp_path / "benchmark-results.json"
    script_path = PROJECT_ROOT / "benchmarks" / "run_benchmarks.py"

    completed = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--output",
            str(output_path),
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )

    assert "precision:" in completed.stdout
    assert "recall:" in completed.stdout
    assert "false_positives:" in completed.stdout
    assert "rules_triggered:" in completed.stdout
    assert "p50_latency_ms:" in completed.stdout
    assert "p95_latency_ms:" in completed.stdout

    summary = json.loads(output_path.read_text(encoding="utf-8"))
    metrics = summary["metrics"]
    assert summary["case_count"] == 6
    assert 0.0 <= metrics["precision"] <= 1.0
    assert 0.0 <= metrics["recall"] <= 1.0
    assert metrics["false_positives"] >= 0
    assert metrics["rules_triggered"] >= 0
    assert metrics["p50_latency_ms"] >= 0
    assert metrics["p95_latency_ms"] >= metrics["p50_latency_ms"]
