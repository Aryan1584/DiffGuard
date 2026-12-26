"""Run the deterministic DiffGuard benchmark dataset."""

import argparse
import json
from pathlib import Path
import statistics
import sys
from time import perf_counter
from typing import Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.llm.validator import verify_findings
from app.parser.diff_parser import parse_diff
from app.rules.engine import RuleEngine
from benchmarks.dataset import DATASET, BenchmarkCase


def _percentile(values: list[float], percentile: float) -> float:
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * percentile
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def run_benchmarks(
    cases: Sequence[BenchmarkCase] = DATASET,
    *,
    with_llm: bool = False,
) -> dict[str, object]:
    engine = RuleEngine()
    true_positives = 0
    false_positives = 0
    false_negatives = 0
    total_rules_triggered = 0
    latencies: list[float] = []
    case_results: list[dict[str, object]] = []

    for case in cases:
        started_at = perf_counter()
        parsed_files = parse_diff(case.diff_text)
        result = engine.run(parsed_files)
        if with_llm:
            findings = verify_findings(case.diff_text, result.findings, use_llm=True)
            result = engine.summarize(findings)
        latency_ms = (perf_counter() - started_at) * 1000
        latencies.append(latency_ms)

        expected = set(case.expected_rule_ids)
        predicted = {finding.rule_id for finding in result.findings}
        true_positives += len(expected & predicted)
        false_positives += len(predicted - expected)
        false_negatives += len(expected - predicted)
        total_rules_triggered += result.rules_triggered
        case_results.append(
            {
                "case_id": case.case_id,
                "label": case.label,
                "expected_rule_ids": sorted(expected),
                "detected_rule_ids": sorted(predicted),
                "latency_ms": latency_ms,
                "rules_triggered": result.rules_triggered,
            }
        )

    precision_denominator = true_positives + false_positives
    recall_denominator = true_positives + false_negatives
    metrics = {
        "precision": true_positives / precision_denominator if precision_denominator else 0.0,
        "recall": true_positives / recall_denominator if recall_denominator else 0.0,
        "false_positives": false_positives,
        "rules_triggered": total_rules_triggered,
        "p50_latency_ms": statistics.median(latencies) if latencies else 0.0,
        "p95_latency_ms": _percentile(latencies, 0.95) if latencies else 0.0,
    }
    return {
        "mode": "llm" if with_llm else "deterministic",
        "case_count": len(cases),
        "metrics": metrics,
        "cases": case_results,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--with-llm",
        action="store_true",
        help="opt in to LLM verification when keys are configured",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).with_name("results.json"),
        help="JSON summary output path",
    )
    args = parser.parse_args(argv)

    summary = run_benchmarks(with_llm=args.with_llm)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    metrics = summary["metrics"]
    print(f"precision: {metrics['precision']:.4f}")
    print(f"recall: {metrics['recall']:.4f}")
    print(f"false_positives: {metrics['false_positives']}")
    print(f"rules_triggered: {metrics['rules_triggered']}")
    print(f"p50_latency_ms: {metrics['p50_latency_ms']:.3f}")
    print(f"p95_latency_ms: {metrics['p95_latency_ms']:.3f}")
    print(f"results: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
