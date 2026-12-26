"""Command-line entry point for running DiffGuard audits."""

import argparse
import json
import sys
from collections.abc import Sequence

from dotenv import load_dotenv

from app.github_integration import fetch_pull_request_diff
from app.llm.validator import verify_findings
from app.parser.diff_parser import parse_diff
from app.rules.engine import RuleEngine

_RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="diffguard")
    subparsers = parser.add_subparsers(dest="command", required=True)
    check_parser = subparsers.add_parser("check", help="audit a unified diff")
    source = check_parser.add_mutually_exclusive_group()
    source.add_argument("--file", help="read a unified diff from this file")
    source.add_argument("--repo", help="fetch a pull-request diff from OWNER/REPO")
    check_parser.add_argument("--pr", type=int, help="pull-request number (requires --repo)")
    check_parser.add_argument(
        "--fail-on",
        choices=tuple(_RISK_ORDER),
        default="HIGH",
        help="exit 1 when risk meets or exceeds this level (default: HIGH)",
    )
    check_parser.add_argument("--json", action="store_true", help="print a JSON audit result")
    check_parser.add_argument("--use-llm", action="store_true", help="opt in to LLM verification")
    return parser


def _read_diff(args: argparse.Namespace) -> str:
    if args.repo:
        if args.pr is None:
            raise ValueError("--pr is required when using --repo.")
        if args.pr < 1:
            raise ValueError("--pr must be a positive pull-request number.")
        parts = args.repo.split("/")
        if (
            len(parts) != 2
            or not all(parts)
            or any(part in {".", ".."} for part in parts)
        ):
            raise ValueError("--repo must be in OWNER/REPO format.")
        return fetch_pull_request_diff(parts[0], parts[1], args.pr)

    if args.pr is not None:
        raise ValueError("--pr can only be used with --repo.")
    if args.file:
        with open(args.file, encoding="utf-8") as diff_file:
            return diff_file.read()
    return sys.stdin.read()


def _format_text(result: dict[str, object]) -> str:
    lines = [
        f"Risk: {result['risk_level']}",
        f"Breaking change: {'yes' if result['breaking_change_detected'] else 'no'}",
        f"Rules triggered: {result['rules_triggered']}",
        f"Latency: {result['latency_ms']:.3f} ms",
    ]
    findings = result["findings"]
    if findings:
        lines.append("")
        for finding in findings:
            location = finding["file_path"]
            if finding["line_number"] is not None:
                location += f":{finding['line_number']}"
            lines.extend(
                [
                    f"[{finding['risk_level']}] {finding['rule_id']} {location}",
                    f"  {finding['message']}",
                    f"  Evidence: {finding['evidence']}",
                ]
            )
            if finding["suggested_fix"]:
                lines.append(f"  Suggested fix: {finding['suggested_fix']}")
    else:
        lines.append("No findings.")
    return "\n".join(lines)


def run_check(args: argparse.Namespace) -> int:
    from time import perf_counter

    try:
        diff_text = _read_diff(args)
        started_at = perf_counter()
        parsed_files = parse_diff(diff_text)
        engine = RuleEngine()
        audit_result = engine.run(parsed_files)
        if args.use_llm:
            audit_result = engine.summarize(
                verify_findings(diff_text, audit_result.findings, use_llm=True)
            )
        result: dict[str, object] = {
            "risk_level": audit_result.risk_level,
            "breaking_change_detected": audit_result.breaking_change_detected,
            "findings": [
                finding.model_dump(mode="json") for finding in audit_result.findings
            ],
            "latency_ms": (perf_counter() - started_at) * 1000,
            "rules_triggered": audit_result.rules_triggered,
        }
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"diffguard: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(_format_text(result))

    if _RISK_ORDER[result["risk_level"]] >= _RISK_ORDER[args.fail_on]:
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    load_dotenv()
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "check":
        if args.repo and args.pr is None:
            parser.error("--pr is required when using --repo")
        if not args.repo and args.pr is not None:
            parser.error("--pr can only be used with --repo")
        return run_check(args)
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
