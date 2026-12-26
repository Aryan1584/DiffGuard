"""Execute deterministic rules and summarize their findings."""

from dataclasses import dataclass
from collections.abc import Sequence

from app.parser.diff_parser import ParsedFile
from app.rules.base import Rule
from app.rules.deterministic_rules import (
    AuthorizationChangeRule,
    HardcodedSecretRule,
    PublicAPIRemovalRule,
    SQLDropRule,
)
from app.schemas import AuditFinding, RiskLevel

_RISK_ORDER: dict[RiskLevel, int] = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}


@dataclass
class AuditResult:
    findings: list[AuditFinding]
    risk_level: RiskLevel
    breaking_change_detected: bool
    rules_triggered: int


class RuleEngine:
    def __init__(self, rules: Sequence[Rule] | None = None) -> None:
        self.rules = list(
            rules
            if rules is not None
            else (
                SQLDropRule(),
                AuthorizationChangeRule(),
                HardcodedSecretRule(),
                PublicAPIRemovalRule(),
            )
        )

    def run(self, parsed_files: Sequence[ParsedFile]) -> AuditResult:
        findings: list[AuditFinding] = []
        seen: set[tuple[object, ...]] = set()
        for rule in self.rules:
            for finding in rule.evaluate(parsed_files):
                key = (
                    finding.rule_id,
                    finding.file_path,
                    finding.line_number,
                    finding.risk_level,
                    finding.breaking_change,
                    finding.message,
                    finding.evidence,
                    finding.suggested_fix,
                )
                if key not in seen:
                    seen.add(key)
                    findings.append(finding)

        return self.summarize(findings)

    @staticmethod
    def summarize(findings: Sequence[AuditFinding]) -> AuditResult:
        risk_level: RiskLevel = (
            max((finding.risk_level for finding in findings), key=_RISK_ORDER.__getitem__)
            if findings
            else "LOW"
        )
        return AuditResult(
            findings=list(findings),
            risk_level=risk_level,
            breaking_change_detected=any(finding.breaking_change for finding in findings),
            rules_triggered=len({finding.rule_id for finding in findings}),
        )
