"""Shared interface for deterministic audit rules."""

from typing import Protocol, Sequence

from app.parser.diff_parser import ParsedFile
from app.schemas import AuditFinding, RiskLevel


class Rule(Protocol):
    rule_id: str
    default_risk: RiskLevel

    def evaluate(self, parsed_files: Sequence[ParsedFile]) -> list[AuditFinding]:
        """Return findings produced by this rule."""
