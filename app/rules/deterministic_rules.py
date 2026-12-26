"""Focused, deterministic pull-request audit rules."""

import ast
import re
import textwrap
from collections.abc import Sequence

from app.parser.diff_parser import ParsedFile
from app.rules.base import Rule
from app.schemas import AuditFinding, RiskLevel


class SQLDropRule:
    rule_id = "DG-SQL-001"
    default_risk: RiskLevel = "CRITICAL"
    _pattern = re.compile(r"\b(?:DROP\s+(?:TABLE|COLUMN)\b|TRUNCATE(?:\s+TABLE)?\b)", re.IGNORECASE)

    def evaluate(self, parsed_files: Sequence[ParsedFile]) -> list[AuditFinding]:
        findings: list[AuditFinding] = []
        for parsed_file in parsed_files:
            for line_number, text in parsed_file.added_lines:
                if self._pattern.search(text):
                    findings.append(
                        AuditFinding(
                            rule_id=self.rule_id,
                            file_path=parsed_file.file_path,
                            line_number=line_number,
                            risk_level=self.default_risk,
                            breaking_change=True,
                            message="Added SQL drops or truncates database data or schema.",
                            evidence=text,
                            suggested_fix="Review the migration and provide a reversible or data-preserving alternative.",
                        )
                    )
        return findings


class AuthorizationChangeRule:
    rule_id = "DG-AUTH-001"
    default_risk: RiskLevel = "HIGH"
    _removed_check = re.compile(
        r"@(?:login_required|requires_auth|auth_required|permission_required)\b"
        r"|\b(?:get_current_user|require_auth|authenticate|authorize|check_permission|"
        r"has_permission|is_authenticated|verify_token|require_permission)\b"
        r"|\bDepends\s*\(\s*(?:get_current_user|require_auth|authenticate)\b",
        re.IGNORECASE,
    )
    _added_bypass = re.compile(
        r"\ballow_(?:origins|methods|headers)\s*[:=]\s*(?:\[[^\]]*\*|['\"]\*['\"])"
        r"|Access-Control-Allow-Origin\s*['\"]?\s*:\s*['\"]?\*"
        r"|\b(?:allow_all|allow_anonymous|skip_auth)\s*[:=]\s*True\b"
        r"|\b(?:auth_required|require_auth|authenticated)\s*[:=]\s*False\b"
        r"|\bpermitAll\s*\(",
        re.IGNORECASE,
    )

    def evaluate(self, parsed_files: Sequence[ParsedFile]) -> list[AuditFinding]:
        findings: list[AuditFinding] = []
        for parsed_file in parsed_files:
            for line_number, text in parsed_file.removed_lines:
                if self._removed_check.search(text):
                    findings.append(
                        AuditFinding(
                            rule_id=self.rule_id,
                            file_path=parsed_file.file_path,
                            line_number=line_number,
                            risk_level=self.default_risk,
                            breaking_change=False,
                            message="An authentication or permission check was removed.",
                            evidence=text,
                            suggested_fix="Restore the access check or document an equivalent authorization control.",
                        )
                    )
            for line_number, text in parsed_file.added_lines:
                if self._added_bypass.search(text):
                    findings.append(
                        AuditFinding(
                            rule_id=self.rule_id,
                            file_path=parsed_file.file_path,
                            line_number=line_number,
                            risk_level=self.default_risk,
                            breaking_change=False,
                            message="The change introduces a broad CORS policy or bypasses access controls.",
                            evidence=text,
                            suggested_fix="Restrict allowed origins and preserve required authorization checks.",
                        )
                    )
        return findings


class HardcodedSecretRule:
    rule_id = "DG-SEC-001"
    default_risk: RiskLevel = "CRITICAL"
    _private_key = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----", re.IGNORECASE)
    _secret_assignment = re.compile(
        r"""(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|"""
        r"""secret[_-]?key|client[_-]?secret|password)\b\s*[:=]\s*['"]([^'"]{8,})['"]"""
    )
    _known_token = re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|"
        r"github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|"
        r"AKIA[A-Z0-9]{16})\b"
    )
    _placeholders = re.compile(
        r"^(?:your[_ -].*|<.*>|changeme|change[_ -]?me|example|dummy|redacted|x{4,})$",
        re.IGNORECASE,
    )

    def evaluate(self, parsed_files: Sequence[ParsedFile]) -> list[AuditFinding]:
        findings: list[AuditFinding] = []
        for parsed_file in parsed_files:
            for line_number, text in parsed_file.added_lines:
                match = self._secret_assignment.search(text)
                contains_secret = bool(
                    self._private_key.search(text)
                    or self._known_token.search(text)
                    or (match and not self._placeholders.fullmatch(match.group(1).strip()))
                )
                if contains_secret:
                    findings.append(
                        AuditFinding(
                            rule_id=self.rule_id,
                            file_path=parsed_file.file_path,
                            line_number=line_number,
                            risk_level=self.default_risk,
                            breaking_change=False,
                            message="Added content appears to contain a hardcoded credential or private key.",
                            evidence=text,
                            suggested_fix="Remove the credential and load it from a secret manager or environment variable.",
                        )
                    )
        return findings


class PublicAPIRemovalRule:
    rule_id = "DG-API-001"
    default_risk: RiskLevel = "MEDIUM"
    _signature_fallback = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z]\w*)\s*\(")

    @classmethod
    def _function_name(cls, text: str) -> str | None:
        source = textwrap.dedent(text)
        try:
            module = ast.parse(source)
        except SyntaxError:
            match = cls._signature_fallback.match(text)
            return match.group(1) if match else None

        for node in module.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return node.name

        match = cls._signature_fallback.match(text)
        return match.group(1) if match else None

    def evaluate(self, parsed_files: Sequence[ParsedFile]) -> list[AuditFinding]:
        findings: list[AuditFinding] = []
        for parsed_file in parsed_files:
            if not parsed_file.file_path.lower().endswith(".py"):
                continue
            for line_number, text in parsed_file.removed_lines:
                function_name = self._function_name(text)
                if function_name and not function_name.startswith("_"):
                    findings.append(
                        AuditFinding(
                            rule_id=self.rule_id,
                            file_path=parsed_file.file_path,
                            line_number=line_number,
                            risk_level=self.default_risk,
                            breaking_change=True,
                            message=f"Public function or endpoint signature '{function_name}' was removed or changed.",
                            evidence=text,
                            suggested_fix="Preserve the public signature or provide a compatible deprecation path.",
                        )
                    )
        return findings
