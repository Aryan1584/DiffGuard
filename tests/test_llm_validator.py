import json
from urllib.error import URLError

from app.llm import validator
from app.schemas import AuditFinding


def _finding() -> AuditFinding:
    return AuditFinding(
        rule_id="DG-SQL-001",
        file_path="migration.sql",
        line_number=4,
        risk_level="HIGH",
        breaking_change=True,
        message="Added a destructive SQL statement.",
        evidence="DROP TABLE users;",
    )


def test_no_provider_key_keeps_findings_unchanged(monkeypatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    findings = [_finding()]

    assert validator.verify_findings("diff", findings, use_llm=True) == findings


def test_provider_prompt_redacts_credentials() -> None:
    prompt = validator._build_prompt(
        '+API_KEY = "synthetic-secret-value-123"',
        [],
    )

    assert "synthetic-secret-value-123" not in prompt
    assert "<REDACTED>" in prompt


def test_ambiguous_diff_is_only_sent_when_opted_in(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(validator, "_provider_response", lambda prompt: calls.append(prompt) or '{"findings": []}')

    assert validator.verify_findings("+return value", [], use_llm=True) == []
    assert calls == []

    assert validator.verify_findings("+auth_scheme = 'custom'", [], use_llm=True) == []
    assert len(calls) == 1


def test_provider_failure_preserves_deterministic_findings(monkeypatch) -> None:
    findings = [_finding()]
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")

    def fail_request(_: str) -> str:
        raise URLError("provider unavailable")

    monkeypatch.setattr(validator, "_provider_response", fail_request)

    assert validator.verify_findings("diff", findings, use_llm=True) == findings


def test_confirmation_can_escalate_without_removing_finding(monkeypatch) -> None:
    finding = _finding()
    proposal = finding.model_dump(mode="json")
    proposal.update(
        risk_level="CRITICAL",
        breaking_change=True,
        suggested_fix="Review the migration before deployment.",
    )
    monkeypatch.setattr(
        validator,
        "_provider_response",
        lambda _: json.dumps({"findings": [proposal]}),
    )

    verified = validator.verify_findings("diff", [finding], use_llm=True)

    assert len(verified) == 1
    assert verified[0].risk_level == "CRITICAL"
    assert verified[0].evidence == finding.evidence
    assert verified[0].suggested_fix == "Review the migration before deployment."
