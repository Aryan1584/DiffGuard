"""Request and response models for the DiffGuard API."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class StrictModel(BaseModel):
    """Base model that rejects coercion and undeclared fields."""

    model_config = ConfigDict(strict=True, extra="forbid")


class AuditFinding(StrictModel):
    rule_id: str
    file_path: str
    line_number: int | None = None
    risk_level: RiskLevel
    breaking_change: bool
    message: str
    evidence: str
    suggested_fix: str | None = None


class AuditRequest(StrictModel):
    diff_text: str
    use_llm: bool = False


class GitHubAuditRequest(StrictModel):
    pr_url: str | None = None
    repo: str | None = None
    pr_number: int | None = None
    use_llm: bool = False

    @model_validator(mode="after")
    def validate_source(self) -> "GitHubAuditRequest":
        has_url = self.pr_url is not None
        has_repo_number = self.repo is not None or self.pr_number is not None
        if has_url == has_repo_number:
            raise ValueError("Provide either pr_url or both repo and pr_number.")
        if has_repo_number and (self.repo is None or self.pr_number is None):
            raise ValueError("Both repo and pr_number are required.")
        if self.pr_number is not None and self.pr_number < 1:
            raise ValueError("pr_number must be positive.")
        return self


class AuditResponse(StrictModel):
    risk_level: RiskLevel
    breaking_change_detected: bool
    findings: list[AuditFinding]
    latency_ms: float
    rules_triggered: int
