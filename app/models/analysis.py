# app/models/analysis.py

"""Code Analysis Result Models

Pydantic models for code analysis results including security, performance,
and best practice findings.
"""

from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, model_validator


class Severity(StrEnum):
    """Issue severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RiskLevel(StrEnum):
    """Overall risk assessment"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    MINIMAL = "minimal"


class ApprovalRecommendation(StrEnum):
    """PR approval recommendations"""
    APPROVE = "approve"
    APPROVE_WITH_SUGGESTIONS = "approve_with_suggestions"
    REQUEST_CHANGES = "request_changes"
    REJECT = "reject"
    # The review did not finish (an LLM step failed or saw only part of the diff),
    # so it cannot vouch for the PR. Never shown as an approval (P1-06).
    INCOMPLETE = "incomplete"


class AnalysisStatus(StrEnum):
    """Whether every part of the review ran on the whole diff (P1-06)"""
    COMPLETE = "complete"
    # Some LLM steps failed or saw a truncated diff; rule findings are still reported
    INCOMPLETE = "incomplete"
    # No LLM findings step succeeded; only rule-based findings are reported
    FAILED = "failed"


class SecurityIssue(BaseModel):
    """Security vulnerability found in code"""
    severity: Severity
    title: str
    description: str
    file: str
    line_number: int | None = None
    code_snippet: str | None = None
    recommendation: str
    cwe_id: str | None = None  # Common Weakness Enumeration ID
    references: list[str] = Field(default_factory=list)


class PerformanceIssue(BaseModel):
    """Performance issue found in code"""
    severity: Severity
    title: str
    description: str
    file: str
    line_number: int | None = None
    code_snippet: str | None = None
    impact: str  # Free-text description of the effect. Risk is driven by `severity`, not this field.
    recommendation: str
    estimated_impact: str | None = None  # e.g., "50% slower", "2x memory usage"


class BestPracticeIssue(BaseModel):
    """Best practice violation"""
    category: str  # code_quality, maintainability, readability, testing
    severity: Severity
    title: str
    description: str
    file: str
    line_number: int | None = None
    code_snippet: str | None = None
    recommendation: str
    references: list[str] = Field(default_factory=list)


def _severity_from_impact(finding: dict[str, Any]) -> None:
    """Fill in `severity` from free-text `impact` when the model left it out."""
    if 'severity' in finding or 'impact' not in finding:
        return
    impact_upper = str(finding.get('impact', '')).upper()
    if any(word in impact_upper for word in ['CRITICAL', 'SEVERE', '10X', '100X']):
        finding['severity'] = 'critical'
    elif any(word in impact_upper for word in ['HIGH', 'SIGNIFICANT', '2X', '3X']):
        finding['severity'] = 'high'
    elif any(word in impact_upper for word in ['MEDIUM', 'MODERATE']):
        finding['severity'] = 'medium'
    else:
        finding['severity'] = 'low'


def _validate_report_findings(
    data: Any,
    handler: Any,
    issue_cls: type,
    prepare: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    """Validate report findings into typed issues, dropping invalid ones.

    If data is a dict with a 'findings' list, validates each item. Valid items
    are kept, while invalid items are dropped and counted in `_dropped_count`.
    This allows partial findings to be preserved and reported while marking the
    review incomplete (P2-01).
    """
    if isinstance(data, dict) and 'findings' in data and isinstance(data['findings'], list):
        valid = []
        dropped = 0
        for item in data['findings']:
            if isinstance(item, issue_cls):
                valid.append(item)
            elif isinstance(item, dict):
                raw = dict(item)
                if prepare is not None:
                    prepare(raw)
                try:
                    valid.append(issue_cls(**raw))
                except (ValidationError, TypeError):
                    dropped += 1
            else:
                dropped += 1
        inst = handler({**data, 'findings': valid})
        inst._dropped_count = dropped
        return inst
    return handler(data)


class SecurityReport(BaseModel):
    """Schema-enforced wrapper for security findings from the LLM.

    Using an object instead of a bare array makes "no issues" unambiguous: an
    empty list is a deliberate answer, not prose that the parser can't read (P2-01).
    """

    model_config = ConfigDict(extra="forbid")

    findings: list[SecurityIssue]
    _dropped_count: int = PrivateAttr(default=0)

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    @model_validator(mode='wrap')
    @classmethod
    def _validate_report(cls, data: Any, handler: Any) -> 'SecurityReport':
        return _validate_report_findings(data, handler, SecurityIssue)


class PerformanceReport(BaseModel):
    """Schema-enforced wrapper for performance findings from the LLM (P2-01)."""

    model_config = ConfigDict(extra="forbid")

    findings: list[PerformanceIssue]
    _dropped_count: int = PrivateAttr(default=0)

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    @model_validator(mode='wrap')
    @classmethod
    def _validate_report(cls, data: Any, handler: Any) -> 'PerformanceReport':
        return _validate_report_findings(
            data, handler, PerformanceIssue, prepare=_severity_from_impact
        )


class BestPracticesReport(BaseModel):
    """Schema-enforced wrapper for best-practice findings from the LLM (P2-01)."""

    model_config = ConfigDict(extra="forbid")

    findings: list[BestPracticeIssue]
    _dropped_count: int = PrivateAttr(default=0)

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    @model_validator(mode='wrap')
    @classmethod
    def _validate_report(cls, data: Any, handler: Any) -> 'BestPracticesReport':
        return _validate_report_findings(data, handler, BestPracticeIssue)


class VerifiedFindingDecision(BaseModel):
    """Verifier verdict for a single candidate LLM finding (P3-03)."""

    finding_id: str
    verdict: Literal["keep", "drop"]
    reason: str


class VerificationReport(BaseModel):
    """Schema-enforced output for the Finding Verifier pass (P3-03)."""

    model_config = ConfigDict(extra="forbid")

    decisions: list[VerifiedFindingDecision]


class CodeAnalysisResult(BaseModel):
    """Complete code analysis result for a Pull Request"""
    
    # PR Identification
    pr_number: int
    pr_title: str
    author: str
    repository: str
    head_sha: str | None = None
    
    # Executive Summary
    executive_summary: str
    risk_level: RiskLevel
    
    # Findings
    security_findings: list[SecurityIssue] = Field(default_factory=list)
    performance_findings: list[PerformanceIssue] = Field(default_factory=list)
    best_practice_findings: list[BestPracticeIssue] = Field(default_factory=list)
    
    # Metrics
    files_changed: int
    lines_added: int
    lines_deleted: int
    
    # Recommendations
    approval_recommendation: ApprovalRecommendation
    # Fail-closed reporting (P1-06). `incomplete_reasons` says what did not run, in
    # words safe to post publicly (no model output, no PR code).
    status: AnalysisStatus = AnalysisStatus.COMPLETE
    incomplete_reasons: list[str] = Field(default_factory=list)
    diff_truncated: bool = False
    diff_chars_total: int | None = None
    # Original diff characters in parts where at least one findings step succeeded (P2-10)
    diff_chars_reviewed_by_llm: int | None = None
    key_concerns: list[str] = Field(default_factory=list)
    positive_aspects: list[str] = Field(default_factory=list)
    suggested_reviewers: list[str] = Field(default_factory=list)
    
    # Metadata
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    analysis_duration_seconds: float
    llm_provider: str | None = None
    llm_model: str | None = None
    # Configured model (with any fallbacks) per role, e.g. {"security": "..."} (P1-15)
    llm_models_by_role: dict[str, str] = Field(default_factory=dict)
    # Actual models, token counts and cost observed during this review
    llm_answering_models: list[str] = Field(default_factory=list)
    llm_input_tokens: int = 0
    llm_output_tokens: int = 0
    llm_total_cost_usd: float | None = None
    llm_findings_dropped_by_verifier: int = 0

    model_config = ConfigDict(json_schema_extra={
            "example": {
                "pr_number": 123,
                "pr_title": "Add new authentication system",
                "author": "john_doe",
                "repository": "owner/repo",
                "executive_summary": "This PR introduces a new authentication system with JWT tokens. Overall implementation is solid, but there are some security concerns that should be addressed.",
                "risk_level": "medium",
                "security_findings": [
                    {
                        "severity": "high",
                        "title": "Hardcoded secret key",
                        "description": "Secret key is hardcoded in config.py",
                        "file": "app/config.py",
                        "line_number": 15,
                        "recommendation": "Move secret key to environment variables"
                    }
                ],
                "files_changed": 8,
                "lines_added": 245,
                "lines_deleted": 32,
                "approval_recommendation": "request_changes",
                "key_concerns": ["Hardcoded secrets", "Missing input validation"],
                "positive_aspects": ["Well structured", "Good test coverage"],
                "analyzed_at": "2024-01-15T10:30:00Z",
                "analysis_duration_seconds": 12.5
            }
        }
    )
