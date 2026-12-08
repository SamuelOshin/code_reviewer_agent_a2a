# app/services/llm_service.py

"""Review-specific LLM calls: prompts in, typed findings and a summary out.

Every model call goes through the provider-agnostic layer in `app.llm`, so this file
never touches a provider SDK. Provider and model per role are configuration.

P2-01: the three findings roles now call `client.generate(output_type=<Report>)`.
The model layer validates the structured response and retries once; two failures raise
`LLMOutputError`, which the analyzer records as a failed step (fail-closed).
`generate_summary` stays free-text; do not change it.
"""

import contextvars
import logging
import re
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from app.core.config import settings
from app.core.exceptions import LLMError
from app.llm import LLMClient, LLMResult, Role, Usage, build_client
from app.llm.errors import LLMOutputError
from app.models.analysis import (
    BestPracticeIssue,
    BestPracticesReport,
    PerformanceIssue,
    PerformanceReport,
    SecurityIssue,
    SecurityReport,
    Severity,
)
from app.models.github import PullRequestFile

__all__ = [
    "LLMService",
    "PartialFindingsError",
    "MAX_DIFF_CHARS",
    "ReviewLLMTelemetry",
    "capture_llm_telemetry",
]

logger = logging.getLogger(__name__)

# Most diff text one findings prompt holds. The analyzer splits a longer diff into
# chunks of this size (P2-07, app/utils/diff_chunker.py); the slice in each prompt
# is a backstop that never cuts a chunk.
MAX_DIFF_CHARS = 8000
_DIFF_FILE_RE = re.compile(r"^diff --git a/.+? b/(.+)$", re.MULTILINE)
_MAX_PROMPT_FILES = 20

T = TypeVar("T")


@dataclass
class ReviewLLMTelemetry:
    """Task-scoped accumulator for models, tokens, and cost across one PR review."""

    models: list[str] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    known_cost_usd: float = 0.0
    has_unknown_cost: bool = False
    calls: int = 0

    def record(self, model: str, usage: Usage) -> None:
        self.calls += 1
        if model and model not in self.models:
            self.models.append(model)
        self.input_tokens += usage.input_tokens
        self.output_tokens += usage.output_tokens
        if usage.cost_usd is None:
            self.has_unknown_cost = True
        else:
            self.known_cost_usd += usage.cost_usd

    @property
    def total_cost_usd(self) -> float | None:
        if self.calls == 0 or self.has_unknown_cost:
            return None
        return round(self.known_cost_usd, 6)


_telemetry_var: contextvars.ContextVar[ReviewLLMTelemetry | None] = contextvars.ContextVar(
    "review_llm_telemetry", default=None
)


@contextmanager
def capture_llm_telemetry() -> Iterator[ReviewLLMTelemetry]:
    """Capture LLM usage for the current async task without cross-talk between reviews."""
    telemetry = ReviewLLMTelemetry()
    token = _telemetry_var.set(telemetry)
    try:
        yield telemetry
    finally:
        _telemetry_var.reset(token)


def _sanitize_prompt_filename(name: str) -> str:
    return "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in name).strip() or "unknown"


def _format_changed_files(
    diff_content: str, files: Sequence[PullRequestFile | dict[str, Any]]
) -> tuple[int, str]:
    """List files present in `diff_content` (or fall back to `files`), capped at 20."""
    chunk_files = list(dict.fromkeys(_DIFF_FILE_RE.findall(diff_content)))
    if chunk_files:
        names = [_sanitize_prompt_filename(name) for name in chunk_files]
    else:
        names = [
            _sanitize_prompt_filename(
                f.filename if isinstance(f, PullRequestFile) or hasattr(f, "filename")
                else str(f.get("filename", "unknown"))
            )
            for f in files
        ]
    shown = [f"- {name}" for name in names[:_MAX_PROMPT_FILES]]
    if len(names) > _MAX_PROMPT_FILES:
        shown.append(f"- ... and {len(names) - _MAX_PROMPT_FILES} more")
    return len(names), "\n".join(shown)


class PartialFindingsError(LLMOutputError):
    """Some findings in the model output were invalid and had to be dropped.

    `findings` holds the ones that validated, so the caller can still report them
    while marking the review incomplete. The message never contains model output.
    """

    def __init__(self, message: str, findings: list[Any]):
        super().__init__(message)
        self.findings = findings


class LLMService:
    """Security, performance, best-practice and summary calls for a PR review"""

    def __init__(
        self,
        client: LLMClient | None = None,
        *,
        default_model: str | None = None,
    ):
        # Builds every configured model now, so bad config fails at startup
        self.client = client if client is not None else build_client(settings)
        self.default_model = settings.LLM_MODEL if default_model is None else default_model
        self.prompts = self._load_prompts()
        logger.info(
            "LLMService initialized with models: "
            + ", ".join(f"{role}={self.client.model_name(role)}" for role in Role)
        )

    def models_by_role(self) -> dict[str, str]:
        """Configured model (with any fallbacks) for each role, for the result record."""
        return {str(role): self.client.model_name(role) for role in Role}

    async def _generate(
        self,
        role: Role,
        prompt: str,
        system_prompt: str | None,
        output_type: type[T] = str,  # type: ignore[assignment]
    ) -> T:
        """One call through the model layer, with usage logged (never the output)."""
        result: LLMResult[T] = await self.client.generate(
            role, prompt, instructions=system_prompt or None, output_type=output_type
        )
        usage = result.usage
        telemetry = _telemetry_var.get()
        if telemetry is not None:
            telemetry.record(result.model, usage)
        logger.info(
            f"LLM {role} call on {result.model}: {usage.input_tokens} in, "
            f"{usage.output_tokens} out, {usage.latency_ms:.0f} ms, cost "
            f"{'unknown' if usage.cost_usd is None else f'${usage.cost_usd:.6f}'}"
        )
        return result.output

    def _load_prompts(self) -> dict[str, str]:
        """Load prompt templates from config/prompts/"""
        prompts = {}
        prompt_dir = Path("config/prompts")
        prompt_files = {
            'security_analysis': 'security_analysis.txt',
            'performance_analysis': 'performance_analysis.txt',
            'summary_generation': 'summary_generation.txt'
        }

        for key, filename in prompt_files.items():
            filepath = prompt_dir / filename
            try:
                prompts[key] = filepath.read_text(encoding='utf-8')
                logger.debug(f"Loaded prompt template: {filename}")
            except FileNotFoundError:
                logger.warning(f"Prompt template not found: {filepath}")
                prompts[key] = ""

        return prompts

    @staticmethod
    def _wrap_error(task: str, error: Exception) -> LLMError:
        """Log and return an error for the caller, without upstream or PR content.

        Shared `LLMError` types already carry safe messages. Anything else is
        reported by type only, since its text can echo the prompt or the output.
        """
        if isinstance(error, LLMError):
            logger.error(f"{task} error: {error}")
            return error
        logger.error(f"{task} error: {type(error).__name__}")
        return LLMError(f"{task} failed: {type(error).__name__}")

    @staticmethod
    def _extract_report_findings(
        role: Role,
        report: SecurityReport | PerformanceReport | BestPracticesReport,
    ) -> list[Any]:
        """Extract validated findings from a Report, failing closed on bad data.

        If every item in the report was invalid, raises `LLMOutputError` (step failure).
        If some were invalid, keeps the valid ones and raises `PartialFindingsError`
        so the review is marked incomplete. Logs counts only, never model output.
        """
        dropped = report.dropped_count
        if dropped:
            logger.warning(
                f"Dropped {dropped} invalid {role} finding(s) from model output"
            )
            if not report.findings:
                raise LLMOutputError(
                    f"All {dropped} {role} finding(s) in the model output were invalid"
                )
            raise PartialFindingsError(
                f"{dropped} {role} finding(s) in the model output were invalid",
                list(report.findings),
            )
        findings = list(report.findings)
        logger.info(f"Found {len(findings)} {role} issues")
        return findings

    async def analyze_security(
        self,
        diff_content: str,
        files: Sequence[PullRequestFile | dict[str, Any]],
    ) -> list[SecurityIssue]:
        """LLM-powered security analysis (P2-01: schema-enforced structured output)."""
        try:
            file_count, file_list = _format_changed_files(diff_content, files)

            prompt = f"""Analyze the following code changes for security vulnerabilities.

Changed Files ({file_count}):
{file_list}

Code Diff:
```diff
{diff_content[:MAX_DIFF_CHARS]}
```

Report your findings in the `findings` field. Use an empty list if there are no issues."""

            report = await self._generate(
                Role.SECURITY, prompt,
                self.prompts.get('security_analysis', ''),
                SecurityReport,
            )
            return self._extract_report_findings(Role.SECURITY, report)

        except Exception as e:
            raise self._wrap_error("Security analysis", e) from None

    async def analyze_performance(
        self,
        diff_content: str,
        files: Sequence[PullRequestFile | dict[str, Any]],
    ) -> list[PerformanceIssue]:
        """LLM-powered performance analysis (P2-01: schema-enforced structured output)."""
        try:
            file_count, file_list = _format_changed_files(diff_content, files)

            prompt = f"""Analyze the following code changes for performance issues.

Changed Files ({file_count}):
{file_list}

Code Diff:
```diff
{diff_content[:MAX_DIFF_CHARS]}
```

Report your findings in the `findings` field. Use an empty list if there are no issues."""

            report = await self._generate(
                Role.PERFORMANCE, prompt,
                self.prompts.get('performance_analysis', ''),
                PerformanceReport,
            )
            return self._extract_report_findings(Role.PERFORMANCE, report)

        except Exception as e:
            raise self._wrap_error("Performance analysis", e) from None

    async def analyze_best_practices(
        self,
        diff_content: str,
        files: Sequence[PullRequestFile | dict[str, Any]],
    ) -> list[BestPracticeIssue]:
        """LLM-powered best practices analysis (P2-01: schema-enforced structured output)."""
        try:
            file_count, file_list = _format_changed_files(diff_content, files)

            prompt = f"""Analyze the following code changes for coding best practice violations.

Changed Files ({file_count}):
{file_list}

Code Diff:
```diff
{diff_content[:MAX_DIFF_CHARS]}
```

Focus on: code organization, naming conventions, documentation, error handling, testing, maintainability.

Report your findings in the `findings` field, each with:
- severity (high/medium/low)
- category (e.g., "naming", "documentation", "error-handling")
- title, description, file, recommendation
- line_number and code_snippet are optional

Use an empty list if there are no issues."""

            report = await self._generate(
                Role.BEST_PRACTICES, prompt,
                "You are a code review expert focused on software engineering best practices.",
                BestPracticesReport,
            )
            return self._extract_report_findings(Role.BEST_PRACTICES, report)

        except Exception as e:
            raise self._wrap_error("Best practices analysis", e) from None

    async def generate_summary(
        self,
        pr_title: str,
        pr_author: str,
        pr_description: str,
        security_issues: list[SecurityIssue],
        performance_issues: list[PerformanceIssue],
        best_practice_issues: list[BestPracticeIssue],
        total_additions: int,
        total_deletions: int,
        changed_files: int
    ) -> str:
        """Generate executive summary for PR review (stays free-text; not changed by P2-01)."""
        try:
            # Format findings for context
            critical_security = [s for s in security_issues if s.severity == Severity.CRITICAL]
            high_security = [s for s in security_issues if s.severity == Severity.HIGH]
            high_perf = [p for p in performance_issues if p.severity in (Severity.CRITICAL, Severity.HIGH)]

            prompt = f"""Generate an executive summary for this Pull Request review.

PR Details:
- Title: {pr_title}
- Author: {pr_author}
- Description: {pr_description[:500] if pr_description else 'No description provided'}

Code Changes:
- Files Changed: {changed_files}
- Lines Added: {total_additions}
- Lines Deleted: {total_deletions}

Findings Summary:
- Security Issues: {len(security_issues)} total ({len(critical_security)} critical, {len(high_security)} high)
- Performance Issues: {len(performance_issues)} total ({len(high_perf)} high severity)
- Best Practice Violations: {len(best_practice_issues)}

Top Security Concerns:
{chr(10).join([f"- {s.title}" for s in (critical_security + high_security)[:3]]) if (critical_security or high_security) else "None"}

Top Performance Concerns:
{chr(10).join([f"- {p.title}" for p in high_perf[:3]]) if high_perf else "None"}

Generate the executive summary following the specified format."""

            response: str = await self._generate(
                Role.SUMMARY, prompt, self.prompts.get('summary_generation', '')
            )

            logger.info("Generated executive summary")
            return response.strip()

        except Exception as e:
            raise self._wrap_error("Summary generation", e) from None
