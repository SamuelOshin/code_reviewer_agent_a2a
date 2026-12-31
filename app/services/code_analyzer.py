# app/services/code_analyzer.py

"""Code Analysis Orchestration Service

Main service that orchestrates the complete code review process:
1. Fetch PR data from GitHub via MCP
2. Parse diff content
3. Run rule-based checks (security, performance)
4. Run LLM-powered analysis
5. Generate executive summary
6. Build comprehensive CodeAnalysisResult
"""

import asyncio
import logging
import time
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Generic, TypeVar
from urllib.parse import urlparse

from app.core.config import settings
from app.core.errors import new_error_id, pr_ref
from app.core.exceptions import AnalysisError, GitHubMCPError, LLMError
from app.core.tracing import trace_review
from app.llm.errors import LLMRateLimitError
from app.models.analysis import (
    AnalysisStatus,
    ApprovalRecommendation,
    BestPracticeIssue,
    CodeAnalysisResult,
    PerformanceIssue,
    RiskLevel,
    SecurityIssue,
    Severity,
)
from app.models.github import PullRequest, PullRequestFile
from app.services.github_mcp import GitHubMCPService
from app.services.llm_service import (
    LLMService,
    PartialFindingsError,
    capture_llm_telemetry,
)
from app.services.review_tools import PRToolContext, build_read_only_tools
from app.utils.diff_chunker import chunk_diff
from app.utils.diff_parser import DiffParser, FileDiff
from app.utils.performance_rules import PerformanceChecker
from app.utils.security_rules import SecurityChecker

logger = logging.getLogger(__name__)

IssueT = TypeVar("IssueT")

# Fixed texts for a throttled model (P1-22). No exception text, no provider name.
RETRY_LATER_TEXT = "wait a few minutes and run the review again."
RATE_LIMITED_TEXT = f"the model was rate-limited; {RETRY_LATER_TEXT}"
# Cap per-role LLM findings to bound deduplication and PR comment size (P2-10)
MAX_LLM_FINDINGS_PER_ROLE = 100
SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}
_TITLE_STRIP_PUNCT = ".,;:!?()[]{}\"'"
_MAX_PATCHLESS_LISTED = 5
# Clock for the review time budget (P2-07); tests replace it
_clock = time.monotonic


@dataclass(frozen=True)
class _StepChunkOutcome(Generic[IssueT]):
    """Isolated result of running one LLM step on one diff chunk."""

    skipped_rate_limited: bool = False
    findings: tuple[IssueT, ...] = ()
    succeeded: bool = False
    partial: bool = False
    rate_limited: bool = False
    error_type: str | None = None


class _LLMStep(Generic[IssueT]):
    """One LLM findings step run over the diff chunks without ending the review.

    Failures are recorded in `incomplete_reasons` by error type only: exception text
    can echo the prompt or model output, and the reasons may be posted on the PR.
    Findings that validated before a failure are kept. A rate limit stops the step's
    remaining chunks, which would only be throttled too (P2-07).
    """

    def __init__(self, name: str, analyze: Callable[[str], Awaitable[list[IssueT]]]):
        self.name = name
        self.analyze = analyze
        self.findings: list[IssueT] = []
        self.succeeded = 0
        self.partial = False
        self.rate_limited = False
        self.error_types: list[str] = []

    async def run_chunk(self, chunk: str) -> _StepChunkOutcome[IssueT]:
        if self.rate_limited:
            return _StepChunkOutcome(skipped_rate_limited=True)
        try:
            return _StepChunkOutcome(
                findings=tuple(await self.analyze(chunk)),
                succeeded=True,
            )
        except PartialFindingsError as e:
            logger.error(f"{self.name} returned some invalid findings: {type(e).__name__}")
            return _StepChunkOutcome(
                findings=tuple(e.findings),
                succeeded=True,
                partial=True,
            )
        except LLMRateLimitError as e:
            logger.error(f"{self.name} failed: {type(e).__name__}")
            return _StepChunkOutcome(
                rate_limited=True,
                error_type=type(e).__name__,
            )
        except Exception as e:
            logger.error(f"{self.name} failed: {type(e).__name__}")
            return _StepChunkOutcome(error_type=type(e).__name__)

    def record(self, outcome: _StepChunkOutcome[IssueT]) -> None:
        if outcome.skipped_rate_limited:
            return
        if outcome.findings:
            self.findings.extend(outcome.findings)
        if outcome.succeeded:
            self.succeeded += 1
        if outcome.partial:
            self.partial = True
        if outcome.rate_limited:
            self.rate_limited = True
        if outcome.error_type:
            self.error_types.append(outcome.error_type)

    async def run(self, chunk: str) -> None:
        self.record(await self.run_chunk(chunk))

    def finish(self, parts: int, incomplete_reasons: list[str]) -> tuple[list[IssueT], bool, bool]:
        """Record the outcome over `parts` chunks.

        Returns the findings, whether the step produced usable output for at least one
        chunk (a partial result counts; it is still recorded as incomplete), and
        whether it failed outright because the model was rate-limited (P1-23).
        """
        if not self.succeeded:
            # P1-22: fixed text, no exception text, so a throttled model reads as
            # "retry later" and not as a bug
            only_limited = self.rate_limited and len(set(self.error_types)) == 1
            if only_limited:
                incomplete_reasons.append(f"{self.name} failed: {RATE_LIMITED_TEXT}")
            else:
                incomplete_reasons.append(f"{self.name} failed ({self.error_types[0]}).")
            return [], False, only_limited

        if self.partial:
            incomplete_reasons.append(
                f"{self.name} returned some invalid findings, which were dropped."
            )
        failed = parts - self.succeeded
        if failed:
            cause = (
                RATE_LIMITED_TEXT if self.rate_limited
                else ", ".join(dict.fromkeys(self.error_types))
            )
            incomplete_reasons.append(
                f"{self.name} failed on {failed} of {parts} diff parts ({cause})."
            )
        return self.findings, True, False


class _LazyGitHubFileReader:
    """Open a GitHub session only if a read-only tool requests repository file content."""

    def __init__(
        self,
        factory: Callable[[], GitHubMCPService],
        owner: str,
        repo: str,
        ref: str | None,
    ) -> None:
        self._factory = factory
        self._owner = owner
        self._repo = repo
        self._ref = ref
        self._service: GitHubMCPService | None = None
        self._lock = asyncio.Lock()

    async def read_file(self, path: str) -> str:
        if (
            not self._owner
            or not self._repo
            or f"{self._owner}/{self._repo}" == "unknown/unknown"
        ):
            raise GitHubMCPError("Repository owner/name unavailable for file read")
        async with self._lock:
            if self._service is None:
                service = self._factory()
                await service.__aenter__()
                self._service = service
        return await self._service.get_file_content(
            self._owner, self._repo, path, ref=self._ref
        )

    async def close(self) -> None:
        if self._service is not None:
            service = self._service
            self._service = None
            await service.__aexit__(None, None, None)


class CodeAnalyzerService:
    """Main code analysis orchestration service"""

    def __init__(
        self,
        llm_service: LLMService | None = None,
        github_service_factory: Callable[[], GitHubMCPService] | None = None,
    ) -> None:
        self.llm_service = llm_service if llm_service is not None else LLMService()
        self._github_service_factory = github_service_factory
        logger.info("CodeAnalyzerService initialized")

    async def analyze_pr(self, pr_url: str) -> CodeAnalysisResult:
        """
        Analyze a GitHub Pull Request

        Args:
            pr_url: Full GitHub PR URL (e.g., https://github.com/owner/repo/pull/123)

        Returns:
            Complete CodeAnalysisResult with all findings and recommendations

        Raises:
            AnalysisError: If an unexpected internal error occurs
            GitHubMCPError: If GitHub data fetch fails
            LLMError: If a pre-step LLM error is raised outside the step handlers
        """
        result, _ = await self.analyze_pr_with_diffs(pr_url)
        return result

    async def analyze_pr_with_diffs(self, pr_url: str) -> tuple[CodeAnalysisResult, list[FileDiff]]:
        """
        Analyze a GitHub Pull Request and return both the result and parsed diffs.

        Reuses the single GitHub PR fetch so inline review callers can anchor
        findings to diff hunks without refetching the PR.
        """
        with trace_review() as span:
            result, parsed_diffs = await self._review(pr_url)
            span.finish(result)
            return result, parsed_diffs

    async def _review(self, pr_url: str) -> tuple[CodeAnalysisResult, list[FileDiff]]:
        start_time = time.monotonic()

        try:
            logger.info(f"Starting analysis for PR: {pr_url!r:.200}")

            # Step 1: Fetch PR data from GitHub
            logger.info("Step 1: Fetching PR data from GitHub...")
            pr_data, diff_content, files = await self._fetch_pr_data(pr_url)
            logger.info(f"PR data fetched successfully: PR#{pr_data.number}")

            # Steps 2-4: Parse diff and run rule-based checks off the event loop
            logger.info("Step 2-4: Parsing diff and running rule-based checks...")
            (
                parsed_diffs,
                file_changes,
                rule_security_issues,
                rule_performance_issues,
            ) = await asyncio.to_thread(self._parse_and_check_rules, diff_content)
            logger.info(
                f"Parsed {len(parsed_diffs)} file diffs; prepared {len(file_changes)} file changes; "
                f"rule checks found {len(rule_security_issues)} security, "
                f"{len(rule_performance_issues)} performance issues"
            )

            # Fail closed on files GitHub returned without a diff patch (P2-12)
            incomplete_reasons: list[str] = []
            diff_files = {self._normalize_path(d.filename) for d in parsed_diffs} | {
                self._normalize_path(d.old_filename) for d in parsed_diffs if d.old_filename
            }
            known_files = {self._normalize_path(f.filename) for f in files} | diff_files
            patchless_files = [
                f for f in files if not f.patch and self._normalize_path(f.filename) not in diff_files
            ]
            if patchless_files:
                incomplete_reasons.append(self._format_patchless_reason(patchless_files))

            raw_sha = pr_data.head.get("sha") if isinstance(pr_data.head, dict) else None
            head_sha = raw_sha.strip() if isinstance(raw_sha, str) and raw_sha.strip() else None
            repository = self._extract_repository(pr_data.html_url, pr_url)
            repo_owner, repo_sep, repo_name = repository.partition("/")
            llm_findings_dropped = 0

            # Step 5: Run LLM-powered analysis (concurrent per chunk). A failed step
            # keeps the rule findings and marks the review incomplete (P1-06, F-03).
            all_patchless = bool(patchless_files) and not diff_content.strip()
            lazy_reader: _LazyGitHubFileReader | None = None
            with capture_llm_telemetry() as telemetry:
                try:
                    if all_patchless:
                        diff_chars_total = 0
                        reviewed = 0
                        diff_truncated = True
                        llm_security_issues: list[SecurityIssue] = []
                        llm_performance_issues: list[PerformanceIssue] = []
                        llm_best_practice_issues: list[BestPracticeIssue] = []
                        steps_ran = False
                        all_steps_rate_limited = False
                        all_security_issues = list(rule_security_issues)
                        all_performance_issues = list(rule_performance_issues)
                        all_best_practice_issues: list[BestPracticeIssue] = []
                        executive_summary = (
                            f"No textual diff was available to review; {len(patchless_files)} "
                            f"changed file(s) had no patch from GitHub."
                        )
                    else:
                        tool_ctx: PRToolContext | None = None
                        if settings.LLM_ENABLE_CODE_TOOLS:
                            factory = (
                                getattr(self, "_github_service_factory", None) or GitHubMCPService
                            )
                            lazy_reader = _LazyGitHubFileReader(
                                factory,
                                repo_owner if repo_sep else "",
                                repo_name if repo_sep else "",
                                head_sha,
                            )
                            tool_ctx = PRToolContext(
                                files=files,
                                raw_diff=diff_content,
                                read_file_fn=lazy_reader.read_file,
                                max_calls=settings.LLM_MAX_TOOL_CALLS,
                            )

                        # P2-07 / P2-14: the LLM reviews the prioritized diff in chunks of
                        # LLM_MAX_DIFF_CHARS, up to LLM_MAX_DIFF_CHUNKS; anything past the cap
                        # is reported, never dropped quietly
                        chunked = chunk_diff(
                            diff_content,
                            settings.LLM_MAX_DIFF_CHARS,
                            settings.LLM_MAX_DIFF_CHUNKS,
                            prioritize_files=True,
                        )
                        diff_chars_total = chunked.chars_total
                        if len(chunked.chunks) > 1:
                            logger.info(
                                f"Diff split into {len(chunked.chunks)} parts for the LLM "
                                f"({chunked.chars_reviewed:,} of {chunked.chars_total:,} characters)"
                            )

                        # Run diff chunks in bounded batches of LLM_CHUNK_CONCURRENCY while
                        # running the three independent findings steps concurrently per chunk.
                        if tool_ctx is None:
                            steps: list[_LLMStep[Any]] = [
                                _LLMStep("Security analysis", lambda c: self.llm_service.analyze_security(c, files)),
                                _LLMStep("Performance analysis", lambda c: self.llm_service.analyze_performance(c, files)),
                                _LLMStep("Best practices analysis", lambda c: self.llm_service.analyze_best_practices(c, files)),
                            ]
                        else:
                            active_ctx = tool_ctx
                            steps = [
                                _LLMStep(
                                    "Security analysis",
                                    lambda c: self.llm_service.analyze_security(
                                        c, files, tools=build_read_only_tools(active_ctx)
                                    ),
                                ),
                                _LLMStep(
                                    "Performance analysis",
                                    lambda c: self.llm_service.analyze_performance(
                                        c, files, tools=build_read_only_tools(active_ctx)
                                    ),
                                ),
                                _LLMStep(
                                    "Best practices analysis",
                                    lambda c: self.llm_service.analyze_best_practices(
                                        c, files, tools=build_read_only_tools(active_ctx)
                                    ),
                                ),
                            ]
                        deadline = _clock() + settings.LLM_REVIEW_BUDGET_SECONDS
                        parts_sent = 0
                        # Parts at least one step succeeded on; only these count as coverage (P2-07)
                        reviewed_parts: set[int] = set()
                        out_of_time = False
                        all_rate_limited = False
                        concurrency = max(1, settings.LLM_CHUNK_CONCURRENCY)
                        chunk_sem = asyncio.Semaphore(concurrency)

                        async def _run_chunk(chunk_text: str) -> list[_StepChunkOutcome[Any]]:
                            async with chunk_sem:
                                return list(
                                    await asyncio.gather(*(step.run_chunk(chunk_text) for step in steps))
                                )

                        for batch_start in range(0, len(chunked.chunks), concurrency):
                            if all(step.rate_limited for step in steps):
                                all_rate_limited = True  # every step has stopped
                                break
                            # The first batch always runs; later ones only while the budget lasts
                            if batch_start and _clock() >= deadline:
                                out_of_time = True
                                break
                            batch = list(
                                enumerate(
                                    chunked.chunks[batch_start : batch_start + concurrency],
                                    start=batch_start,
                                )
                            )
                            batch_outcomes = await asyncio.gather(
                                *(_run_chunk(chunk_text) for _, chunk_text in batch)
                            )
                            for (index, _), chunk_outcomes in zip(batch, batch_outcomes, strict=True):
                                parts_sent += 1
                                for step, outcome in zip(steps, chunk_outcomes, strict=True):
                                    step.record(outcome)
                                if any(outcome.succeeded for outcome in chunk_outcomes):
                                    reviewed_parts.add(index)
                        reviewed = sum(chunked.chunk_chars[i] for i in reviewed_parts)
                        diff_truncated = reviewed < chunked.chars_total
                        # With no limit hit and no part reviewed, each step's own "failed" reason
                        # already says nothing ran, so there is no coverage to state
                        limit_hit = chunked.capped or out_of_time or all_rate_limited
                        if diff_truncated and (limit_hit or reviewed_parts):
                            # One statement of coverage, from what actually ran (P2-07)
                            limits = []
                            if chunked.capped:
                                limits.append("the LLM_MAX_DIFF_CHUNKS limit")
                            if all_rate_limited:
                                limits.append("the model being rate-limited")
                            if out_of_time:
                                limits.append("the review time limit (LLM_REVIEW_BUDGET_SECONDS)")
                                logger.warning(
                                    f"LLM review time budget ran out after {parts_sent} of "
                                    f"{len(chunked.chunks)} diff parts"
                                )
                            causes = [f"stopped by {' and '.join(limits)}"] if limits else []
                            failed_parts = parts_sent - len(reviewed_parts)
                            if failed_parts:
                                causes.append(f"no step succeeded on {failed_parts} part(s)")
                            not_fully = chunked.files_total - chunked.files_fully_reviewed(reviewed_parts)
                            incomplete_reasons.append(
                                f"The diff is {chunked.chars_total:,} characters in "
                                f"{chunked.files_total} file(s); the LLM reviewed {reviewed:,} of them "
                                f"({len(reviewed_parts)} of {chunked.chunks_needed} diff parts, "
                                f"{'; '.join(causes)}), and {not_fully} file(s) were not fully "
                                f"reviewed by the LLM. Rule-based checks covered the whole diff."
                            )
                        (
                            (llm_security_issues, security_ran, security_limited),
                            (llm_performance_issues, performance_ran, performance_limited),
                            (llm_best_practice_issues, best_practices_ran, best_practices_limited),
                        ) = (step.finish(parts_sent, incomplete_reasons) for step in steps)

                        llm_security_issues = self._prepare_llm_findings(
                            "Security analysis", llm_security_issues, known_files, incomplete_reasons
                        )
                        llm_performance_issues = self._prepare_llm_findings(
                            "Performance analysis", llm_performance_issues, known_files, incomplete_reasons
                        )
                        llm_best_practice_issues = self._prepare_llm_findings(
                            "Best practices analysis",
                            llm_best_practice_issues,
                            known_files,
                            incomplete_reasons,
                        )

                        if settings.LLM_ENABLE_VERIFIER and (
                            llm_security_issues or llm_performance_issues or llm_best_practice_issues
                        ):
                            diff_excerpt = (
                                "\n".join(chunked.chunks[i] for i in sorted(reviewed_parts))
                                if reviewed_parts
                                else diff_content
                            )
                            (
                                llm_security_issues,
                                llm_performance_issues,
                                llm_best_practice_issues,
                                llm_findings_dropped,
                            ) = await self._verify_llm_findings(
                                llm_security_issues,
                                llm_performance_issues,
                                llm_best_practice_issues,
                                diff_excerpt=diff_excerpt,
                                tool_ctx=tool_ctx,
                                incomplete_reasons=incomplete_reasons,
                            )

                        logger.info(
                            f"LLM analysis: {len(llm_security_issues)} security, "
                            f"{len(llm_performance_issues)} performance, "
                            f"{len(llm_best_practice_issues)} best practice issues"
                        )

                        # Step 6: Merge and deduplicate findings
                        all_security_issues = self._merge_security_issues(
                            rule_security_issues, llm_security_issues, known_files=known_files
                        )
                        all_performance_issues = self._merge_performance_issues(
                            rule_performance_issues, llm_performance_issues, known_files=known_files
                        )
                        all_best_practice_issues = self._merge_best_practice_issues(
                            llm_best_practice_issues, known_files=known_files
                        )

                        # P1-22: whether every findings step failed because the model was
                        # rate-limited. Decided from the steps alone, whatever the summary step does.
                        steps_ran = security_ran or performance_ran or best_practices_ran
                        step_rate_limited = (
                            security_limited,
                            performance_limited,
                            best_practices_limited,
                        )
                        all_steps_rate_limited = not steps_ran and all(step_rate_limited)

                        # Step 8: Generate executive summary. A provider failure here loses only
                        # the prose, so fall back to a plain summary and mark the review incomplete.
                        try:
                            executive_summary = await self.llm_service.generate_summary(
                                pr_title=pr_data.title,
                                pr_author=pr_data.user.login if pr_data.user else "unknown",
                                pr_description=pr_data.body or "",
                                security_issues=all_security_issues,
                                performance_issues=all_performance_issues,
                                best_practice_issues=all_best_practice_issues,
                                total_additions=pr_data.additions,
                                total_deletions=pr_data.deletions,
                                changed_files=pr_data.changed_files,
                            )
                        except LLMError as e:
                            logger.error(f"Summary generation failed, using fallback: {type(e).__name__}")
                            if isinstance(e, LLMRateLimitError):
                                incomplete_reasons.append(f"Summary generation failed: {RATE_LIMITED_TEXT}")
                            else:
                                incomplete_reasons.append(f"Summary generation failed ({type(e).__name__}).")
                            executive_summary = (
                                f"Automated summary unavailable. Found {len(all_security_issues)} security, "
                                f"{len(all_performance_issues)} performance and "
                                f"{len(all_best_practice_issues)} best practice issue(s)."
                            )
                        if all_steps_rate_limited:
                            # Lead with the cause, also when the summary call itself succeeded
                            executive_summary = (
                                f"The model was rate-limited, so no analysis step ran; {RETRY_LATER_TEXT} "
                                + executive_summary
                            )
                finally:
                    if lazy_reader is not None:
                        await lazy_reader.close()

            # Step 7 & 10: Calculate risk level and approval strictly from validated, grounded
            # findings and AnalysisStatus (P2-06). Free-text `executive_summary` and raw PR
            # metadata are never consulted for verdicts, so prompt injection in summary prose
            # cannot flip an approval decision, and hallucinated files cannot force REJECT.
            if files:
                grounded_security = [
                    i for i in all_security_issues
                    if self._normalize_path(i.file, known_files) in known_files
                ]
                grounded_performance = [
                    i for i in all_performance_issues
                    if self._normalize_path(i.file, known_files) in known_files
                ]
                grounded_best_practice = [
                    i for i in all_best_practice_issues
                    if self._normalize_path(i.file, known_files) in known_files
                ]
            else:
                grounded_security = all_security_issues
                grounded_performance = all_performance_issues
                grounded_best_practice = all_best_practice_issues

            risk_level = self._calculate_risk_level(
                grounded_security, grounded_performance, grounded_best_practice
            )
            if risk_level == RiskLevel.MINIMAL and (
                all_security_issues
                or all_performance_issues
                or any(
                    b.severity in (Severity.CRITICAL, Severity.HIGH)
                    for b in all_best_practice_issues
                )
            ):
                risk_level = RiskLevel.LOW

            approval_recommendation = self._determine_approval(
                risk_level,
                grounded_security,
                grounded_performance,
            )

            # Step 11: Fail closed. FAILED when no LLM findings step produced a
            # result, INCOMPLETE for anything partial; neither may approve.
            if all_patchless:
                status = AnalysisStatus.INCOMPLETE
            elif not steps_ran:
                status = AnalysisStatus.FAILED
            elif incomplete_reasons:
                status = AnalysisStatus.INCOMPLETE
            else:
                status = AnalysisStatus.COMPLETE
            approval_recommendation = self._fail_closed(status, approval_recommendation)

            # Step 9: Generate recommendations with final status so banners are clean
            recommendations = self._generate_recommendations(
                all_security_issues,
                all_performance_issues,
                all_best_practice_issues,
                status=status,
                incomplete_count=len(incomplete_reasons),
            )

            # Step 12: Build final result
            analysis_duration = time.monotonic() - start_time
            raw_models_by_role = self.llm_service.models_by_role()
            models_by_role = raw_models_by_role if isinstance(raw_models_by_role, dict) else {}
            svc_model = getattr(self.llm_service, "default_model", None)
            configured_model = (
                (svc_model if isinstance(svc_model, str) and svc_model else settings.LLM_MODEL)
                or models_by_role.get("security", "")
            )
            configured_provider = (
                configured_model.partition(":")[0].strip().lower()
                if ":" in configured_model
                else settings.LLM_PROVIDER
            )

            result = CodeAnalysisResult(
                pr_number=pr_data.number,
                pr_title=pr_data.title,
                author=pr_data.user.login if pr_data.user else "unknown",
                repository=repository,
                head_sha=head_sha,
                executive_summary=executive_summary,
                risk_level=risk_level,
                security_findings=all_security_issues,
                performance_findings=all_performance_issues,
                best_practice_findings=all_best_practice_issues,
                files_changed=pr_data.changed_files,
                lines_added=pr_data.additions,
                lines_deleted=pr_data.deletions,
                approval_recommendation=approval_recommendation,
                status=status,
                incomplete_reasons=incomplete_reasons,
                diff_truncated=diff_truncated,
                diff_chars_total=diff_chars_total,
                diff_chars_reviewed_by_llm=reviewed,
                key_concerns=recommendations,  # Map recommendations to key_concerns
                analyzed_at=datetime.now(UTC),
                analysis_duration_seconds=analysis_duration,
                llm_provider=configured_provider or None,
                llm_model=configured_model or None,
                llm_models_by_role=models_by_role,
                llm_answering_models=list(telemetry.models),
                llm_input_tokens=telemetry.input_tokens,
                llm_output_tokens=telemetry.output_tokens,
                llm_total_cost_usd=telemetry.total_cost_usd,
                llm_findings_dropped_by_verifier=llm_findings_dropped,
            )

            logger.info(
                f"Analysis completed in {analysis_duration:.2f}s - Status: {status.value}, "
                f"Risk: {risk_level.value}, Recommendation: {approval_recommendation.value}"
            )
            return result, parsed_diffs

        except GitHubMCPError as e:
            logger.error(f"GitHub MCP error during analysis: {type(e).__name__}")
            raise
        except LLMError as e:
            # LLMError messages are built by safe_message(): type, status and model only
            logger.error(f"LLM error during analysis: {e}")
            raise
        except Exception as e:
            # Exception text can echo PR code or upstream bodies, and callers log this
            # error again with its traceback. Keep only the type and an id to
            # correlate, and drop the cause (P1-06 S1, P1-08).
            error_id = new_error_id()
            logger.error(
                f"Unexpected error during analysis [error_id={error_id}]: {type(e).__name__}"
            )
            raise AnalysisError(
                f"Analysis failed ({type(e).__name__}, error id: {error_id})"
            ) from None
    
    @staticmethod
    def _fail_closed(
        status: AnalysisStatus, recommendation: ApprovalRecommendation
    ) -> ApprovalRecommendation:
        """An unfinished review never approves (P1-06).

        A blocking verdict (reject, request changes) stands, since the findings
        that justify it are real. An approving one becomes INCOMPLETE.
        """
        if status == AnalysisStatus.COMPLETE:
            return recommendation
        if recommendation in (
            ApprovalRecommendation.APPROVE,
            ApprovalRecommendation.APPROVE_WITH_SUGGESTIONS,
        ):
            return ApprovalRecommendation.INCOMPLETE
        return recommendation

    def _parse_and_check_rules(
        self, diff_content: str
    ) -> tuple[list[FileDiff], list[dict[str, Any]], list[SecurityIssue], list[PerformanceIssue]]:
        parsed_diffs = DiffParser.parse(diff_content)
        file_changes = self._prepare_file_changes(parsed_diffs)
        rule_security_issues = SecurityChecker.check(file_changes)
        rule_performance_issues = PerformanceChecker.check(file_changes)
        return parsed_diffs, file_changes, rule_security_issues, rule_performance_issues

    @staticmethod
    def _strip_dot_slash(path: str) -> str:
        while path.startswith("./"):
            path = path[2:]
        return path

    @classmethod
    def _normalize_path(cls, path: str, known_files: set[str] | None = None) -> str:
        cleaned = path.replace("\\", "/").strip()
        while "//" in cleaned:
            cleaned = cleaned.replace("//", "/")
        cleaned = cls._strip_dot_slash(cleaned)
        if known_files and cleaned not in known_files:
            no_leading_slash = cls._strip_dot_slash(cleaned.lstrip("/"))
            candidates = [no_leading_slash]
            for base in (cleaned, no_leading_slash):
                for prefix in ("a/", "b/"):
                    if base.startswith(prefix):
                        candidates.append(cls._strip_dot_slash(base[len(prefix) :]))
            for candidate in candidates:
                if candidate in known_files:
                    return candidate
        return cleaned

    @staticmethod
    def _format_patchless_reason(patchless_files: list[PullRequestFile]) -> str:
        safe_names = [
            "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in f.filename).strip()[:120]
            or "unknown"
            for f in patchless_files[:_MAX_PATCHLESS_LISTED]
        ]
        listed = ", ".join(safe_names)
        if len(patchless_files) > _MAX_PATCHLESS_LISTED:
            listed += f", and {len(patchless_files) - _MAX_PATCHLESS_LISTED} more"
        return (
            f"{len(patchless_files)} file(s) had no diff patch from GitHub "
            f"(binary, empty, or too large to diff) and were not reviewed: {listed}."
        )

    @staticmethod
    def _min_llm_severity_rank() -> int:
        raw = str(settings.LLM_MIN_SEVERITY).strip().lower()
        try:
            return SEVERITY_RANK[Severity(raw)]
        except ValueError:
            return SEVERITY_RANK[Severity.LOW]

    def _prepare_llm_findings(
        self,
        step_name: str,
        findings: list[IssueT],
        known_files: set[str],
        incomplete_reasons: list[str],
    ) -> list[IssueT]:
        min_rank = self._min_llm_severity_rank()
        prepared: list[IssueT] = []
        for item in findings:
            severity = getattr(item, "severity", Severity.INFO)
            if SEVERITY_RANK.get(severity, 0) < min_rank:
                continue
            file_path = getattr(item, "file", None)
            if known_files and isinstance(file_path, str):
                norm_file = self._normalize_path(file_path, known_files)
                if norm_file != file_path and hasattr(item, "model_copy"):
                    prepared.append(item.model_copy(update={"file": norm_file}))
                    continue
            prepared.append(item)
        if len(prepared) > MAX_LLM_FINDINGS_PER_ROLE:
            incomplete_reasons.append(
                f"{step_name} reported {len(prepared)} findings; "
                f"kept the top {MAX_LLM_FINDINGS_PER_ROLE} by severity."
            )
            # Prioritize grounded findings on real PR files over ungrounded ones
            prepared = sorted(
                prepared,
                key=lambda item: (
                    getattr(item, "file", None) in known_files if known_files else True,
                    SEVERITY_RANK.get(getattr(item, "severity", Severity.INFO), 0),
                ),
                reverse=True,
            )[:MAX_LLM_FINDINGS_PER_ROLE]
        return prepared

    @staticmethod
    def _build_verifier_payload(
        security_issues: Sequence[SecurityIssue],
        performance_issues: Sequence[PerformanceIssue],
        best_practice_issues: Sequence[BestPracticeIssue],
    ) -> tuple[
        list[dict[str, Any]],
        list[tuple[str, SecurityIssue]],
        list[tuple[str, PerformanceIssue]],
        list[tuple[str, BestPracticeIssue]],
    ]:
        payload: list[dict[str, Any]] = []
        sec_tagged: list[tuple[str, SecurityIssue]] = []
        perf_tagged: list[tuple[str, PerformanceIssue]] = []
        bp_tagged: list[tuple[str, BestPracticeIssue]] = []

        for idx, sec_item in enumerate(security_issues, start=1):
            fid = f"S{idx}"
            sec_tagged.append((fid, sec_item))
            payload.append(
                {
                    "finding_id": fid,
                    "category": "security",
                    "severity": sec_item.severity.value,
                    "title": sec_item.title,
                    "description": sec_item.description,
                    "file": sec_item.file,
                    "line_number": sec_item.line_number,
                    "code_snippet": sec_item.code_snippet,
                    "recommendation": sec_item.recommendation,
                    "cwe_id": sec_item.cwe_id,
                }
            )

        for idx, perf_item in enumerate(performance_issues, start=1):
            fid = f"P{idx}"
            perf_tagged.append((fid, perf_item))
            payload.append(
                {
                    "finding_id": fid,
                    "category": "performance",
                    "severity": perf_item.severity.value,
                    "title": perf_item.title,
                    "description": perf_item.description,
                    "file": perf_item.file,
                    "line_number": perf_item.line_number,
                    "code_snippet": perf_item.code_snippet,
                    "impact": perf_item.impact,
                    "recommendation": perf_item.recommendation,
                }
            )

        for idx, bp_item in enumerate(best_practice_issues, start=1):
            fid = f"B{idx}"
            bp_tagged.append((fid, bp_item))
            payload.append(
                {
                    "finding_id": fid,
                    "category": "best_practice",
                    "issue_category": bp_item.category,
                    "severity": bp_item.severity.value,
                    "title": bp_item.title,
                    "description": bp_item.description,
                    "file": bp_item.file,
                    "line_number": bp_item.line_number,
                    "code_snippet": bp_item.code_snippet,
                    "recommendation": bp_item.recommendation,
                }
            )

        return payload, sec_tagged, perf_tagged, bp_tagged

    async def _verify_llm_findings(
        self,
        security_issues: list[SecurityIssue],
        performance_issues: list[PerformanceIssue],
        best_practice_issues: list[BestPracticeIssue],
        *,
        diff_excerpt: str,
        tool_ctx: PRToolContext | None,
        incomplete_reasons: list[str],
    ) -> tuple[list[SecurityIssue], list[PerformanceIssue], list[BestPracticeIssue], int]:
        payload, sec_tagged, perf_tagged, bp_tagged = self._build_verifier_payload(
            security_issues, performance_issues, best_practice_issues
        )
        verifier_tools = build_read_only_tools(tool_ctx) if tool_ctx is not None else ()
        try:
            if verifier_tools:
                report = await self.llm_service.verify_findings(
                    payload, diff_excerpt, tools=verifier_tools
                )
            else:
                report = await self.llm_service.verify_findings(payload, diff_excerpt)
        except LLMError as e:
            logger.error(f"Finding verification failed: {type(e).__name__}")
            incomplete_reasons.append(
                f"Finding verification failed ({type(e).__name__}); "
                "unverified LLM findings were kept."
            )
            return security_issues, performance_issues, best_practice_issues, 0

        verdict_by_id: dict[str, str] = {}
        for decision in report.decisions:
            fid = decision.finding_id.strip().upper()
            if fid and verdict_by_id.get(fid) != "keep":
                verdict_by_id[fid] = decision.verdict

        kept_sec = [item for fid, item in sec_tagged if verdict_by_id.get(fid) != "drop"]
        kept_perf = [item for fid, item in perf_tagged if verdict_by_id.get(fid) != "drop"]
        kept_bp = [item for fid, item in bp_tagged if verdict_by_id.get(fid) != "drop"]
        dropped = (
            (len(sec_tagged) - len(kept_sec))
            + (len(perf_tagged) - len(kept_perf))
            + (len(bp_tagged) - len(kept_bp))
        )
        if dropped:
            logger.info(f"Finding verifier dropped {dropped} candidate LLM finding(s)")
        self._on_llm_findings_verified(kept_sec, kept_perf, kept_bp)
        return kept_sec, kept_perf, kept_bp, dropped

    def _on_llm_findings_verified(
        self,
        security_issues: list[SecurityIssue],
        performance_issues: list[PerformanceIssue],
        best_practice_issues: list[BestPracticeIssue],
    ) -> None:
        """Hook called with the LLM findings that survived verification (no-op by default)."""

    @staticmethod
    def _extract_repository(html_url: str, fallback_url: str) -> str:
        for candidate in (html_url, fallback_url):
            parts = [p for p in urlparse(candidate).path.split("/") if p]
            if len(parts) >= 2:
                return f"{parts[0]}/{parts[1]}"
        return "unknown/unknown"

    async def _fetch_pr_data(self, pr_url: str) -> tuple[PullRequest, str, list[PullRequestFile]]:
        """
        Fetch PR data from GitHub via API
        
        Args:
            pr_url: GitHub PR URL
            
        Returns:
            Tuple of (PullRequest, diff_content, files)
        """
        try:
            logger.info("Entering GitHubMCPService context manager...")
            factory = self._github_service_factory or GitHubMCPService
            async with factory() as github_service:
                logger.info("GitHubMCPService initialized, parsing PR URL...")
                # Parse PR URL to extract owner, repo, and PR number
                owner, repo, pr_number = github_service.parse_pr_url(pr_url)
                logger.info(f"Parsed URL: {pr_ref(owner, repo)}#{pr_number}")
                
                # Fetch PR and diff data
                logger.info("Fetching PR and diff data...")
                pr, pr_diff = await github_service.get_pr_with_diff(owner, repo, pr_number)
                logger.info("Successfully fetched PR and diff data")
                
                return pr, pr_diff.raw_diff, pr_diff.files
        except Exception as e:
            # Type only: exception text and tracebacks can echo GitHub bodies (P1-17)
            logger.error(f"Error in _fetch_pr_data: {type(e).__name__}")
            raise
    
    def _prepare_file_changes(self, parsed_diffs: list[FileDiff]) -> list[dict[str, Any]]:
        """
        Convert parsed diffs to format expected by rule checkers
        
        Args:
            parsed_diffs: List of FileDiff objects from DiffParser
            
        Returns:
            List of file change dictionaries
        """
        file_changes = []
        
        for diff in parsed_diffs:
            file_changes.append({
                'filename': diff.filename,
                'status': diff.status,
                'language': diff.language,
                'additions': diff.additions,
                'deletions': diff.deletions,
                'hunks': diff.hunks
            })
        
        return file_changes
    
    def _is_duplicate_issue(
        self,
        existing: SecurityIssue | PerformanceIssue,
        candidate: SecurityIssue | PerformanceIssue,
        known_files: set[str] | None = None,
    ) -> bool:
        existing_file = self._normalize_path(existing.file, known_files)
        candidate_file = self._normalize_path(candidate.file, known_files)
        if existing_file != candidate_file:
            if known_files is not None:
                return False
            if (
                self._normalize_path(candidate.file, {existing_file}) != existing_file
                and self._normalize_path(existing.file, {candidate_file}) != candidate_file
            ):
                return False
        if existing.line_number is None and candidate.line_number is None:
            return self._normalize_title(existing.title) == self._normalize_title(candidate.title)
        if existing.line_number != candidate.line_number:
            return False
        if self._titles_similar(existing.title, candidate.title):
            return True
        existing_cwe = getattr(existing, "cwe_id", None)
        candidate_cwe = getattr(candidate, "cwe_id", None)
        return bool(existing_cwe and existing_cwe == candidate_cwe)

    def _merge_security_issues(
        self,
        rule_issues: list[SecurityIssue],
        llm_issues: list[SecurityIssue],
        known_files: set[str] | None = None,
    ) -> list[SecurityIssue]:
        """Merge and deduplicate security issues without mutating inputs."""
        merged = list(rule_issues)

        for llm_issue in llm_issues:
            matched_idx: int | None = None
            for idx, existing in enumerate(merged):
                if self._is_duplicate_issue(existing, llm_issue, known_files=known_files):
                    matched_idx = idx
                    break

            if matched_idx is None:
                merged.append(llm_issue)
                continue

            existing = merged[matched_idx]
            updates: dict[str, Any] = {}
            if self._severity_higher(llm_issue.severity, existing.severity):
                updates["severity"] = llm_issue.severity
                updates["recommendation"] = llm_issue.recommendation
                updates["description"] = llm_issue.description
            cwe_id = existing.cwe_id or llm_issue.cwe_id
            if cwe_id != existing.cwe_id:
                updates["cwe_id"] = cwe_id
            refs = list(dict.fromkeys([*existing.references, *llm_issue.references]))
            if refs != existing.references:
                updates["references"] = refs
            if updates:
                merged[matched_idx] = existing.model_copy(update=updates)

        merged.sort(key=lambda x: SEVERITY_RANK.get(x.severity, -1), reverse=True)
        return merged

    def _merge_performance_issues(
        self,
        rule_issues: list[PerformanceIssue],
        llm_issues: list[PerformanceIssue],
        known_files: set[str] | None = None,
    ) -> list[PerformanceIssue]:
        """Merge and deduplicate performance issues without mutating inputs."""
        merged = list(rule_issues)

        for llm_issue in llm_issues:
            matched_idx: int | None = None
            for idx, existing in enumerate(merged):
                if self._is_duplicate_issue(existing, llm_issue, known_files=known_files):
                    matched_idx = idx
                    break

            if matched_idx is None:
                merged.append(llm_issue)
                continue

            existing = merged[matched_idx]
            updates: dict[str, Any] = {}
            if self._severity_higher(llm_issue.severity, existing.severity):
                updates["severity"] = llm_issue.severity
                updates["recommendation"] = llm_issue.recommendation
                updates["description"] = llm_issue.description
                if llm_issue.impact:
                    updates["impact"] = llm_issue.impact
            estimated = existing.estimated_impact or llm_issue.estimated_impact
            if estimated != existing.estimated_impact:
                updates["estimated_impact"] = estimated
            if updates:
                merged[matched_idx] = existing.model_copy(update=updates)

        # Sort by severity (CRITICAL first). `impact` is free text, so it is not used for ordering.
        merged.sort(key=lambda x: SEVERITY_RANK.get(x.severity, -1), reverse=True)
        return merged

    def _merge_best_practice_issues(
        self,
        llm_issues: list[BestPracticeIssue],
        known_files: set[str] | None = None,
    ) -> list[BestPracticeIssue]:
        """Deduplicate best-practice issues on normalized path, line and title, sorted by severity."""
        merged: dict[tuple[str, int | None, str], BestPracticeIssue] = {}
        effective_known = known_files if known_files is not None else {
            self._normalize_path(issue.file)
            for issue in llm_issues
            if not self._normalize_path(issue.file).startswith(("a/", "b/"))
        }

        for issue in llm_issues:
            key = (
                self._normalize_path(issue.file, effective_known),
                issue.line_number,
                self._normalize_title(issue.title),
            )
            existing = merged.get(key)
            # Replace the whole finding, so its fields all come from one report
            if existing is None or self._severity_higher(issue.severity, existing.severity):
                merged[key] = issue

        result = list(merged.values())
        result.sort(key=lambda x: SEVERITY_RANK.get(x.severity, -1), reverse=True)
        return result

    @staticmethod
    def _normalize_title(title: str) -> str:
        """Case-fold, collapse whitespace and drop trailing sentence punctuation"""
        # Only sentence punctuation: "C++" and "C#" must stay different titles
        return " ".join(title.casefold().split()).rstrip(" .,;:!?\u2026")

    @staticmethod
    def _title_tokens(title: str) -> set[str]:
        tokens = (tok.strip(_TITLE_STRIP_PUNCT) for tok in title.casefold().split())
        return {tok for tok in tokens if tok}

    def _titles_similar(self, title1: str, title2: str) -> bool:
        """Check if two issue titles are similar using Jaccard word overlap."""
        words1 = self._title_tokens(title1)
        words2 = self._title_tokens(title2)
        if not words1 or not words2:
            return False
        overlap = len(words1 & words2)
        union = len(words1 | words2)
        return (overlap / union) > 0.5

    def _severity_higher(self, sev1: Severity, sev2: Severity) -> bool:
        """Check if sev1 is higher severity than sev2"""
        return SEVERITY_RANK.get(sev1, 0) > SEVERITY_RANK.get(sev2, 0)

    def _calculate_risk_level(
        self,
        security_issues: list[SecurityIssue],
        performance_issues: list[PerformanceIssue],
        best_practice_issues: Sequence[BestPracticeIssue] = (),
    ) -> RiskLevel:
        """Calculate overall risk level based on findings."""
        critical_security = sum(1 for s in security_issues if s.severity == Severity.CRITICAL)
        high_security = sum(1 for s in security_issues if s.severity == Severity.HIGH)
        critical_performance = sum(1 for p in performance_issues if p.severity == Severity.CRITICAL)
        high_performance = sum(
            1 for p in performance_issues if p.severity in (Severity.CRITICAL, Severity.HIGH)
        )
        high_best_practice = sum(
            1 for b in best_practice_issues if b.severity in (Severity.CRITICAL, Severity.HIGH)
        )

        if critical_security > 0:
            return RiskLevel.CRITICAL

        if (
            critical_performance > 0
            or high_security >= 2
            or (high_security >= 1 and high_performance >= 2)
            or high_performance >= 3
        ):
            return RiskLevel.HIGH

        if high_security >= 1 or high_performance >= 1:
            return RiskLevel.MEDIUM

        if security_issues or performance_issues or high_best_practice > 0:
            return RiskLevel.LOW

        return RiskLevel.MINIMAL

    def _generate_recommendations(
        self,
        security_issues: list[SecurityIssue],
        performance_issues: list[PerformanceIssue],
        best_practice_issues: list[BestPracticeIssue],
        *,
        status: AnalysisStatus = AnalysisStatus.COMPLETE,
        incomplete_count: int = 0,
    ) -> list[str]:
        """Generate prioritized list of recommendations."""
        recommendations: list[str] = []

        if status == AnalysisStatus.FAILED:
            recommendations.append(
                f"❌ FAILED: no LLM analysis step succeeded ({incomplete_count} "
                f"problem(s)); a human must review this PR"
            )
        elif status == AnalysisStatus.INCOMPLETE:
            recommendations.append(
                f"⏸️ INCOMPLETE: review did not finish ({incomplete_count} "
                f"problem(s)); a human must review this PR"
            )

        critical_security = [s for s in security_issues if s.severity == Severity.CRITICAL]
        if critical_security:
            recommendations.append(
                f"🚨 CRITICAL: Address {len(critical_security)} critical security issue(s) immediately"
            )

        high_security = [s for s in security_issues if s.severity == Severity.HIGH]
        if high_security:
            recommendations.append(
                f"⚠️ HIGH: Fix {len(high_security)} high-severity security issue(s) before merging"
            )

        high_performance = [
            p for p in performance_issues if p.severity in (Severity.CRITICAL, Severity.HIGH)
        ]
        if high_performance:
            recommendations.append(
                f"⚡ PERFORMANCE: Optimize {len(high_performance)} high-severity performance issue(s)"
            )

        if best_practice_issues:
            top_categories = Counter(issue.category for issue in best_practice_issues)
            top_category = max(top_categories.items(), key=lambda x: x[1])
            recommendations.append(
                f"📐 BEST PRACTICES: Focus on {top_category[0]} ({top_category[1]} issue(s))"
            )

        total_issues = len(security_issues) + len(performance_issues) + len(best_practice_issues)
        if status == AnalysisStatus.COMPLETE and total_issues <= 2:
            recommendations.append("✅ Overall code quality is good with minimal issues")

        return recommendations[:5]

    def _determine_approval(
        self,
        risk_level: RiskLevel,
        security_issues: list[SecurityIssue],
        performance_issues: list[PerformanceIssue],
    ) -> ApprovalRecommendation:
        """Determine approval recommendation based on risk and issues."""
        critical_security = sum(1 for s in security_issues if s.severity == Severity.CRITICAL)
        high_security = sum(1 for s in security_issues if s.severity == Severity.HIGH)
        critical_performance = sum(1 for p in performance_issues if p.severity == Severity.CRITICAL)

        if critical_security > 0:
            return ApprovalRecommendation.REJECT

        if (
            risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH)
            or critical_performance > 0
            or high_security >= 2
        ):
            return ApprovalRecommendation.REQUEST_CHANGES

        if risk_level == RiskLevel.MEDIUM or high_security >= 1:
            return ApprovalRecommendation.APPROVE_WITH_SUGGESTIONS

        return ApprovalRecommendation.APPROVE
