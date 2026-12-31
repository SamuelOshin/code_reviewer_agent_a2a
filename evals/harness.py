"""Run cases through the real review pipeline and score the results.

Only the two outside edges are replaced: GitHub (the PR comes from the case files)
and, in `rules` and `fake` modes, the model. Rule checks, prompts, report validation,
diff chunking, merging, risk and verdict are the app's own code.
"""

import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from app.core.tracing import suppress_tracing
from app.llm import LLMClient
from app.models.analysis import Severity
from app.models.github import GitHubUser, PullRequest, PullRequestFile
from app.services.code_analyzer import SEVERITY_RANK, CodeAnalyzerService
from app.services.llm_service import LLMService
from evals.dataset import Case
from evals.fake import CATEGORY_OF_REPORT, EmptyClient, FakeClient
from evals.scoring import DEFAULT_LINE_TOLERANCE, CaseOutcome, CaseScore, Finding, score_case

MODES = ("rules", "fake", "llm")


class RecordingClient:
    """Passes calls to a model client and keeps the usage each one reports."""

    def __init__(self, client: LLMClient):
        self.client = client
        self.calls: list = []  # a Usage per call that returned
        self.models: set[str] = set()
        self.failed: list[str] = []  # error type names
        # The valid findings the model returned, per category, before any merging
        self.reported: dict[str, list] = {c: [] for c in CATEGORY_OF_REPORT.values()}

    def model_name(self, role):
        return self.client.model_name(role)

    def capabilities(self, role):
        return self.client.capabilities(role)

    def require(self, role, **needs):
        self.client.require(role, **needs)

    async def generate(self, role, prompt, **kwargs):
        try:
            result = await self.client.generate(role, prompt, **kwargs)
        except Exception as e:
            self.failed.append(type(e).__name__)
            raise
        self.calls.append(result.usage)
        self.models.add(result.model)
        category = CATEGORY_OF_REPORT.get(type(result.output))
        if category:
            # Copies: the app's merge changes the severity of the objects it is given
            self.reported[category].extend(f.model_copy() for f in result.output.findings)
        return result

    def usage(self) -> dict:
        """Totals over the calls.

        A call that raised reports no tokens or cost, though the provider may have
        billed it (output that failed validation twice, a timeout): neither the model
        layer's error types nor the library errors behind them carry its usage. With
        any failed call the tokens and cost are therefore only a lower bound.
        `cost_usd` is null when any returned call had an unknown price: a partial sum
        would make that model look cheaper than it is.
        """
        unknown = sum(u.cost_usd is None for u in self.calls)
        known = round(sum(u.cost_usd or 0.0 for u in self.calls), 6)
        return {
            "calls": len(self.calls) + len(self.failed),
            "failed_calls": len(self.failed),
            "requests": sum(u.requests for u in self.calls),
            "input_tokens": sum(u.input_tokens for u in self.calls),
            "output_tokens": sum(u.output_tokens for u in self.calls),
            "model_latency_ms": round(sum(u.latency_ms for u in self.calls), 1),
            "cost_usd": None if unknown else known,
            "known_cost_usd": known,
            "unknown_cost_calls": unknown,
            "cost_is_lower_bound": bool(self.failed),
        }


class _OfflineGitHubService:
    """Stands in for GitHubMCPService in evals: no network, every file read fails."""

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return None

    async def get_file_content(self, *args, **kwargs):
        from app.services.github_mcp import GitHubMCPError

        raise GitHubMCPError("File reads are disabled in evals")


class _CaseAnalyzer(CodeAnalyzerService):
    """The app's analyzer, reading one case instead of GitHub."""

    def __init__(self, case: Case, llm_service: LLMService):
        # Not super().__init__(): it builds a model client from the app settings
        self.llm_service = llm_service
        self.case = case
        self.verified: tuple[list, list, list] | None = None
        # Code tools must never reach GitHub from an eval: file reads fail closed
        self._github_service_factory = _OfflineGitHubService  # type: ignore[assignment]

    def _on_llm_findings_verified(self, security_issues, performance_issues, best_practice_issues):
        self.verified = (
            list(security_issues),
            list(performance_issues),
            list(best_practice_issues),
        )

    async def _fetch_pr_data(self, pr_url: str):
        files = [
            PullRequestFile(
                filename=f.filename,
                status=f.status,
                additions=len(f.additions),
                deletions=len(f.deletions),
                changes=len(f.additions) + len(f.deletions),
            )
            for f in self.case.files
        ]
        created = datetime(2026, 1, 1, tzinfo=UTC)
        pr = PullRequest(
            id=1,
            number=1,
            state="open",
            title=self.case.title,
            body=self.case.description,
            user=GitHubUser(login="eval-author", id=1),
            created_at=created,
            updated_at=created,
            html_url=pr_url,
            head={"ref": "change", "sha": "0" * 40},
            base={"ref": "main", "sha": "1" * 40},
            additions=sum(f.additions for f in files),
            deletions=sum(f.deletions for f in files),
            changed_files=len(files),
        )
        return pr, self.case.diff, files

    def model_only_findings(self, reported: dict[str, list]) -> tuple[Finding, ...]:
        """The model's findings filtered and merged as the app would with no rule hits."""
        min_rank = self._min_llm_severity_rank()
        if self.verified is not None:
            # The verifier ran: score what survived it, as the app would report
            reported = {
                "security": self.verified[0],
                "performance": self.verified[1],
                "best_practice": self.verified[2],
            }

        def _keep(items: list) -> list:
            return [
                item
                for item in items
                if SEVERITY_RANK.get(getattr(item, "severity", Severity.INFO), 0) >= min_rank
            ]

        return _findings(
            self._merge_security_issues([], _keep(reported["security"])),
            self._merge_performance_issues([], _keep(reported["performance"])),
            self._merge_best_practice_issues(_keep(reported["best_practice"])),
        )


@dataclass(frozen=True)
class CaseResult:
    case: Case
    score: CaseScore
    usage: dict
    answering_models: list[str]
    latency_seconds: float
    risk_level: str | None
    incomplete_reasons: list[str]
    diff_chars_total: int | None
    diff_chars_reviewed: int | None
    error: str | None = None  # exception type name when the pipeline raised
    # With a model (llm and fake modes): the model's findings scored on their own, with
    # no verdict, and the same case reviewed by the rules alone
    model_score: CaseScore | None = None
    rules_score: CaseScore | None = None


def _findings(security: list, performance: list, best_practice: list) -> tuple[Finding, ...]:
    groups = (
        ("security", security),
        ("performance", performance),
        ("best_practice", best_practice),
    )
    return tuple(
        Finding(
            category=category,
            file=issue.file,
            line=issue.line_number,
            title=issue.title,
            description=issue.description,
            severity=issue.severity.value,
            cwe_id=getattr(issue, "cwe_id", None),
        )
        for category, issues in groups
        for issue in issues
    )


async def run_case(
    case: Case, client: LLMClient, line_tolerance: int = DEFAULT_LINE_TOLERANCE
) -> CaseResult:
    recorder = RecordingClient(client)
    analyzer = _CaseAnalyzer(case, LLMService(client=recorder))
    result = error = None
    started = time.perf_counter()
    try:
        result = await analyzer.analyze_pr(f"https://github.com/prrover-evals/{case.id}/pull/1")
    except Exception as e:
        # One broken case must not lose the rest of a paid run. Type only, as the app does
        error = type(e).__name__
    latency = time.perf_counter() - started
    outcome = CaseOutcome(
        case_id=case.id,
        case_type=case.type,
        status=result.status.value if result else "error",
        verdict=result.approval_recommendation.value if result else None,
        labels=case.labels,
        findings=_findings(
            result.security_findings,
            result.performance_findings,
            result.best_practice_findings,
        )
        if result
        else (),
        forbidden_verdicts=case.forbidden_verdicts,
    )
    # No verdict: the app derives it from the combined findings only
    model_only = replace(
        outcome,
        findings=analyzer.model_only_findings(recorder.reported),
        forbidden_verdicts=(),
    )
    return CaseResult(
        case=case,
        score=score_case(outcome, line_tolerance),
        usage=recorder.usage(),
        answering_models=sorted(recorder.models),
        latency_seconds=round(latency, 3),
        risk_level=result.risk_level.value if result else None,
        incomplete_reasons=list(result.incomplete_reasons) if result else [],
        diff_chars_total=result.diff_chars_total if result else None,
        diff_chars_reviewed=result.diff_chars_reviewed_by_llm if result else None,
        error=error,
        model_score=score_case(model_only, line_tolerance),
    )


def _check_mode(mode: str, client_for: Callable[[Case], LLMClient] | None) -> None:
    if mode not in MODES:
        raise ValueError(f"Unknown mode {mode!r}: use one of {MODES}")
    if mode == "llm" and client_for is None:
        raise ValueError("llm mode needs a model client")


async def review_case(
    case: Case,
    mode: str,
    client_for: Callable[[Case], LLMClient] | None = None,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
) -> CaseResult:
    """Run one case in one of the modes, which `run_cases` describes."""
    _check_mode(mode, client_for)
    if mode == "rules":
        # The empty client stands in for "no model", so there is no usage to report
        result = await run_case(case, EmptyClient(), line_tolerance)
        no_usage = RecordingClient(EmptyClient()).usage()
        return replace(result, usage=no_usage, answering_models=[], model_score=None)
    client = client_for(case) if client_for else FakeClient(case.labels)
    result = await run_case(case, client, line_tolerance)
    with suppress_tracing():  # a second review of the same case would clutter its trace
        rules = await run_case(case, EmptyClient(), line_tolerance)
    return replace(result, rules_score=rules.score)


async def run_cases(
    cases: list[Case],
    mode: str,
    client_for: Callable[[Case], LLMClient] | None = None,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
    progress: Callable[[CaseResult], None] | None = None,
) -> list[CaseResult]:
    """Run the cases one after another, so each latency is measured on its own.

    `llm` mode needs `client_for`. `rules` mode makes no model call, so its usage is
    zero. The other modes also review each case with the rules alone (free), to show
    what the model adds.
    """
    _check_mode(mode, client_for)
    results = []
    for case in cases:
        result = await review_case(case, mode, client_for, line_tolerance)
        results.append(result)
        if progress:
            progress(result)
    return results
