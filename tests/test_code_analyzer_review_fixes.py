"""Regression tests for CodeAnalyzerService review fixes, P2-04, and P2-12."""

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.llm import LLMResult, Role, Usage
from app.llm.errors import LLMOutputError
from app.models.analysis import (
    AnalysisStatus,
    ApprovalRecommendation,
    BestPracticeIssue,
    PerformanceIssue,
    RiskLevel,
    SecurityIssue,
    Severity,
)
from app.models.github import PullRequestDiff, PullRequestFile
from app.services.code_analyzer import MAX_LLM_FINDINGS_PER_ROLE, CodeAnalyzerService
from app.services.github_mcp import GitHubMCPService
from app.services.llm_service import LLMService
from tests.test_code_analyzer import PR_URL, RISKY_DIFF, SAFE_DIFF, SAMPLE_PR, perf, sec


def _make_pr_file(filename: str, patch: str = "", changes: int = 10) -> PullRequestFile:
    return PullRequestFile(
        filename=filename,
        status="modified",
        additions=changes,
        deletions=0,
        changes=changes,
        patch=patch,
    )


def _github_factory(diff: str, files: list[PullRequestFile]):
    github = MagicMock()
    github.parse_pr_url = MagicMock(return_value=("test", "repo", 123))
    github.get_pr_with_diff = AsyncMock(
        return_value=(SAMPLE_PR, PullRequestDiff(pr_number=123, raw_diff=diff, files=files))
    )
    github.__aenter__ = AsyncMock(return_value=github)
    github.__aexit__ = AsyncMock(return_value=None)
    return lambda: github


def _fake_llm_service(
    *,
    security: list[SecurityIssue] | None = None,
    performance: list[PerformanceIssue] | None = None,
    best_practices: list[BestPracticeIssue] | None = None,
    summary: str = "Summary",
    delay_by_role: dict[Role, float] | None = None,
    usage_by_role: dict[Role, Usage] | None = None,
    model_name: str = "openai:test-model",
) -> LLMService:
    delay_by_role = delay_by_role or {}
    usage_by_role = usage_by_role or {}

    async def generate(role, prompt, **kwargs):
        if role in delay_by_role:
            await asyncio.sleep(delay_by_role[role])
        output_type = kwargs.get("output_type", str)
        usage = usage_by_role.get(
            role,
            Usage(input_tokens=10, output_tokens=5, requests=1, latency_ms=1.0, cost_usd=0.001),
        )
        if output_type is str:
            return LLMResult(output=summary, usage=usage, model=model_name)
        name = output_type.__name__
        if name == "SecurityReport":
            findings = list(security or [])
        elif name == "PerformanceReport":
            findings = list(performance or [])
        else:
            findings = list(best_practices or [])
        return LLMResult(output=output_type(findings=findings), usage=usage, model=model_name)

    client = MagicMock()
    client.model_name.return_value = model_name
    client.generate = AsyncMock(side_effect=generate)
    return LLMService(client=client)


class TestPatchlessFilesP212:
    @pytest.mark.asyncio
    async def test_mixed_pr_with_patchless_file_fails_closed(self):
        files = [
            _make_pr_file("app/utils.py", patch="@@ -1 +1 @@\n+x", changes=1),
            _make_pr_file("assets/logo\n.png", patch="", changes=0),
        ]
        analyzer = CodeAnalyzerService(
            llm_service=_fake_llm_service(),
            github_service_factory=_github_factory(SAFE_DIFF, files),
        )

        result = await analyzer.analyze_pr(PR_URL)

        assert result.status == AnalysisStatus.INCOMPLETE
        assert result.approval_recommendation == ApprovalRecommendation.INCOMPLETE
        assert any("had no diff patch from GitHub" in r for r in result.incomplete_reasons)
        assert any("assets/logo .png" in r for r in result.incomplete_reasons)

    @pytest.mark.asyncio
    async def test_mixed_pr_with_patchless_file_preserves_critical_reject(self):
        files = [
            _make_pr_file("app/auth.py", patch="@@ -1 +1 @@\n+x", changes=1),
            _make_pr_file("data/huge.sql", patch="", changes=5000),
        ]
        analyzer = CodeAnalyzerService(
            llm_service=_fake_llm_service(),
            github_service_factory=_github_factory(RISKY_DIFF, files),
        )

        result = await analyzer.analyze_pr(PR_URL)

        assert result.status == AnalysisStatus.INCOMPLETE
        assert result.approval_recommendation == ApprovalRecommendation.REJECT

    @pytest.mark.asyncio
    async def test_all_patchless_pr_skips_llm_and_fails_closed(self):
        files = [_make_pr_file(f"bin/file_{i}.bin", patch="", changes=10) for i in range(7)]
        llm_service = _fake_llm_service()
        analyzer = CodeAnalyzerService(
            llm_service=llm_service,
            github_service_factory=_github_factory("", files),
        )

        result = await analyzer.analyze_pr(PR_URL)

        assert llm_service.client.generate.await_count == 0
        assert result.status == AnalysisStatus.INCOMPLETE
        assert result.approval_recommendation == ApprovalRecommendation.INCOMPLETE
        assert result.diff_truncated is True
        assert result.diff_chars_reviewed_by_llm == 0
        reason = next(r for r in result.incomplete_reasons if "had no diff patch" in r)
        assert "and 2 more" in reason


class TestConcurrencyAndSingleFetchP204:
    @pytest.mark.asyncio
    async def test_llm_steps_for_a_chunk_run_concurrently(self):
        in_flight = 0
        all_entered = asyncio.Event()

        async def barrier_step(*args, **kwargs):
            nonlocal in_flight
            in_flight += 1
            if in_flight == 3:
                all_entered.set()
            await asyncio.wait_for(all_entered.wait(), timeout=2.0)
            return []

        llm = MagicMock()
        llm.analyze_security = AsyncMock(side_effect=barrier_step)
        llm.analyze_performance = AsyncMock(side_effect=barrier_step)
        llm.analyze_best_practices = AsyncMock(side_effect=barrier_step)
        llm.generate_summary = AsyncMock(return_value="Summary")
        llm.models_by_role = MagicMock(return_value={"security": "test:model"})

        analyzer = CodeAnalyzerService(
            llm_service=llm,
            github_service_factory=_github_factory(SAFE_DIFF, []),
        )
        result = await analyzer.analyze_pr(PR_URL)
        assert result.status == AnalysisStatus.COMPLETE

    @pytest.mark.asyncio
    async def test_github_get_pr_with_diff_fetches_pr_and_files_once(self):
        now = datetime(2026, 1, 1, tzinfo=UTC)
        pr = MagicMock()
        pr.id, pr.number, pr.title, pr.body, pr.state = 1, 42, "Fix", None, "open"
        pr.user = SimpleNamespace(
            login="octo", id=5, avatar_url="a", html_url="h", type="User", site_admin=False
        )
        pr.created_at = pr.updated_at = now
        pr.merged_at = pr.closed_at = None
        pr.html_url = "https://github.com/octo/repo/pull/42"
        pr.diff_url = pr.patch_url = "u"
        pr.head = SimpleNamespace(ref="feat", sha="aaa", label="octo:feat", repo=None)
        pr.base = SimpleNamespace(
            ref="main", sha="bbb", label="octo:main", repo=SimpleNamespace(full_name="octo/repo")
        )
        pr.additions, pr.deletions, pr.changed_files, pr.commits = 1, 0, 1, 1
        pr.mergeable, pr.mergeable_state, pr.merged, pr.draft = True, "clean", False, False
        pr.get_files.return_value = [
            SimpleNamespace(
                filename="a.py", status="modified", additions=1, deletions=0, changes=1,
                patch="@@ -1 +1 @@\n+x",
            )
        ]

        svc = GitHubMCPService()
        svc._client = MagicMock()
        svc._client.get_repo.return_value.get_pull.return_value = pr

        fetched_pr, fetched_diff = await svc.get_pr_with_diff("octo", "repo", 42)

        assert fetched_pr.number == 42
        assert "diff --git a/a.py b/a.py" in fetched_diff.raw_diff
        assert svc._client.get_repo.call_count == 1
        assert svc._client.get_repo.return_value.get_pull.call_count == 1
        assert pr.get_files.call_count == 1


class TestRiskAndApprovalConsistency:
    def setup_method(self):
        self.analyzer = CodeAnalyzerService(llm_service=_fake_llm_service())

    def test_critical_performance_issue_triggers_high_risk_and_request_changes(self):
        crit_perf = [perf(Severity.CRITICAL, title="Unbounded O(n^2) lock")]
        risk = self.analyzer._calculate_risk_level([], crit_perf)
        approval = self.analyzer._determine_approval(risk, [], crit_perf)
        assert risk == RiskLevel.HIGH
        assert approval == ApprovalRecommendation.REQUEST_CHANGES

    def test_two_high_security_issues_produce_consistent_high_risk_and_request_changes(self):
        issues = [sec(Severity.HIGH, title="A"), sec(Severity.HIGH, title="B")]
        risk = self.analyzer._calculate_risk_level(issues, [])
        approval = self.analyzer._determine_approval(risk, issues, [])
        assert risk == RiskLevel.HIGH
        assert approval == ApprovalRecommendation.REQUEST_CHANGES

    def test_best_practice_issues_sorted_by_severity_and_lift_minimal_risk(self):
        bps = [
            BestPracticeIssue(
                category="naming", severity=Severity.LOW, title="Short name",
                description="d", file="a.py", recommendation="r",
            ),
            BestPracticeIssue(
                category="error-handling", severity=Severity.HIGH, title="Bare except",
                description="d", file="a.py", recommendation="r",
            ),
        ]
        merged = self.analyzer._merge_best_practice_issues(bps)
        assert [b.severity for b in merged] == [Severity.HIGH, Severity.LOW]
        assert self.analyzer._calculate_risk_level([], [], merged) == RiskLevel.LOW


class TestDeduplicationCapsAndGrounding:
    def setup_method(self):
        self.analyzer = CodeAnalyzerService(llm_service=_fake_llm_service())

    def test_merge_does_not_mutate_inputs_and_upgrades_performance_severity(self):
        rule_sec = [sec(Severity.MEDIUM, title="SQL injection", file="a.py", line=10)]
        llm_sec = [
            SecurityIssue(
                severity=Severity.CRITICAL, title="SQL injection vulnerability",
                description="better desc", file="b/a.py", line_number=10,
                recommendation="use params", cwe_id="CWE-89", references=["https://cwe"],
            )
        ]
        merged_sec = self.analyzer._merge_security_issues(rule_sec, llm_sec)
        assert len(merged_sec) == 1
        assert merged_sec[0].severity == Severity.CRITICAL
        assert merged_sec[0].cwe_id == "CWE-89"
        assert rule_sec[0].severity == Severity.MEDIUM  # untouched

        rule_perf = [perf(Severity.LOW, title="N+1 query", file="a.py", line=5)]
        llm_perf = [perf(Severity.CRITICAL, title="N+1 query pattern", file="a.py", line=5)]
        merged_perf = self.analyzer._merge_performance_issues(rule_perf, llm_perf)
        assert len(merged_perf) == 1
        assert merged_perf[0].severity == Severity.CRITICAL
        assert rule_perf[0].severity == Severity.LOW  # untouched

    def test_jaccard_titles_and_none_line_numbers_do_not_false_merge(self):
        assert not self.analyzer._titles_similar("Injection", "SQL injection in search query")
        merged = self.analyzer._merge_security_issues(
            [sec(Severity.HIGH, title="Missing auth", file="a.py", line=None)],
            [sec(Severity.HIGH, title="Missing auth check", file="a.py", line=None)],
        )
        assert len(merged) == 2

    def test_normalize_path_preserves_legitimate_a_dir_when_known(self):
        known = {"a/x.py"}
        assert self.analyzer._normalize_path("./a/x.py", known) == "a/x.py"
        assert self.analyzer._normalize_path("b/app/utils.py", {"app/utils.py"}) == "app/utils.py"

    @pytest.mark.asyncio
    async def test_llm_findings_are_capped_and_recorded_incomplete(self):
        many = [
            sec(Severity.LOW, title=f"Low {i}", file="app/utils.py", line=i + 1)
            for i in range(MAX_LLM_FINDINGS_PER_ROLE + 15)
        ]
        many.append(sec(Severity.CRITICAL, title="Top critical", file="app/utils.py", line=999))
        files = [_make_pr_file("app/utils.py", patch="@@ -1 +1 @@\n+x")]
        analyzer = CodeAnalyzerService(
            llm_service=_fake_llm_service(security=many),
            github_service_factory=_github_factory(SAFE_DIFF, files),
        )

        result = await analyzer.analyze_pr(PR_URL)

        assert len(result.security_findings) == MAX_LLM_FINDINGS_PER_ROLE
        assert result.security_findings[0].title == "Top critical"
        assert result.status == AnalysisStatus.INCOMPLETE
        assert any("kept the top" in r for r in result.incomplete_reasons)

    @pytest.mark.asyncio
    async def test_ungrounded_critical_finding_does_not_reject_clean_pr(self):
        hallucinated = [
            sec(Severity.CRITICAL, title="Ghost RCE", file="nonexistent.py", line=1)
        ]
        files = [_make_pr_file("app/utils.py", patch="@@ -1 +1 @@\n+x")]
        analyzer = CodeAnalyzerService(
            llm_service=_fake_llm_service(security=hallucinated),
            github_service_factory=_github_factory(SAFE_DIFF, files),
        )

        result = await analyzer.analyze_pr(PR_URL)

        assert len(result.security_findings) == 1
        assert result.risk_level == RiskLevel.LOW
        assert result.approval_recommendation == ApprovalRecommendation.APPROVE


class TestTelemetryAndBanners:
    @pytest.mark.asyncio
    async def test_concurrent_reviews_isolate_llm_telemetry(self):
        files = [_make_pr_file("app/utils.py", patch="@@ -1 +1 @@\n+x")]
        llm_a = _fake_llm_service(
            delay_by_role={Role.SECURITY: 0.03},
            usage_by_role={
                Role.SECURITY: Usage(100, 10, 1, 5.0, 0.01),
                Role.PERFORMANCE: Usage(100, 10, 1, 5.0, 0.01),
                Role.BEST_PRACTICES: Usage(100, 10, 1, 5.0, 0.01),
                Role.SUMMARY: Usage(100, 10, 1, 5.0, 0.01),
            },
            model_name="openai:model-a",
        )
        llm_b = _fake_llm_service(
            usage_by_role={
                Role.SECURITY: Usage(20, 2, 1, 1.0, 0.002),
                Role.PERFORMANCE: Usage(20, 2, 1, 1.0, 0.002),
                Role.BEST_PRACTICES: Usage(20, 2, 1, 1.0, 0.002),
                Role.SUMMARY: Usage(20, 2, 1, 1.0, 0.002),
            },
            model_name="anthropic:model-b",
        )
        analyzer_a = CodeAnalyzerService(
            llm_service=llm_a, github_service_factory=_github_factory(SAFE_DIFF, files)
        )
        analyzer_b = CodeAnalyzerService(
            llm_service=llm_b, github_service_factory=_github_factory(SAFE_DIFF, files)
        )

        res_a, res_b = await asyncio.gather(
            analyzer_a.analyze_pr(PR_URL),
            analyzer_b.analyze_pr(PR_URL),
        )

        assert res_a.llm_input_tokens == 400
        assert res_a.llm_output_tokens == 40
        assert res_a.llm_total_cost_usd == pytest.approx(0.04)
        assert res_a.llm_answering_models == ["openai:model-a"]

        assert res_b.llm_input_tokens == 80
        assert res_b.llm_output_tokens == 8
        assert res_b.llm_total_cost_usd == pytest.approx(0.008)
        assert res_b.llm_answering_models == ["anthropic:model-b"]

    @pytest.mark.asyncio
    async def test_failed_status_uses_failed_banner_in_key_concerns(self):
        llm = MagicMock()
        err = LLMOutputError("bad")
        llm.analyze_security = AsyncMock(side_effect=err)
        llm.analyze_performance = AsyncMock(side_effect=err)
        llm.analyze_best_practices = AsyncMock(side_effect=err)
        llm.generate_summary = AsyncMock(return_value="Summary")
        llm.models_by_role = MagicMock(return_value={"security": "test:model"})

        analyzer = CodeAnalyzerService(
            llm_service=llm,
            github_service_factory=_github_factory(SAFE_DIFF, []),
        )
        result = await analyzer.analyze_pr(PR_URL)

        assert result.status == AnalysisStatus.FAILED
        assert result.key_concerns[0].startswith("❌ FAILED:")


class TestBobbyReviewProbeRegressions:
    @pytest.mark.asyncio
    async def test_a_dir_and_root_file_are_not_collapsed_during_merge(self):
        diff = (
            "diff --git a/utils.py b/utils.py\n"
            "--- a/utils.py\n+++ b/utils.py\n@@ -1,1 +1,2 @@\n+eval(user_input)\n"
            "diff --git a/a/utils.py b/a/utils.py\n"
            "--- a/a/utils.py\n+++ b/a/utils.py\n@@ -1,1 +1,2 @@\n+eval(other_input)\n"
        )
        files = [
            _make_pr_file("utils.py", patch="@@ -1,1 +1,2 @@\n+eval(user_input)"),
            _make_pr_file("a/utils.py", patch="@@ -1,1 +1,2 @@\n+eval(other_input)"),
        ]
        llm_sec = [
            SecurityIssue(
                severity=Severity.CRITICAL,
                title="Command injection via custom_sink",
                description="d",
                file="a/utils.py",
                line_number=2,
                recommendation="r",
                cwe_id="CWE-78",
            )
        ]
        analyzer = CodeAnalyzerService(
            llm_service=_fake_llm_service(security=llm_sec),
            github_service_factory=_github_factory(diff, files),
        )
        result = await analyzer.analyze_pr(PR_URL)
        assert {f.file for f in result.security_findings} >= {"utils.py", "a/utils.py"}

    def test_standalone_merge_is_symmetric_for_b_prefix(self):
        analyzer = CodeAnalyzerService(llm_service=_fake_llm_service())
        b_first = analyzer._merge_security_issues(
            [],
            [
                sec(Severity.HIGH, title="SQL injection", file="b/app/utils.py", line=5),
                sec(Severity.CRITICAL, title="SQL injection", file="app/utils.py", line=5),
            ],
        )
        assert len(b_first) == 1
        assert b_first[0].severity == Severity.CRITICAL

        bp_b_first = analyzer._merge_best_practice_issues(
            [
                BestPracticeIssue(
                    category="naming", severity=Severity.LOW, title="Rename var",
                    description="d", file="b/app/utils.py", line_number=5, recommendation="r",
                ),
                BestPracticeIssue(
                    category="naming", severity=Severity.HIGH, title="Rename var",
                    description="d", file="app/utils.py", line_number=5, recommendation="r",
                ),
            ]
        )
        assert len(bp_b_first) == 1
        assert bp_b_first[0].severity == Severity.HIGH

    @pytest.mark.asyncio
    async def test_grounded_critical_finding_survives_100_ungrounded_critical_findings(self):
        ungrounded = [
            sec(Severity.CRITICAL, title=f"Ghost {i}", file="nonexistent.py", line=i + 1)
            for i in range(MAX_LLM_FINDINGS_PER_ROLE)
        ]
        grounded = sec(Severity.CRITICAL, title="Real SQLi", file="app/utils.py", line=1)
        files = [_make_pr_file("app/utils.py", patch="@@ -1 +1 @@\n+x")]
        analyzer = CodeAnalyzerService(
            llm_service=_fake_llm_service(security=[*ungrounded, grounded]),
            github_service_factory=_github_factory(SAFE_DIFF, files),
        )
        result = await analyzer.analyze_pr(PR_URL)
        assert any(f.file == "app/utils.py" and f.title == "Real SQLi" for f in result.security_findings)
        assert result.risk_level == RiskLevel.CRITICAL
        assert result.approval_recommendation == ApprovalRecommendation.REJECT

    def test_normalize_path_handles_slash_dot_and_prefix_combinations(self):
        known = {"app/utils.py", ".env"}
        assert CodeAnalyzerService._normalize_path("/./app/utils.py", known) == "app/utils.py"
        assert CodeAnalyzerService._normalize_path("/b/app/utils.py", known) == "app/utils.py"
        assert CodeAnalyzerService._normalize_path("/a/app/utils.py", known) == "app/utils.py"
        assert CodeAnalyzerService._normalize_path(".env", known) == ".env"

    @pytest.mark.asyncio
    async def test_get_pr_with_diff_safe_logging(self, caplog):
        import logging

        from github import GithubException

        from app.core.exceptions import GitHubMCPError

        sentinel = "SECRET-GH-BODY-SENTINEL"
        svc = GitHubMCPService()
        svc._client = MagicMock()
        svc._client.get_repo.side_effect = GithubException(502, {"message": sentinel}, None)
        with caplog.at_level(logging.DEBUG):
            with pytest.raises(GitHubMCPError) as exc:
                await svc.get_pr_with_diff("octo", "repo", 42)
        assert sentinel not in str(exc.value)
        assert sentinel not in caplog.text

        svc._client.get_repo.side_effect = RuntimeError(sentinel)
        with caplog.at_level(logging.DEBUG):
            with pytest.raises(GitHubMCPError) as exc2:
                await svc.get_pr_with_diff("octo", "repo", 42)
        assert sentinel not in str(exc2.value)
        assert sentinel not in caplog.text

    def test_webhook_reuses_app_state_code_analyzer(self, test_app, client, webhook_secret, monkeypatch):
        import hashlib
        import hmac
        import json

        from app.routes import webhooks

        shared = MagicMock()
        shared.analyze_pr = AsyncMock(side_effect=RuntimeError("stop-early"))
        test_app.state.code_analyzer = shared
        monkeypatch.setattr(
            webhooks, "CodeAnalyzerService", MagicMock(side_effect=AssertionError("must reuse"))
        )

        body = json.dumps(
            {"action": "opened", "pull_request": {"number": 42, "html_url": PR_URL}}
        ).encode()
        sig = "sha256=" + hmac.new(webhook_secret.encode(), body, hashlib.sha256).hexdigest()
        res = client.post(
            "/webhooks/github",
            content=body,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-Hub-Signature-256": sig,
                "Content-Type": "application/json",
            },
        )
        assert res.status_code == 200
        shared.analyze_pr.assert_awaited_once_with(PR_URL)

