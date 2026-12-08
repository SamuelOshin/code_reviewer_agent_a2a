"""Tests for P2-03: inline PR review comments, CLI runner, webhook opt-in, and Action YAML."""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from github import GithubException
from pydantic import ValidationError

from app.cli import review_pr
from app.core.config import Settings
from app.core.exceptions import GitHubMCPError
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
from app.routes import webhooks
from app.services.code_analyzer import CodeAnalyzerService
from app.services.github_mcp import GitHubMCPService
from app.services.llm_service import LLMService
from app.services.pr_review_poster import (
    MAX_INLINE_COMMENT_CHARS,
    MAX_REVIEW_BODY_CHARS,
    DiffLineIndex,
    build_github_review,
    select_review_event,
)
from app.utils.diff_parser import DiffParser
from tests.test_webhooks import post as post_webhook
from tests.test_webhooks import pr_payload

ROOT = Path(__file__).resolve().parent.parent


def _make_analysis(
    *,
    status: AnalysisStatus = AnalysisStatus.COMPLETE,
    recommendation: ApprovalRecommendation = ApprovalRecommendation.REQUEST_CHANGES,
    risk_level: RiskLevel = RiskLevel.HIGH,
    security_findings: list[SecurityIssue] | None = None,
    performance_findings: list[PerformanceIssue] | None = None,
    best_practice_findings: list[BestPracticeIssue] | None = None,
    incomplete_reasons: list[str] | None = None,
    head_sha: str | None = "deadbeef" * 5,
) -> CodeAnalysisResult:
    return CodeAnalysisResult(
        pr_number=42,
        pr_title="Harden auth and queries",
        author="octo",
        repository="octo/repo",
        head_sha=head_sha,
        executive_summary="Reviewed the PR.",
        risk_level=risk_level,
        security_findings=security_findings or [],
        performance_findings=performance_findings or [],
        best_practice_findings=best_practice_findings or [],
        files_changed=2,
        lines_added=10,
        lines_deleted=2,
        approval_recommendation=recommendation,
        status=status,
        incomplete_reasons=incomplete_reasons or [],
        analysis_duration_seconds=1.2,
    )


class TestDiffLineIndex:
    def test_added_context_out_of_hunk_and_no_newline_marker(self):
        diff = "\n".join(
            [
                "diff --git a/app/auth.py b/app/auth.py",
                "index 111..222 100644",
                "--- a/app/auth.py",
                "+++ b/app/auth.py",
                "@@ -10,4 +10,5 @@ def check():",
                " line10()",
                "-old11()",
                "+new11()",
                "+new12()",
                " line13()",
                "\\ No newline at end of file",
                "@@ -30,2 +31,3 @@ def tail():",
                " line31()",
                "+new32()",
            ]
        )
        file_diffs = DiffParser.parse(diff)
        idx = DiffLineIndex.from_file_diffs(file_diffs)

        # Context & added lines in hunk 1 (new11 -> 11, new12 -> 12, line13 -> 13)
        assert idx.resolve("app/auth.py", 10) == ("app/auth.py", 10, "RIGHT")
        assert idx.resolve("app/auth.py", 11) == ("app/auth.py", 11, "RIGHT")
        assert idx.resolve("app/auth.py", 12) == ("app/auth.py", 12, "RIGHT")
        assert idx.resolve("app/auth.py", 13) == ("app/auth.py", 13, "RIGHT")
        # "\ No newline at end of file" must not shift hunk 2 line numbers
        assert idx.resolve("app/auth.py", 31) == ("app/auth.py", 31, "RIGHT")
        assert idx.resolve("app/auth.py", 32) == ("app/auth.py", 32, "RIGHT")
        # Between hunks / outside hunks / invalid lines
        assert idx.resolve("app/auth.py", 20) is None
        assert idx.resolve("app/auth.py", None) is None
        assert idx.resolve("app/auth.py", 0) is None
        assert idx.resolve("app/auth.py", -5) is None
        assert idx.resolve("app/auth.py", True) is None  # type: ignore[arg-type]

    def test_modified_file_does_not_misanchor_deleted_only_line_to_left(self):
        diff = "\n".join(
            [
                "diff --git a/app/mod.py b/app/mod.py",
                "--- a/app/mod.py",
                "+++ b/app/mod.py",
                "@@ -5,3 +5,2 @@",
                " keep()",
                "-removed_line_6()",
                "-removed_line_7()",
                " keep_after()",
            ]
        )
        idx = DiffLineIndex.from_file_diffs(DiffParser.parse(diff))
        # Line 6 in new file is keep_after() (RIGHT); line 7 is not in RIGHT and must not fall back to LEFT
        assert idx.resolve("app/mod.py", 6) == ("app/mod.py", 6, "RIGHT")
        assert idx.resolve("app/mod.py", 7) is None

    def test_deleted_file_uses_left_and_renamed_file_resolves_both_names(self):
        diff = "\n".join(
            [
                "diff --git a/old_dead.py b/old_dead.py",
                "deleted file mode 100644",
                "--- a/old_dead.py",
                "+++ /dev/null",
                "@@ -1,2 +0,0 @@",
                "-secret = 'abc'",
                "-print(secret)",
                "diff --git a/legacy/name.py b/src/name.py",
                "similarity index 90%",
                "rename from legacy/name.py",
                "rename to src/name.py",
                "--- a/legacy/name.py",
                "+++ b/src/name.py",
                "@@ -1,1 +1,2 @@",
                " x = 1",
                "+y = 2",
            ]
        )
        idx = DiffLineIndex.from_file_diffs(DiffParser.parse(diff))
        assert idx.resolve("old_dead.py", 1) == ("old_dead.py", 1, "LEFT")
        assert idx.resolve("old_dead.py", 9) is None
        assert idx.resolve("src/name.py", 2) == ("src/name.py", 2, "RIGHT")
        assert idx.resolve("legacy/name.py", 2) == ("src/name.py", 2, "RIGHT")
        # Path normalization variants
        assert idx.resolve("b/src/name.py", 2) == ("src/name.py", 2, "RIGHT")
        assert idx.resolve("./src\\name.py", 2) == ("src/name.py", 2, "RIGHT")
        assert idx.resolve("/src/name.py", 2) == ("src/name.py", 2, "RIGHT")
        # Ungrounded / patchless file
        assert idx.resolve("missing.py", 1) is None


class TestReviewBuilderAndEventSelection:
    @pytest.mark.parametrize(
        "status, rec, mode, expected",
        [
            (AnalysisStatus.COMPLETE, ApprovalRecommendation.APPROVE, "comment", "COMMENT"),
            (AnalysisStatus.COMPLETE, ApprovalRecommendation.REJECT, "comment", "COMMENT"),
            (AnalysisStatus.COMPLETE, ApprovalRecommendation.APPROVE, "verdict", "APPROVE"),
            (
                AnalysisStatus.COMPLETE,
                ApprovalRecommendation.APPROVE_WITH_SUGGESTIONS,
                "verdict",
                "APPROVE",
            ),
            (
                AnalysisStatus.COMPLETE,
                ApprovalRecommendation.REQUEST_CHANGES,
                "verdict",
                "REQUEST_CHANGES",
            ),
            (AnalysisStatus.COMPLETE, ApprovalRecommendation.REJECT, "verdict", "REQUEST_CHANGES"),
            # Fail-closed: INCOMPLETE and FAILED never APPROVE even in verdict mode
            (AnalysisStatus.INCOMPLETE, ApprovalRecommendation.INCOMPLETE, "verdict", "COMMENT"),
            (AnalysisStatus.INCOMPLETE, ApprovalRecommendation.APPROVE, "verdict", "COMMENT"),
            (AnalysisStatus.FAILED, ApprovalRecommendation.APPROVE, "verdict", "COMMENT"),
            (
                AnalysisStatus.INCOMPLETE,
                ApprovalRecommendation.REQUEST_CHANGES,
                "verdict",
                "REQUEST_CHANGES",
            ),
        ],
    )
    def test_select_review_event_fail_closed(self, status, rec, mode, expected):
        analysis = _make_analysis(status=status, recommendation=rec)
        assert select_review_event(analysis, mode) == expected

    def test_coalesces_same_line_and_routes_unplaced_to_body(self):
        diff = "\n".join(
            [
                "diff --git a/app/a.py b/app/a.py",
                "--- a/app/a.py",
                "+++ b/app/a.py",
                "@@ -1,2 +1,4 @@",
                " def f():",
                "+    eval(user_input)",
                "+    x = 1",
            ]
        )
        file_diffs = DiffParser.parse(diff)
        analysis = _make_analysis(
            security_findings=[
                SecurityIssue(
                    severity=Severity.CRITICAL,
                    title="Code injection",
                    description="eval on user input",
                    file="app/a.py",
                    line_number=2,
                    recommendation="Remove eval",
                    cwe_id="CWE-95",
                )
            ],
            best_practice_findings=[
                BestPracticeIssue(
                    category="code_quality",
                    severity=Severity.LOW,
                    title="Avoid dynamic eval",
                    description="Prefer safe parser",
                    file="app/a.py",
                    line_number=2,
                    recommendation="Use ast.literal_eval",
                ),
                BestPracticeIssue(
                    category="testing",
                    severity=Severity.MEDIUM,
                    title="Missing test",
                    description="No unit test for f()",
                    file="app/a.py",
                    line_number=None,
                    recommendation="Add pytest case",
                ),
            ],
        )

        prepared = build_github_review(analysis, file_diffs, event_mode="verdict")
        assert prepared.event == "REQUEST_CHANGES"
        assert len(prepared.comments) == 1
        assert prepared.comments[0]["path"] == "app/a.py"
        assert prepared.comments[0]["line"] == 2
        assert prepared.comments[0]["side"] == "RIGHT"
        assert "Code injection" in prepared.comments[0]["body"]
        assert "Avoid dynamic eval" in prepared.comments[0]["body"]
        assert "---" in prepared.comments[0]["body"]
        assert prepared.inline_findings_count == 2
        assert prepared.unplaced_findings_count == 1
        assert "Missing test" in prepared.body
        assert "Code injection" in prepared.fallback_body
        assert "Missing test" in prepared.fallback_body

    @pytest.mark.parametrize("cap", [0, 2, 50])
    def test_non_default_max_inline_comments_invariance(self, cap):
        diff = "\n".join(
            [
                "diff --git a/app/a.py b/app/a.py",
                "--- a/app/a.py",
                "+++ b/app/a.py",
                "@@ -1,1 +1,5 @@",
                " a = 0",
                "+b = 1",
                "+c = 2",
                "+d = 3",
                "+e = 4",
            ]
        )
        file_diffs = DiffParser.parse(diff)
        findings = [
            SecurityIssue(
                severity=Severity.HIGH,
                title=f"Issue {ln}",
                description=f"Desc {ln}",
                file="app/a.py",
                line_number=ln,
                recommendation=f"Fix {ln}",
            )
            for ln in (2, 3, 4, 5)
        ]
        analysis = _make_analysis(security_findings=findings)
        prepared = build_github_review(analysis, file_diffs, max_inline_comments=cap)

        assert len(prepared.comments) == min(cap, 4)
        assert prepared.overflow_findings_count == max(0, 4 - cap)
        if cap == 0:
            assert "disabled (limit: 0)" in prepared.body
            assert "30" not in prepared.body
        elif cap == 2:
            assert "inline cap of 2 thread(s)" in prepared.body
            assert "30" not in prepared.body
        else:
            assert prepared.overflow_findings_count == 0
            assert "Posted 4 finding(s) inline." in prepared.body

    def test_truncates_oversized_inline_comment_and_review_body(self):
        diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,2 @@\n x = 1\n+y = 2\n"
        file_diffs = DiffParser.parse(diff)
        huge = "A" * 20_000
        analysis = _make_analysis(
            security_findings=[
                SecurityIssue(
                    severity=Severity.HIGH,
                    title="Huge finding",
                    description=huge,
                    file="a.py",
                    line_number=2,
                    recommendation=huge,
                ),
                SecurityIssue(
                    severity=Severity.MEDIUM,
                    title="Unplaced huge",
                    description=huge,
                    file="a.py",
                    line_number=999,
                    recommendation=huge,
                ),
            ],
            performance_findings=[
                PerformanceIssue(
                    severity=Severity.LOW,
                    title="Perf",
                    description=huge,
                    file="a.py",
                    line_number=None,
                    impact="HIGH",
                    recommendation=huge,
                )
            ],
        )
        prepared = build_github_review(analysis, file_diffs, max_inline_comments=10)
        assert len(prepared.comments[0]["body"]) <= MAX_INLINE_COMMENT_CHARS
        assert len(prepared.body) <= MAX_REVIEW_BODY_CHARS
        assert len(prepared.fallback_body) <= MAX_REVIEW_BODY_CHARS


class TestGitHubPostPrReview:
    @pytest.fixture
    def service(self):
        svc = GitHubMCPService()
        svc._client = MagicMock()
        return svc

    @pytest.mark.asyncio
    async def test_pins_commit_and_posts_inline_comments(self, service):
        repo = service._client.get_repo.return_value
        pr = repo.get_pull.return_value
        commit = SimpleNamespace(sha="abc123")
        repo.get_commit.return_value = commit
        pr.create_review.return_value = SimpleNamespace(id=99)

        comments = [{"path": "a.py", "line": 2, "side": "RIGHT", "body": "fix"}]
        res = await service.post_pr_review(
            "octo",
            "repo",
            42,
            body="summary",
            event="REQUEST_CHANGES",
            comments=comments,
            commit_sha="abc123",
            fallback_body="fallback",
        )

        assert res == {
            "id": 99,
            "event": "REQUEST_CHANGES",
            "inline_comments_posted": 1,
            "fallback_used": False,
        }
        pr.create_review.assert_called_once_with(
            body="summary",
            event="REQUEST_CHANGES",
            comments=comments,
            commit=commit,
        )

    @pytest.mark.asyncio
    async def test_downgrades_verdict_to_comment_on_403_preserving_inline(self, service):
        repo = service._client.get_repo.return_value
        pr = repo.get_pull.return_value
        repo.get_commit.side_effect = GithubException(404, {"message": "Not Found"}, None)
        pr.create_review.side_effect = [
            GithubException(403, {"message": "Resource not accessible"}, None),
            SimpleNamespace(id=101),
        ]

        comments = [{"path": "a.py", "line": 2, "side": "RIGHT", "body": "fix"}]
        res = await service.post_pr_review(
            "octo",
            "repo",
            42,
            body="summary",
            event="APPROVE",
            comments=comments,
            commit_sha="missing",
            fallback_body="fallback",
        )

        assert res["event"] == "COMMENT"
        assert res["inline_comments_posted"] == 1
        assert res["fallback_used"] is False
        assert pr.create_review.call_count == 2

    @pytest.mark.asyncio
    async def test_422_on_inline_comments_falls_back_to_body_only(self, service):
        repo = service._client.get_repo.return_value
        pr = repo.get_pull.return_value
        pr.create_review.side_effect = [
            GithubException(422, {"message": "Unprocessable Entity"}, None),
            SimpleNamespace(id=102),
        ]

        comments = [{"path": "a.py", "line": 99, "side": "RIGHT", "body": "bad line"}]
        res = await service.post_pr_review(
            "octo",
            "repo",
            42,
            body="summary",
            event="COMMENT",
            comments=comments,
            fallback_body="all findings fallback",
        )

        assert res == {
            "id": 102,
            "event": "COMMENT",
            "inline_comments_posted": 0,
            "fallback_used": True,
        }
        assert pr.create_review.call_args_list[1].kwargs["body"] == "all findings fallback"
        assert pr.create_review.call_args_list[1].kwargs["comments"] == []

    @pytest.mark.asyncio
    async def test_sentinel_error_body_never_reaches_logs_or_exception(self, service, caplog):
        sentinel = "TOP_SECRET_GITHUB_BODY_SENTINEL_XYZ"
        pr = service._client.get_repo.return_value.get_pull.return_value
        pr.create_review.side_effect = GithubException(500, {"message": sentinel}, None)

        with caplog.at_level(logging.DEBUG):
            with pytest.raises(GitHubMCPError) as exc_info:
                await service.post_pr_review("octo", "repo", 42, body="summary", event="COMMENT")

        assert sentinel not in str(exc_info.value)
        assert sentinel not in caplog.text


class TestWebhookAndConfig:
    def test_config_rejects_invalid_event_mode(self):
        with pytest.raises(ValidationError):
            Settings(
                _env_file=None,
                GITHUB_TOKEN="x",
                GITHUB_WEBHOOK_SECRET="w" * 32,
                API_KEY="k" * 32,
                GITHUB_REVIEW_EVENT_MODE="merge",
            )

    def test_webhook_inline_comments_opt_in(self, client, webhook_secret, monkeypatch):
        monkeypatch.setenv("SKIP_GITHUB_CONNECTION_TEST", "true")
        gh_client = MagicMock()
        gh_client.get_repo.return_value.get_pull.return_value.create_review.return_value = (
            SimpleNamespace(id=55)
        )
        monkeypatch.setattr("app.services.github_mcp.Github", MagicMock(return_value=gh_client))

        diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,2 @@\n x = 1\n+eval(y)\n"
        file_diffs = DiffParser.parse(diff)
        analysis = _make_analysis(
            security_findings=[
                SecurityIssue(
                    severity=Severity.CRITICAL,
                    title="Eval",
                    description="Unsafe eval",
                    file="a.py",
                    line_number=2,
                    recommendation="Avoid eval",
                )
            ]
        )
        analyzer = MagicMock()
        analyzer.analyze_pr_with_diffs = AsyncMock(return_value=(analysis, file_diffs))
        monkeypatch.setattr(webhooks, "CodeAnalyzerService", MagicMock(return_value=analyzer))
        monkeypatch.setattr(webhooks.settings, "GITHUB_WEBHOOK_INLINE_COMMENTS", True)
        monkeypatch.setattr(webhooks.settings, "GITHUB_REVIEW_EVENT_MODE", "verdict")

        res = post_webhook(client, webhook_secret, "pull_request", pr_payload("opened"))
        assert res.status_code == 200
        create_review = gh_client.get_repo.return_value.get_pull.return_value.create_review
        create_review.assert_called_once()
        assert create_review.call_args.kwargs["event"] == "REQUEST_CHANGES"
        assert len(create_review.call_args.kwargs["comments"]) == 1


class TestReviewPrCli:
    def test_resolve_pr_url_sources(self, tmp_path):
        assert (
            review_pr.resolve_pr_url(pr_url="https://github.com/octo/repo/pull/7/files")
            == "https://github.com/octo/repo/pull/7"
        )
        assert (
            review_pr.resolve_pr_url(repo="octo/repo", pr_number=9)
            == "https://github.com/octo/repo/pull/9"
        )
        event_file = tmp_path / "event.json"
        event_file.write_text(
            json.dumps({"pull_request": {"html_url": "https://github.com/octo/repo/pull/15"}}),
            encoding="utf-8",
        )
        assert (
            review_pr.resolve_pr_url(github_event_path=str(event_file))
            == "https://github.com/octo/repo/pull/15"
        )

    def test_cli_dry_run_summary_json_and_fail_on(self, tmp_path, monkeypatch):
        diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,2 @@\n x = 1\n+eval(y)\n"
        analysis = _make_analysis(
            status=AnalysisStatus.COMPLETE,
            recommendation=ApprovalRecommendation.REQUEST_CHANGES,
            security_findings=[
                SecurityIssue(
                    severity=Severity.HIGH,
                    title="Eval",
                    description="Unsafe eval",
                    file="a.py",
                    line_number=2,
                    recommendation="Remove eval",
                )
            ],
        )
        fake_analyzer = MagicMock()
        fake_analyzer.analyze_pr_with_diffs = AsyncMock(
            return_value=(analysis, DiffParser.parse(diff))
        )
        monkeypatch.setattr(review_pr, "build_client", MagicMock(return_value=MagicMock()))
        monkeypatch.setattr(review_pr, "CodeAnalyzerService", MagicMock(return_value=fake_analyzer))

        summary_file = tmp_path / "step_summary.md"
        json_out = tmp_path / "out.json"
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

        code = review_pr.main(
            [
                "--pr-url",
                "https://github.com/octo/repo/pull/42",
                "--dry-run",
                "--fail-on",
                "request_changes",
                "--json-out",
                str(json_out),
            ]
        )
        assert code == 1
        data = json.loads(json_out.read_text(encoding="utf-8"))
        assert data["inline_findings"] == 1
        assert data["review"]["posted"] is False
        assert "PRRover Code Review" in summary_file.read_text(encoding="utf-8")

    def test_cli_invalid_inputs_exit_2(self):
        code = review_pr.main(["--pr-url", "https://gitlab.com/octo/repo/pull/1", "--dry-run"])
        assert code == 2
        code2 = review_pr.main(
            [
                "--pr-url",
                "https://github.com/octo/repo/pull/1",
                "--max-inline-comments",
                "101",
                "--dry-run",
            ]
        )
        assert code2 == 2


class TestActionAndWorkflowSecurity:
    def test_no_direct_github_expression_interpolation_in_run_blocks(self):
        for rel in ("action.yml", ".github/workflows/pr-review.yml"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            in_run = False
            run_indent = 0
            for line in text.splitlines():
                stripped = line.lstrip()
                indent = len(line) - len(stripped)
                if stripped.startswith("run:"):
                    in_run = True
                    run_indent = indent
                    assert "${{ inputs." not in stripped
                    assert "${{ github.event." not in stripped
                    continue
                if in_run:
                    if stripped and indent <= run_indent:
                        in_run = False
                    else:
                        assert "${{ inputs." not in line
                        assert "${{ github.event." not in line


class TestColdReviewRegressions:
    def test_extract_files_and_diff_preserves_added_removed_renamed_for_diff_line_index(self):
        raw_files = [
            SimpleNamespace(
                filename="added.py",
                status="added",
                additions=1,
                deletions=0,
                changes=1,
                patch="@@ -0,0 +1,1 @@\n+x = 1",
            ),
            SimpleNamespace(
                filename="removed.py",
                status="removed",
                additions=0,
                deletions=1,
                changes=1,
                patch="@@ -1,1 +0,0 @@\n-secret = 'x'",
            ),
            SimpleNamespace(
                filename="new_name.py",
                previous_filename="old_name.py",
                status="renamed",
                additions=1,
                deletions=0,
                changes=1,
                patch="@@ -1,1 +1,2 @@\n keep = 1\n+added = 2",
            ),
        ]
        _, diff_text = GitHubMCPService._extract_files_and_diff(raw_files)
        file_diffs = DiffParser.parse(diff_text)
        by_name = {d.filename: d for d in file_diffs}

        assert by_name["added.py"].status == "added"
        assert by_name["removed.py"].status == "deleted"
        assert by_name["new_name.py"].status == "renamed"
        assert by_name["new_name.py"].old_filename == "old_name.py"

        idx = DiffLineIndex.from_file_diffs(file_diffs)
        assert idx.resolve("added.py", 1) == ("added.py", 1, "RIGHT")
        assert idx.resolve("removed.py", 1) == ("removed.py", 1, "LEFT")
        assert idx.resolve("old_name.py", 2) == ("new_name.py", 2, "RIGHT")

    @pytest.mark.asyncio
    async def test_post_pr_review_preserves_verdict_when_inline_422_triggers_fallback(self):
        svc = GitHubMCPService()
        svc._client = MagicMock()
        pr = svc._client.get_repo.return_value.get_pull.return_value
        pr.create_review.side_effect = [
            GithubException(422, {"message": "bad line"}, None),  # REQUEST_CHANGES + inline
            GithubException(422, {"message": "bad line"}, None),  # COMMENT + inline
            SimpleNamespace(id=201),  # REQUEST_CHANGES + body-only
        ]
        res = await svc.post_pr_review(
            "octo",
            "repo",
            42,
            body="summary",
            event="REQUEST_CHANGES",
            comments=[{"path": "a.py", "line": 99, "side": "RIGHT", "body": "x"}],
            fallback_body="all findings",
        )
        assert res == {
            "id": 201,
            "event": "REQUEST_CHANGES",
            "inline_comments_posted": 0,
            "fallback_used": True,
        }

    @pytest.mark.asyncio
    async def test_post_pr_review_double_fault_downgrades_to_comment_body_only(self):
        svc = GitHubMCPService()
        svc._client = MagicMock()
        pr = svc._client.get_repo.return_value.get_pull.return_value
        pr.create_review.side_effect = [
            GithubException(422, {"message": "bad line"}, None),  # REQUEST_CHANGES + inline
            GithubException(422, {"message": "bad line"}, None),  # COMMENT + inline
            GithubException(403, {"message": "forbidden verdict"}, None),  # REQUEST_CHANGES + []
            SimpleNamespace(id=202),  # COMMENT + []
        ]
        res = await svc.post_pr_review(
            "octo",
            "repo",
            42,
            body="summary",
            event="REQUEST_CHANGES",
            comments=[{"path": "a.py", "line": 99, "side": "RIGHT", "body": "x"}],
            fallback_body="all findings",
        )
        assert res == {
            "id": 202,
            "event": "COMMENT",
            "inline_comments_posted": 0,
            "fallback_used": True,
        }

    @pytest.mark.asyncio
    async def test_post_pr_review_retries_without_commit_on_stale_sha_422_with_empty_comments(self):
        svc = GitHubMCPService()
        svc._client = MagicMock()
        repo = svc._client.get_repo.return_value
        repo.get_commit.return_value = SimpleNamespace(sha="stale")
        pr = repo.get_pull.return_value
        pr.create_review.side_effect = [
            GithubException(422, {"message": "stale commit"}, None),
            SimpleNamespace(id=203),
        ]
        res = await svc.post_pr_review(
            "octo",
            "repo",
            42,
            body="summary",
            event="COMMENT",
            comments=[],
            commit_sha="stale",
        )
        assert res == {
            "id": 203,
            "event": "COMMENT",
            "inline_comments_posted": 0,
            "fallback_used": False,
        }
        assert "commit" not in pr.create_review.call_args_list[1].kwargs

    def test_cli_subprocess_help_and_missing_token_without_traceback(self, tmp_path):
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET", "API_KEY"}
        }
        clean_env["API_KEY"] = ""
        clean_env["PYTHONPATH"] = str(ROOT)

        help_proc = subprocess.run(
            [sys.executable, "-m", "app.cli.review_pr", "--help"],
            cwd=tmp_path,
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert help_proc.returncode == 0
        assert "Review a GitHub Pull Request" in help_proc.stdout

        no_tok_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "app.cli.review_pr",
                "--pr-url",
                "https://github.com/octo/repo/pull/1",
                "--dry-run",
            ],
            cwd=tmp_path,
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert no_tok_proc.returncode == 2
        assert "Traceback" not in no_tok_proc.stderr
        assert "Configuration error" in no_tok_proc.stderr

    def test_resolve_pr_url_rejects_non_ascii_digits_huge_numbers_and_newlines(self, tmp_path):
        with pytest.raises(ValueError):
            review_pr.resolve_pr_url(pr_url="https://github.com/octo\nFORGED/repo/pull/1")
        with pytest.raises(ValueError):
            review_pr.resolve_pr_url(repo="octo/repo", pr_number=10_000_000_000)

        event_file = tmp_path / "event.json"
        event_file.write_text(
            json.dumps({"repository": {"full_name": "octo/repo"}, "inputs": {"pr_number": "٣"}}),
            encoding="utf-8",
        )
        with pytest.raises(ValueError):
            review_pr.resolve_pr_url(github_event_path=str(event_file))

    @pytest.mark.asyncio
    async def test_cli_model_override_propagates_to_code_analysis_result(self, tmp_path, monkeypatch):
        from evals.fake import EmptyClient

        fake_client = EmptyClient()
        eff = review_pr.build_effective_settings(
            Settings(
                _env_file=None,
                GITHUB_TOKEN="x",
                GITHUB_WEBHOOK_SECRET="w" * 32,
                API_KEY="k" * 32,
                LLM_MODEL="google:gemini-3.5-flash-lite",
            ),
            model="openai:gpt-4o-mini",
        )
        svc = LLMService(client=fake_client, default_model=eff.LLM_MODEL)
        analyzer = CodeAnalyzerService(llm_service=svc)

        async def _fake_fetch(_pr_url):
            from datetime import UTC, datetime

            from app.models.github import GitHubUser, PullRequest, PullRequestFile

            now = datetime(2026, 1, 1, tzinfo=UTC)
            pr = PullRequest(
                id=1,
                number=1,
                state="open",
                title="t",
                body="",
                user=GitHubUser(login="octo", id=1),
                created_at=now,
                updated_at=now,
                html_url="https://github.com/octo/repo/pull/1",
                head={"ref": "f", "sha": "abc"},
                base={"ref": "main", "sha": "def"},
                additions=1,
                deletions=0,
                changed_files=1,
            )
            files = [PullRequestFile(filename="a.py", status="modified", additions=1, deletions=0, changes=1, patch="@@ -1 +1 @@\n+x = 1")]
            return pr, "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n+x = 1", files

        monkeypatch.setattr(analyzer, "_fetch_pr_data", _fake_fetch)
        result, _ = await analyzer.analyze_pr_with_diffs("https://github.com/octo/repo/pull/1")
        assert result.llm_model == "openai:gpt-4o-mini"
        assert result.llm_provider == "openai"
