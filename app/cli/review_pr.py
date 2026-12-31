"""CLI runner to review a GitHub Pull Request and post inline review comments (P2-03)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.core.config import Settings
    from app.models.analysis import CodeAnalysisResult

# Unused server-only secrets required at import time by app.core.config.Settings.
# Leave GITHUB_TOKEN untouched so missing/empty token is still caught cleanly.
_UNUSED_SERVER_SETTINGS = {
    "GITHUB_WEBHOOK_SECRET": "unused-by-cli-webhook-secret-0123456789",
    "API_KEY": "unused-by-cli-api-key-0123456789abcdef",
}
_PLACEHOLDER_SECRETS = {
    "GITHUB_WEBHOOK_SECRET": "your_random_webhook_secret_here",
    "API_KEY": "replace_with_a_long_random_api_key_0123456789",
}
_MIN_SERVER_SECRET_LEN = 32
_MAX_PR_NUMBER = 9_999_999_999

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_PR_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)/pull/([0-9]{1,10})(?=\Z|[/?#])"
)

# Overridable hooks for unit tests; resolved lazily at runtime when None.
build_client: Any = None
CodeAnalyzerService: Any = None
GitHubMCPService: Any = None


def _ensure_cli_server_env() -> None:
    """Populate server-only env vars when unset, too short, or placeholder."""
    for name, fallback in _UNUSED_SERVER_SETTINGS.items():
        current = os.environ.get(name, "")
        stripped = current.strip()
        if (
            not stripped
            or len(stripped) < _MIN_SERVER_SECRET_LEN
            or stripped == _PLACEHOLDER_SECRETS[name]
        ):
            os.environ[name] = fallback


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m app.cli.review_pr",
        description="Review a GitHub Pull Request and post inline review comments.",
    )
    parser.add_argument("--pr-url", help="Full GitHub PR URL (https://github.com/owner/repo/pull/N)")
    parser.add_argument(
        "--repo", help="Repository in owner/repo format (defaults to GITHUB_REPOSITORY)"
    )
    parser.add_argument("--pr-number", type=int, help="Pull request number")
    parser.add_argument(
        "--github-event-path",
        help="Path to GitHub Actions event JSON (defaults to GITHUB_EVENT_PATH)",
    )
    parser.add_argument(
        "--event-mode",
        choices=("comment", "verdict"),
        default=None,
        help="GitHub review event mode (default: GITHUB_REVIEW_EVENT_MODE)",
    )
    parser.add_argument(
        "--max-inline-comments",
        type=int,
        default=None,
        help="Maximum inline review threads to post (0-100)",
    )
    parser.add_argument("--model", help="Override LLM_MODEL (<provider>:<model-id>) for all roles")
    parser.add_argument(
        "--role-model",
        action="append",
        default=[],
        metavar="ROLE=MODEL",
        help="Override model for one role (<role>=<provider>:<model-id>, repeatable)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "request_changes", "reject", "incomplete"),
        default="none",
        help="Exit with code 1 when the review meets or exceeds this severity",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run analysis and build the review without posting to GitHub",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        help="Write a JSON summary of the review and posted metadata to this path",
    )
    return parser.parse_args(argv)


def _validate_pr_url(pr_url: str) -> str:
    cleaned = pr_url.strip()
    match = _PR_URL_RE.match(cleaned)
    if not match:
        raise ValueError(f"Invalid GitHub PR URL: {pr_url!r}")
    owner, repo, number_str = match.groups()
    pr_num = int(number_str)
    if pr_num <= 0 or pr_num > _MAX_PR_NUMBER:
        raise ValueError(f"Invalid GitHub PR URL: {pr_url!r}")
    return f"https://github.com/{owner}/{repo}/pull/{pr_num}"


def _parse_pr_number(raw: Any) -> int | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if 1 <= raw <= _MAX_PR_NUMBER else None
    if isinstance(raw, str):
        text = raw.strip()
        if text.isascii() and text.isdigit() and len(text) <= 10:
            val = int(text)
            return val if 1 <= val <= _MAX_PR_NUMBER else None
    return None


def resolve_pr_url(
    *,
    pr_url: str | None = None,
    repo: str | None = None,
    pr_number: int | None = None,
    github_event_path: str | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Resolve a canonical GitHub PR URL from CLI flags or GitHub Actions env."""
    environ = env if env is not None else os.environ

    if pr_url and pr_url.strip():
        return _validate_pr_url(pr_url)

    effective_repo = (repo or environ.get("GITHUB_REPOSITORY") or "").strip()
    if pr_number is not None:
        parsed_num = _parse_pr_number(pr_number)
        if parsed_num is None:
            raise ValueError(
                f"--pr-number must be an integer between 1 and {_MAX_PR_NUMBER}, got {pr_number!r}"
            )
        if not effective_repo or not _REPO_SLUG_RE.fullmatch(effective_repo):
            raise ValueError(
                "A valid --repo (owner/repo) or GITHUB_REPOSITORY is required with --pr-number"
            )
        return f"https://github.com/{effective_repo}/pull/{parsed_num}"

    event_file = (github_event_path or environ.get("GITHUB_EVENT_PATH") or "").strip()
    if event_file:
        try:
            payload = json.loads(Path(event_file).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"Failed to read GitHub event payload: {type(exc).__name__}"
            ) from None
        if not isinstance(payload, dict):
            raise ValueError("GitHub event payload must be a JSON object")

        pr_obj = payload.get("pull_request")
        if isinstance(pr_obj, dict):
            html_url = pr_obj.get("html_url")
            if isinstance(html_url, str) and html_url.strip():
                return _validate_pr_url(html_url)
            raw_number = pr_obj.get("number")
        else:
            inputs_obj = payload.get("inputs")
            raw_number = inputs_obj.get("pr_number") if isinstance(inputs_obj, dict) else None

        repo_obj = payload.get("repository")
        repo_name = (
            repo_obj.get("full_name")
            if isinstance(repo_obj, dict) and isinstance(repo_obj.get("full_name"), str)
            else effective_repo
        )
        parsed_event_num = _parse_pr_number(raw_number)
        if (
            parsed_event_num is not None
            and isinstance(repo_name, str)
            and _REPO_SLUG_RE.fullmatch(repo_name.strip())
        ):
            return f"https://github.com/{repo_name.strip()}/pull/{parsed_event_num}"

    raise ValueError(
        "Could not determine target PR. Provide --pr-url, --repo + --pr-number, "
        "or a valid GITHUB_EVENT_PATH."
    )


def build_effective_settings(
    base_settings: Settings,
    *,
    model: str | None = None,
    role_models: list[str] | None = None,
) -> Settings:
    """Apply CLI `--model` and `--role-model` overrides to a settings copy."""
    from app.llm import Role

    update: dict[str, Any] = {}
    if model is not None:
        if not model.strip():
            raise ValueError("--model must not be empty")
        update = {f"LLM_MODEL_{role.name}": "" for role in Role}
        update.update(LLM_MODEL=model.strip(), LLM_FALLBACK_MODELS="")

    roles = {role.value: role for role in Role}
    for item in role_models or []:
        name, sep, value = item.partition("=")
        if not sep or name not in roles or not value.strip():
            raise ValueError(
                f"--role-model takes <role>=<provider>:<model-id> with role in "
                f"{', '.join(roles)}; got {item!r}"
            )
        update[f"LLM_MODEL_{roles[name].name}"] = value.strip()

    return base_settings.model_copy(update=update)


def should_fail(result: CodeAnalysisResult, fail_on: str) -> bool:
    """Evaluate `--fail-on` policy against the finished analysis result."""
    from app.models.analysis import AnalysisStatus, ApprovalRecommendation

    if fail_on == "none":
        return False
    if fail_on == "incomplete":
        return result.status != AnalysisStatus.COMPLETE
    if fail_on == "reject":
        return result.approval_recommendation in (
            ApprovalRecommendation.REJECT,
            ApprovalRecommendation.INCOMPLETE,
        )
    if fail_on == "request_changes":
        return result.approval_recommendation in (
            ApprovalRecommendation.REQUEST_CHANGES,
            ApprovalRecommendation.REJECT,
            ApprovalRecommendation.INCOMPLETE,
        )
    raise ValueError(f"Unsupported fail_on mode: {fail_on!r}")


def _append_step_summary(summary_path: str, body: str) -> None:
    with Path(summary_path).open("a", encoding="utf-8") as fh:
        fh.write(body)
        fh.write("\n")


def _write_json_out(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


async def run_review_cli(args: argparse.Namespace) -> int:
    """Execute PR analysis, build inline review, and optionally post to GitHub."""
    _ensure_cli_server_env()

    from pydantic import ValidationError

    try:
        from app.core.config import settings
    except ValidationError:
        print(
            "Configuration error: GITHUB_TOKEN must be set (or settings are invalid).",
            file=sys.stderr,
        )
        return 2

    from app.core.exceptions import (
        AnalysisError,
        ConfigurationError,
        GitHubMCPError,
        LLMError,
    )
    from app.core.tracing import configure_tracing
    from app.llm import LLMConfigurationError
    from app.llm import build_client as default_build_client
    from app.services.code_analyzer import CodeAnalyzerService as DefaultCodeAnalyzerService
    from app.services.github_mcp import GitHubMCPService as DefaultGitHubMCPService
    from app.services.llm_service import LLMService
    from app.services.pr_review_poster import PreparedGitHubReview, build_github_review

    if not settings.GITHUB_TOKEN.strip() and not args.dry_run:
        print("Configuration error: GITHUB_TOKEN must be set.", file=sys.stderr)
        return 2

    max_inline = (
        args.max_inline_comments
        if args.max_inline_comments is not None
        else settings.GITHUB_REVIEW_MAX_INLINE_COMMENTS
    )
    if max_inline < 0 or max_inline > 100:
        print("--max-inline-comments must be between 0 and 100.", file=sys.stderr)
        return 2

    event_mode = args.event_mode or settings.GITHUB_REVIEW_EVENT_MODE

    client_factory = build_client if build_client is not None else default_build_client
    analyzer_cls = (
        CodeAnalyzerService if CodeAnalyzerService is not None else DefaultCodeAnalyzerService
    )
    github_cls = GitHubMCPService if GitHubMCPService is not None else DefaultGitHubMCPService

    try:
        pr_url = resolve_pr_url(
            pr_url=args.pr_url,
            repo=args.repo,
            pr_number=args.pr_number,
            github_event_path=args.github_event_path,
        )
        effective_settings = build_effective_settings(
            settings, model=args.model, role_models=args.role_model
        )
        client = client_factory(effective_settings)
        tracer = configure_tracing(effective_settings)
    except (ValueError, LLMConfigurationError, ConfigurationError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    analyzer = analyzer_cls(
        llm_service=LLMService(client=client, default_model=effective_settings.LLM_MODEL)
    )

    try:
        analysis_result, parsed_diffs = await analyzer.analyze_pr_with_diffs(pr_url)
        prepared: PreparedGitHubReview = build_github_review(
            analysis_result,
            parsed_diffs,
            event_mode=event_mode,
            max_inline_comments=max_inline,
        )

        post_result: dict[str, Any] = {
            "posted": False,
            "event": prepared.event,
            "inline_comments_posted": 0,
            "fallback_used": False,
        }
        if not args.dry_run:
            async with github_cls() as github:
                owner, repo, pr_num = github.parse_pr_url(pr_url)
                posted = await github.post_pr_review(
                    owner,
                    repo,
                    pr_num,
                    body=prepared.body,
                    event=prepared.event,
                    comments=prepared.comments,
                    commit_sha=analysis_result.head_sha,
                    fallback_body=prepared.fallback_body,
                )
                post_result = {"posted": True, **posted}
    except (GitHubMCPError, LLMError, AnalysisError) as exc:
        print(f"Review failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        if tracer:
            await asyncio.to_thread(tracer.flush)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_path:
        try:
            await asyncio.to_thread(_append_step_summary, summary_path, prepared.body)
        except OSError as exc:
            print(
                f"Warning: could not write GITHUB_STEP_SUMMARY: {type(exc).__name__}",
                file=sys.stderr,
            )

    output_payload = {
        "pr_url": pr_url,
        "pr_number": analysis_result.pr_number,
        "repository": analysis_result.repository,
        "head_sha": analysis_result.head_sha,
        "status": analysis_result.status.value,
        "risk_level": analysis_result.risk_level.value,
        "approval_recommendation": analysis_result.approval_recommendation.value,
        "inline_findings": prepared.inline_findings_count,
        "unplaced_findings": prepared.unplaced_findings_count,
        "overflow_findings": prepared.overflow_findings_count,
        "review": post_result,
    }
    if args.json_out is not None:
        await asyncio.to_thread(_write_json_out, args.json_out, output_payload)

    print(
        f"PR #{analysis_result.pr_number} ({analysis_result.repository}): "
        f"status={analysis_result.status.value}, risk={analysis_result.risk_level.value}, "
        f"recommendation={analysis_result.approval_recommendation.value}, "
        f"inline_threads={len(prepared.comments)}, posted={post_result['posted']}"
    )
    return 1 if should_fail(analysis_result, args.fail_on) else 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    return asyncio.run(run_review_cli(args))


if __name__ == "__main__":
    raise SystemExit(main())
