"""Diff line anchoring and GitHub Pull Request review builder (P2-03)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from app.models.analysis import (
    AnalysisStatus,
    ApprovalRecommendation,
    CodeAnalysisResult,
    Severity,
)
from app.services.code_analyzer import SEVERITY_RANK, CodeAnalyzerService
from app.utils.diff_parser import FileDiff
from app.utils.formatters import SummaryFormatter
from app.utils.markdown import format_cwe_reference, sanitize_markdown

MAX_INLINE_COMMENT_CHARS = 12_000
MAX_REVIEW_BODY_CHARS = 60_000
_BODY_TRUNCATION_NOTE = "\n\n...[review body truncated to fit GitHub's size limit]"
_COMMENT_TRUNCATION_NOTE = "\n\n...[comment truncated to fit GitHub's size limit]"

_CATEGORY_ORDER = {
    "Security": 0,
    "Performance": 1,
    "Best Practice": 2,
}


@dataclass(frozen=True)
class _FileLineMap:
    """Valid diff-hunk line numbers for a single file."""

    canonical_path: str
    status: str
    right_lines: frozenset[int]
    left_lines: frozenset[int]


class DiffLineIndex:
    """Maps normalized PR file paths and line numbers to GitHub review anchors."""

    def __init__(self, entries: dict[str, _FileLineMap]) -> None:
        self._entries = entries
        self._known_files = set(entries.keys())

    @classmethod
    def from_file_diffs(cls, file_diffs: Sequence[FileDiff]) -> DiffLineIndex:
        """Build a diff line index from parsed `FileDiff` objects."""
        entries: dict[str, _FileLineMap] = {}
        for file_diff in file_diffs:
            canonical = CodeAnalyzerService._normalize_path(file_diff.filename)
            right_lines: set[int] = set()
            left_lines: set[int] = set()

            for hunk in file_diff.hunks:
                old_ln = hunk.old_start
                new_ln = hunk.new_start
                for line in hunk.lines:
                    if line.startswith("+"):
                        right_lines.add(new_ln)
                        new_ln += 1
                    elif line.startswith("-"):
                        left_lines.add(old_ln)
                        old_ln += 1
                    elif line.startswith("\\"):
                        # "\ No newline at end of file" does not advance either line counter.
                        continue
                    else:
                        if file_diff.status != "deleted":
                            right_lines.add(new_ln)
                        if file_diff.status != "added":
                            left_lines.add(old_ln)
                        old_ln += 1
                        new_ln += 1

            line_map = _FileLineMap(
                canonical_path=canonical,
                status=file_diff.status,
                right_lines=frozenset(right_lines),
                left_lines=frozenset(left_lines),
            )
            entries[canonical] = line_map
            if file_diff.old_filename:
                old_norm = CodeAnalyzerService._normalize_path(file_diff.old_filename)
                if old_norm and old_norm not in entries:
                    entries[old_norm] = line_map

        return cls(entries)

    def resolve(self, file_path: str, line_number: int | None) -> tuple[str, int, str] | None:
        """Resolve `(file_path, line_number)` to `(canonical_path, line, side)` or `None`."""
        if line_number is None or isinstance(line_number, bool) or line_number <= 0:
            return None
        if not file_path or not self._entries:
            return None

        normalized = CodeAnalyzerService._normalize_path(file_path, self._known_files)
        line_map = self._entries.get(normalized)
        if line_map is None:
            return None

        if line_map.status == "deleted":
            if line_number in line_map.left_lines:
                return (line_map.canonical_path, line_number, "LEFT")
            return None

        if line_number in line_map.right_lines:
            return (line_map.canonical_path, line_number, "RIGHT")
        return None


def select_review_event(analysis: CodeAnalysisResult, event_mode: str = "comment") -> str:
    """Choose a GitHub PR review event (`COMMENT`, `APPROVE`, or `REQUEST_CHANGES`)."""
    mode = event_mode.strip().lower()
    if mode not in {"comment", "verdict"}:
        raise ValueError(f"Unsupported event_mode: {event_mode!r}")

    if mode == "comment":
        return "COMMENT"

    # Fail closed (P1-06): incomplete or failed reviews never approve.
    if analysis.status != AnalysisStatus.COMPLETE:
        if analysis.approval_recommendation in (
            ApprovalRecommendation.REQUEST_CHANGES,
            ApprovalRecommendation.REJECT,
        ):
            return "REQUEST_CHANGES"
        return "COMMENT"

    if analysis.approval_recommendation in (
        ApprovalRecommendation.APPROVE,
        ApprovalRecommendation.APPROVE_WITH_SUGGESTIONS,
    ):
        return "APPROVE"
    if analysis.approval_recommendation in (
        ApprovalRecommendation.REQUEST_CHANGES,
        ApprovalRecommendation.REJECT,
    ):
        return "REQUEST_CHANGES"
    return "COMMENT"


@dataclass(frozen=True)
class _UnifiedFinding:
    category: str
    severity: Severity
    title: str
    description: str
    file: str
    line_number: int | None
    recommendation: str
    cwe_id: str | None = None
    estimated_impact: str | None = None


@dataclass(frozen=True)
class PreparedGitHubReview:
    """Prepared GitHub PR review payload ready for `post_pr_review`."""

    body: str
    fallback_body: str
    event: str
    comments: list[dict[str, Any]]
    inline_findings_count: int
    unplaced_findings_count: int
    overflow_findings_count: int


def _truncate_text(text: str, max_chars: int, note: str) -> str:
    if len(text) <= max_chars:
        return text
    cutoff = max(0, max_chars - len(note))
    return text[:cutoff] + note


def _collect_findings(analysis: CodeAnalysisResult) -> list[_UnifiedFinding]:
    items: list[_UnifiedFinding] = []
    for sec in analysis.security_findings:
        items.append(
            _UnifiedFinding(
                category="Security",
                severity=sec.severity,
                title=sec.title,
                description=sec.description,
                file=sec.file,
                line_number=sec.line_number,
                recommendation=sec.recommendation,
                cwe_id=sec.cwe_id,
            )
        )
    for perf in analysis.performance_findings:
        items.append(
            _UnifiedFinding(
                category="Performance",
                severity=perf.severity,
                title=perf.title,
                description=perf.description,
                file=perf.file,
                line_number=perf.line_number,
                recommendation=perf.recommendation,
                estimated_impact=perf.estimated_impact,
            )
        )
    for bp in analysis.best_practice_findings:
        items.append(
            _UnifiedFinding(
                category="Best Practice",
                severity=bp.severity,
                title=bp.title,
                description=bp.description,
                file=bp.file,
                line_number=bp.line_number,
                recommendation=bp.recommendation,
            )
        )

    items.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(item.severity, 0),
            _CATEGORY_ORDER.get(item.category, 99),
            CodeAnalyzerService._normalize_path(item.file),
            item.line_number or 0,
            item.title,
        )
    )
    return items


def _format_inline_finding(finding: _UnifiedFinding) -> str:
    emoji = SummaryFormatter.SEVERITY_EMOJI.get(finding.severity, "•")
    title = sanitize_markdown(finding.title, single_line=True)
    description = sanitize_markdown(finding.description)
    recommendation = sanitize_markdown(finding.recommendation)
    lines = [
        f"{emoji} **{finding.severity.value.upper()} · {finding.category}: {title}**",
        "",
        description,
    ]
    if finding.estimated_impact:
        lines.append(f"- Impact: {sanitize_markdown(finding.estimated_impact, single_line=True)}")
    if finding.cwe_id:
        lines.append(f"- Reference: {format_cwe_reference(finding.cwe_id)}")
    lines.append(f"- Recommendation: {recommendation}")
    return "\n".join(lines)


def _format_body_finding(finding: _UnifiedFinding) -> str:
    emoji = SummaryFormatter.SEVERITY_EMOJI.get(finding.severity, "•")
    safe_file = sanitize_markdown(finding.file, single_line=True).replace("`", "'")
    loc = f"{safe_file}:{finding.line_number}" if finding.line_number else safe_file
    title = sanitize_markdown(finding.title, single_line=True)
    description = sanitize_markdown(finding.description)
    recommendation = sanitize_markdown(finding.recommendation)
    lines = [
        f"- {emoji} **[{finding.severity.value.upper()}] {finding.category}: {title}** (`{loc}`)",
        f"  - {description}",
        f"  - Recommendation: {recommendation}",
    ]
    return "\n".join(lines)


def _build_body_header(
    analysis: CodeAnalysisResult,
    *,
    inline_count: int,
    unplaced_count: int,
    overflow_count: int,
    max_inline_comments: int,
    is_fallback: bool,
) -> list[str]:
    complete = analysis.status == AnalysisStatus.COMPLETE
    risk_emoji = SummaryFormatter.RISK_EMOJI.get(analysis.risk_level, "❔")
    approval_emoji = SummaryFormatter.APPROVAL_EMOJI.get(analysis.approval_recommendation, "❔")
    rec_label = analysis.approval_recommendation.value.replace("_", " ").title()

    lines: list[str] = []
    if complete:
        lines.append(f"## PRRover Code Review — PR #{analysis.pr_number}")
    else:
        lines.append(
            f"## PRRover Code Review ({analysis.status.value.title()}) — PR #{analysis.pr_number}"
        )
    lines.append("")
    lines.append(
        f"**Risk:** {risk_emoji} `{analysis.risk_level.value.upper()}` | "
        f"**Recommendation:** {approval_emoji} `{rec_label}`"
    )
    lines.append("")

    if not complete:
        lines.append(
            "> **This review is not complete and is not an approval.** "
            "A human must review this PR."
        )
        for reason in analysis.incomplete_reasons:
            lines.append(f"> - {sanitize_markdown(reason, single_line=True)}")
        lines.append("")

    if analysis.executive_summary:
        lines.append(sanitize_markdown(analysis.executive_summary))
        lines.append("")

    total_findings = (
        len(analysis.security_findings)
        + len(analysis.performance_findings)
        + len(analysis.best_practice_findings)
    )
    lines.append(
        f"**Stats:** {analysis.files_changed} file(s) changed "
        f"(+{analysis.lines_added}/-{analysis.lines_deleted}) • {total_findings} finding(s) "
        f"({len(analysis.security_findings)} security, "
        f"{len(analysis.performance_findings)} performance, "
        f"{len(analysis.best_practice_findings)} best practice)"
    )

    if not is_fallback:
        if max_inline_comments == 0 and total_findings > 0:
            lines.append(
                f"Inline comments are disabled (limit: {max_inline_comments}); "
                f"all {total_findings} finding(s) are listed below."
            )
        elif total_findings > 0:
            lines.append(
                f"Posted {inline_count} finding(s) inline"
                + (
                    f"; {overflow_count} additional finding(s) exceeded the inline cap of "
                    f"{max_inline_comments} thread(s)"
                    if overflow_count
                    else ""
                )
                + (
                    f"; {unplaced_count} finding(s) could not be anchored to a diff hunk"
                    if unplaced_count
                    else ""
                )
                + "."
            )
    lines.append("")
    return lines


def build_github_review(
    analysis: CodeAnalysisResult,
    file_diffs: Sequence[FileDiff],
    *,
    event_mode: str = "comment",
    max_inline_comments: int = 30,
) -> PreparedGitHubReview:
    """Build a GitHub PR review with line-anchored inline comments and body fallback."""
    if max_inline_comments < 0:
        raise ValueError("max_inline_comments must be >= 0")

    event = select_review_event(analysis, event_mode)
    index = DiffLineIndex.from_file_diffs(file_diffs)
    findings = _collect_findings(analysis)

    # Group anchored findings by (canonical_path, line, side), preserving severity order.
    grouped_threads: dict[tuple[str, int, str], list[_UnifiedFinding]] = {}
    thread_order: list[tuple[str, int, str]] = []
    unplaced_findings: list[_UnifiedFinding] = []

    for finding in findings:
        anchor = index.resolve(finding.file, finding.line_number)
        if anchor is None:
            unplaced_findings.append(finding)
            continue
        if anchor not in grouped_threads:
            grouped_threads[anchor] = []
            thread_order.append(anchor)
        grouped_threads[anchor].append(finding)

    inline_anchors = thread_order[:max_inline_comments]
    overflow_anchors = thread_order[max_inline_comments:]

    comments: list[dict[str, Any]] = []
    inline_findings_count = 0
    for anchor in inline_anchors:
        anchor_findings = grouped_threads[anchor]
        inline_findings_count += len(anchor_findings)
        thread_body = "\n\n---\n\n".join(_format_inline_finding(f) for f in anchor_findings)
        comments.append(
            {
                "path": anchor[0],
                "line": anchor[1],
                "side": anchor[2],
                "body": _truncate_text(
                    thread_body, MAX_INLINE_COMMENT_CHARS, _COMMENT_TRUNCATION_NOTE
                ),
            }
        )

    overflow_findings: list[_UnifiedFinding] = []
    for anchor in overflow_anchors:
        overflow_findings.extend(grouped_threads[anchor])

    body_lines = _build_body_header(
        analysis,
        inline_count=inline_findings_count,
        unplaced_count=len(unplaced_findings),
        overflow_count=len(overflow_findings),
        max_inline_comments=max_inline_comments,
        is_fallback=False,
    )
    if overflow_findings:
        body_lines.append("### Additional Findings (Beyond Inline Thread Cap)")
        body_lines.extend(_format_body_finding(f) for f in overflow_findings)
        body_lines.append("")
    if unplaced_findings:
        body_lines.append("### Findings Without a Diff Hunk Anchor")
        body_lines.extend(_format_body_finding(f) for f in unplaced_findings)
        body_lines.append("")
    body_lines.append(f"*Analysis: {analysis.analysis_duration_seconds:.1f}s*")
    body = _truncate_text("\n".join(body_lines), MAX_REVIEW_BODY_CHARS, _BODY_TRUNCATION_NOTE)

    fallback_lines = _build_body_header(
        analysis,
        inline_count=0,
        unplaced_count=len(findings),
        overflow_count=0,
        max_inline_comments=max_inline_comments,
        is_fallback=True,
    )
    if findings:
        fallback_lines.append("### All Findings")
        fallback_lines.extend(_format_body_finding(f) for f in findings)
        fallback_lines.append("")
    fallback_lines.append(f"*Analysis: {analysis.analysis_duration_seconds:.1f}s*")
    fallback_body = _truncate_text(
        "\n".join(fallback_lines), MAX_REVIEW_BODY_CHARS, _BODY_TRUNCATION_NOTE
    )

    return PreparedGitHubReview(
        body=body,
        fallback_body=fallback_body,
        event=event,
        comments=comments,
        inline_findings_count=inline_findings_count,
        unplaced_findings_count=len(unplaced_findings),
        overflow_findings_count=len(overflow_findings),
    )


__all__ = [
    "DiffLineIndex",
    "MAX_INLINE_COMMENT_CHARS",
    "MAX_REVIEW_BODY_CHARS",
    "PreparedGitHubReview",
    "build_github_review",
    "sanitize_markdown",
    "select_review_event",
]
