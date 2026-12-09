"""Bounded read-only PR inspection tools for specialist agents and the verifier (P3-03)."""

from __future__ import annotations

import asyncio
import re
import secrets
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from app.core.exceptions import GitHubMCPError
from app.llm.interface import read_only_tool
from app.models.github import PullRequestFile
from app.services.llm_service import _neutralize_untrusted, _wrap_untrusted

MAX_SNIPPET_LINE_CHARS = 400
MAX_SNIPPET_TOTAL_CHARS = 16_000
MAX_SNIPPET_LINES = 200
MAX_SEARCH_HITS = 20
_MAX_SEARCH_LINE_CHARS = 240
_DIFF_GIT_RE = re.compile(r"^diff --git a/.+? b/(.+)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -([0-9]+)(?:,[0-9]+)? \+([0-9]+)(?:,[0-9]+)? @@")


@dataclass
class PRToolContext:
    """Shared per-review state and lazy file cache for read-only PR code tools."""

    files: Sequence[PullRequestFile] = ()
    raw_diff: str = ""
    read_file_fn: Callable[[str], Awaitable[str]] | None = None
    max_calls: int = 6
    file_cache: dict[str, str] = field(default_factory=dict)
    _path_locks: dict[str, asyncio.Lock] = field(default_factory=dict, init=False, repr=False)


def _wrap_tool_output(content: str) -> str:
    nonce = secrets.token_hex(8)
    return _wrap_untrusted("untrusted_tool_output", content, nonce)


def _normalize_and_validate_path(path: str, known_files: set[str]) -> str | None:
    """Validate and normalize a repository-relative path against traversal or control chars."""
    if not isinstance(path, str):
        return None
    if "\x00" in path or any(ord(ch) < 32 or ch == "\x7f" for ch in path):
        return None
    cleaned = path.strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("/"):
        return None
    while "//" in cleaned:
        cleaned = cleaned.replace("//", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned:
        return None
    segments = cleaned.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        return None
    if known_files and cleaned not in known_files:
        for prefix in ("a/", "b/"):
            if cleaned.startswith(prefix) and cleaned[len(prefix) :] in known_files:
                return cleaned[len(prefix) :]
    return cleaned


def _search_diff_lines(raw_diff: str, query: str) -> tuple[list[str], bool]:
    """Perform case-insensitive substring search across the entire PR raw diff."""
    needle = query.lower()
    hits: list[str] = []
    truncated = False
    current_file = "unknown"
    old_file = "unknown"
    in_hunk = False
    seen_hunk = False
    old_ln = 0
    new_ln = 0

    for raw_line in raw_diff.split("\n"):
        diff_match = _DIFF_GIT_RE.match(raw_line)
        if diff_match:
            current_file = diff_match.group(1)
            old_file = current_file
            in_hunk = False
            continue
        if not in_hunk and raw_line.startswith("--- a/"):
            old_file = raw_line[6:]
            continue
        if not in_hunk and raw_line.startswith("+++ "):
            if raw_line == "+++ /dev/null":
                current_file = old_file
            elif raw_line.startswith("+++ b/"):
                current_file = raw_line[6:]
            continue
        hunk_match = _HUNK_HEADER_RE.match(raw_line)
        if hunk_match:
            old_ln = int(hunk_match.group(1))
            new_ln = int(hunk_match.group(2))
            in_hunk = True
            seen_hunk = True
            continue
        if raw_line.startswith("\\"):
            continue

        if in_hunk:
            if raw_line.startswith("+"):
                line_no = new_ln
                new_ln += 1
            elif raw_line.startswith("-"):
                line_no = old_ln
                old_ln += 1
            else:
                line_no = new_ln
                old_ln += 1
                new_ln += 1

            if needle in raw_line.lower():
                if len(hits) >= MAX_SEARCH_HITS:
                    truncated = True
                    break
                safe_file = _neutralize_untrusted(current_file, single_line=True) or "unknown"
                hits.append(f"{safe_file}:{line_no}: {raw_line[:_MAX_SEARCH_LINE_CHARS]}")

    if not seen_hunk and not hits:
        for idx, raw_line in enumerate(raw_diff.split("\n"), start=1):
            if needle in raw_line.lower():
                if len(hits) >= MAX_SEARCH_HITS:
                    truncated = True
                    break
                hits.append(f"unknown:{idx}: {raw_line[:_MAX_SEARCH_LINE_CHARS]}")

    return hits, truncated


def build_read_only_tools(ctx: PRToolContext) -> tuple[Callable[..., Any], ...]:
    """Build bounded read-only PR code tools with a per-agent call budget."""
    budget = max(0, int(ctx.max_calls))
    calls_used = 0
    known_files = {f.filename for f in ctx.files if getattr(f, "filename", None)}

    def _consume_budget() -> str | None:
        nonlocal calls_used
        if calls_used >= budget:
            return (
                f"Tool call budget exhausted ({budget} max calls per agent reached). "
                "Stop calling tools and finalize your findings now."
            )
        calls_used += 1
        return None

    @read_only_tool
    async def list_pr_files() -> str:
        """List files changed in this PR (path, status, +add/-del, patch presence)."""
        exhausted = _consume_budget()
        if exhausted is not None:
            return exhausted
        if not ctx.files:
            return _wrap_tool_output("No changed files recorded for this pull request.")
        lines: list[str] = []
        for f in ctx.files:
            safe_name = _neutralize_untrusted(f.filename, single_line=True) or "unknown"
            safe_status = _neutralize_untrusted(f.status, single_line=True) or "unknown"
            patch_state = "patch=yes" if f.patch else "patch=no"
            lines.append(
                f"- {safe_name} ({safe_status}, +{f.additions}/-{f.deletions}, {patch_state})"
            )
        return _wrap_tool_output("\n".join(lines))

    @read_only_tool
    async def read_file_snippet(path: str, start_line: int = 1, end_line: int = 120) -> str:
        """Read up to 200 lines of a repository file at the PR head revision."""
        exhausted = _consume_budget()
        if exhausted is not None:
            return exhausted

        norm_path = _normalize_and_validate_path(path, known_files)
        if norm_path is None:
            return _wrap_tool_output(
                "Invalid or disallowed file path (rejected): relative repository paths only; "
                "traversal ('..'), leading slashes, and control characters are forbidden."
            )

        if ctx.read_file_fn is None:
            return _wrap_tool_output(
                "File content reader is unavailable for this review; inspect the PR diff instead."
            )

        if norm_path not in ctx.file_cache:
            lock = ctx._path_locks.setdefault(norm_path, asyncio.Lock())
            async with lock:
                if norm_path not in ctx.file_cache:
                    try:
                        content = await ctx.read_file_fn(norm_path)
                    except GitHubMCPError as exc:
                        return _wrap_tool_output(f"Unable to read {norm_path}: {exc}")
                    except Exception as exc:
                        return _wrap_tool_output(
                            f"Unable to read {norm_path}: {type(exc).__name__}"
                        )
                    ctx.file_cache[norm_path] = content

        file_text = ctx.file_cache[norm_path]
        if not file_text:
            return _wrap_tool_output(f"File: {norm_path} (empty or binary/unavailable)")

        lines = file_text.splitlines()
        total_lines = len(lines)
        if total_lines == 0:
            return _wrap_tool_output(f"File: {norm_path} (empty)")

        try:
            req_start = 1 if isinstance(start_line, bool) else int(start_line)
            req_end = 120 if isinstance(end_line, bool) else int(end_line)
        except (TypeError, ValueError):
            req_start, req_end = 1, 120

        start = max(1, req_start)
        end = max(start, req_end)
        if end - start + 1 > MAX_SNIPPET_LINES:
            end = start + MAX_SNIPPET_LINES - 1

        if start > total_lines:
            return _wrap_tool_output(
                f"File: {norm_path}: requested start_line {start} exceeds file length ({total_lines} lines)."
            )
        end = min(end, total_lines)

        formatted = [f"File: {norm_path} (lines {start}-{end} of {total_lines})"]
        used = len(formatted[0])
        for ln in range(start, end + 1):
            text = lines[ln - 1]
            if len(text) > MAX_SNIPPET_LINE_CHARS:
                text = text[:MAX_SNIPPET_LINE_CHARS] + " ...[line truncated]"
            entry = f"[L{ln}] {text}"
            if used + len(entry) + 1 > MAX_SNIPPET_TOTAL_CHARS:
                formatted.append(f"... (output truncated at {MAX_SNIPPET_TOTAL_CHARS} chars; request a narrower range from line {ln})")
                break
            formatted.append(entry)
            used += len(entry) + 1
        return _wrap_tool_output("\n".join(formatted))

    @read_only_tool
    async def search_pr_diff(query: str) -> str:
        """Case-insensitive substring search across the full PR raw diff (up to 20 hits)."""
        exhausted = _consume_budget()
        if exhausted is not None:
            return exhausted
        if not isinstance(query, str) or not query.strip():
            return _wrap_tool_output("Query must be a non-empty string.")
        if not ctx.raw_diff:
            return _wrap_tool_output("PR diff is empty; no matches found.")

        hits, truncated = _search_diff_lines(ctx.raw_diff, query.strip())
        if not hits:
            safe_query = _neutralize_untrusted(query.strip(), single_line=True)
            return _wrap_tool_output(f"No matches found in PR diff for: {safe_query}")

        if truncated:
            hits.append(f"... (showing first {MAX_SEARCH_HITS} matches)")
        return _wrap_tool_output("\n".join(hits))

    return (list_pr_files, read_file_snippet, search_pr_diff)
