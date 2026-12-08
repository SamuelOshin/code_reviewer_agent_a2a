"""Markdown and HTML sanitization helpers for outbound PR comments and A2A reports."""

from __future__ import annotations

import html
import re

_MARKDOWN_REF_DEF_RE = re.compile(
    r"^([ \t]{0,3}\[[^\]\n]+\]:[ \t]*(?:\n[ \t]*)?)(.+)$",
    re.MULTILINE,
)
_HTML_TAG_PAIR_RE = re.compile(
    r"<(!--[\s\S]*?--|/?[a-zA-Z][a-zA-Z0-9:-]*(?:[\s/][^>]*)?|![a-zA-Z][^>]*)>"
)
_HTML_OPEN_RE = re.compile(r"<(?=/\s*[a-zA-Z]|[a-zA-Z]|!|\?)")
_SINGLE_LINE_WS_RE = re.compile(r"[\r\n\t]+")
_BACKSLASH_PUNCT_RE = re.compile(r"""\\([!"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])""")


def _is_unsafe_link_target(target: str) -> bool:
    """Detect unsafe URI schemes (`javascript:`, `data:`, `vbscript:`) even when obfuscated."""
    raw = target.strip()
    if raw.startswith("<"):
        end = raw.find(">")
        candidate = raw[1:end] if end != -1 else raw[1:]
    else:
        candidate = raw.split(maxsplit=1)[0] if raw else ""
    decoded = html.unescape(candidate)
    unescaped = _BACKSLASH_PUNCT_RE.sub(r"\1", decoded)
    normalized = re.sub(r"[\x00-\x20\x7f]+", "", unescaped)
    return bool(re.match(r"^(?:javascript|data|vbscript):", normalized, re.IGNORECASE))


def _find_angle_destinations(text: str) -> dict[int, int]:
    """Map unescaped `<` to its closing unescaped `>` on the same line in O(N) time."""
    matching_gt: dict[int, int] = {}
    open_lt = -1
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "\n":
            open_lt = -1
        elif ch == "<":
            open_lt = i
        elif ch == ">" and open_lt != -1:
            matching_gt[open_lt] = i
            open_lt = -1
        i += 1
    return matching_gt


def _match_brackets(text: str) -> dict[int, int]:
    """Map unescaped `[` indices to their matching unescaped `]` indices in O(N) time."""
    matching: dict[int, int] = {}
    stack: list[int] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            stack.append(i)
        elif ch == "]" and stack:
            matching[stack.pop()] = i
        i += 1
    return matching


def _match_parens(
    text: str,
    valid_close_brackets: set[int],
    matching_gt: dict[int, int],
) -> dict[int, int]:
    """Map `(` indices to matching `)` indices in O(N) time across arbitrary nesting."""
    matching: dict[int, int] = {}
    stack: list[int] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "(":
            stack.append(i)
            if (i - 1) in valid_close_brackets:
                j = i + 1
                while j < n and text[j] in " \t\n":
                    j += 1
                if j < n and text[j] == "<" and j in matching_gt:
                    i = matching_gt[j] + 1
                    continue
        elif ch == ")" and stack:
            matching[stack.pop()] = i
        i += 1
    return matching


def _strip_unsafe_markdown_links(text: str) -> str:
    """Replace inline Markdown links/images with unsafe schemes in strict O(N) time."""
    if "](" not in text:
        return text

    matching_gt = _find_angle_destinations(text)
    matching_bracket = _match_brackets(text)
    matching_paren = _match_parens(
        text, set(matching_bracket.values()), matching_gt
    )

    out: list[str] = []
    skip_at: dict[int, tuple[int, str]] = {}
    i = 0
    n = len(text)
    while i < n:
        if i in skip_at:
            jump_to, suffix = skip_at.pop(i)
            out.append(suffix)
            i = jump_to
            continue

        ch = text[i]
        if ch == "\\":
            out.append(text[i : i + 2])
            i += 2
            continue

        is_image = ch == "!" and i + 1 < n and text[i + 1] == "["
        bracket_open = i + 1 if is_image else (i if ch == "[" else -1)
        if bracket_open != -1:
            bracket_close = matching_bracket.get(bracket_open)
            if (
                bracket_close is not None
                and bracket_close + 1 < n
                and text[bracket_close + 1] == "("
            ):
                paren_open = bracket_close + 1
                paren_close = matching_paren.get(paren_open)
                if paren_close is not None:
                    target = text[paren_open + 1 : paren_close]
                    if _is_unsafe_link_target(target):
                        label = text[bracket_open + 1 : bracket_close]
                        suffix = (
                            " (unsafe link removed)"
                            if label.strip()
                            else "(unsafe link removed)"
                        )
                        skip_at[bracket_close] = (paren_close + 1, suffix)
                        i = bracket_open + 1
                        continue
                    out.append(text[i : bracket_open + 1])
                    i = bracket_open + 1
                    continue

        out.append(ch)
        i += 1

    return "".join(out)


def sanitize_markdown(text: str, *, single_line: bool = False) -> str:
    """Neutralize raw HTML tags, HTML comments, and unsafe link schemes in review markdown."""
    if not text:
        return ""
    cleaned = "".join(
        ch
        if (ch >= " " or (not single_line and ch in ("\n", "\t"))) and ch != "\x7f"
        else " "
        for ch in text
    )
    if single_line:
        cleaned = _SINGLE_LINE_WS_RE.sub(" ", cleaned).strip()

    def _replace_ref_def(match: re.Match[str]) -> str:
        prefix, target = match.groups()
        if _is_unsafe_link_target(target):
            return f"{prefix}#blocked-unsafe-link"
        return match.group(0)

    cleaned = _strip_unsafe_markdown_links(cleaned)
    cleaned = _MARKDOWN_REF_DEF_RE.sub(_replace_ref_def, cleaned)
    cleaned = _HTML_TAG_PAIR_RE.sub(lambda m: f"&lt;{m.group(1)}&gt;", cleaned)
    cleaned = _HTML_OPEN_RE.sub("&lt;", cleaned)
    return cleaned


def format_cwe_reference(cwe_id: str) -> str:
    """Format a CWE identifier as a Mitre link only when strictly numeric after `CWE-`."""
    cwe_num = cwe_id.removeprefix("CWE-").strip()
    if cwe_num.isascii() and cwe_num.isdigit():
        return f"[CWE-{cwe_num}](https://cwe.mitre.org/data/definitions/{cwe_num}.html)"
    return sanitize_markdown(cwe_id, single_line=True)


def sanitize_code_snippet(snippet: str, *, max_chars: int = 150) -> str:
    """Bound a code snippet, prevent fenced-block breakout, and neutralize HTML/links."""
    return sanitize_markdown(snippet[:max_chars]).replace("```", "`\u200b``")


__all__ = [
    "format_cwe_reference",
    "sanitize_code_snippet",
    "sanitize_markdown",
]
