# app/utils/rule_filters.py

"""Filename filters for rule-based security and performance checks."""

from __future__ import annotations

import posixpath
import re

_DOC_EXTENSIONS: frozenset[str] = frozenset({
    ".md",
    ".markdown",
    ".mdx",
    ".rst",
    ".txt",
    ".adoc",
    ".asciidoc",
})

_NON_CODE_EXTENSIONS: frozenset[str] = _DOC_EXTENSIONS | frozenset({
    ".diff",
    ".patch",
})

_DOC_BASENAMES: frozenset[str] = frozenset({
    "readme",
    "changelog",
    "contributing",
    "license",
    "licence",
    "notice",
    "authors",
    "copying",
})

_TEST_DIR_NAMES: frozenset[str] = frozenset({
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "testdata",
    "__fixtures__",
    "fixtures",
    "__mocks__",
    "__snapshots__",
})

_TEST_BASENAMES: frozenset[str] = frozenset({
    "conftest.py",
    "tests.py",
})

_LOWER_TEST_SUFFIX_RE = re.compile(r"(?:_test|_spec)\.[^.]+$")
_DOT_TEST_MARKER_RE = re.compile(r"\.(?:test|spec|stories)\.[^.]+$")
_CAMEL_TEST_SUFFIX_RE = re.compile(r"(?:Tests?|Spec|IT)\.(?:java|kt|kts|cs|php)$")


def _split_normalized_path(filename: str | None) -> list[str]:
    if not filename:
        return []

    normalized = filename.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    if not normalized:
        return []

    return [part for part in normalized.split("/") if part]


def is_doc_file(filename: str | None) -> bool:
    """Return True for documentation files (Markdown, reST, plain text, LICENSE, etc.)."""
    parts = _split_normalized_path(filename)
    if not parts:
        return False

    basename_lower = parts[-1].lower()
    _, ext = posixpath.splitext(basename_lower)
    return ext in _DOC_EXTENSIONS or (not ext and basename_lower in _DOC_BASENAMES)


def is_test_file(filename: str | None) -> bool:
    """Return True for test and test-fixture files."""
    parts = _split_normalized_path(filename)
    if not parts:
        return False

    basename = parts[-1]
    basename_lower = basename.lower()
    dirs_lower = {part.lower() for part in parts[:-1]}
    if dirs_lower & _TEST_DIR_NAMES:
        return True

    if basename_lower in _TEST_BASENAMES or basename_lower.startswith("test_"):
        return True
    if _LOWER_TEST_SUFFIX_RE.search(basename_lower):
        return True
    if _DOT_TEST_MARKER_RE.search(basename_lower):
        return True
    if _CAMEL_TEST_SUFFIX_RE.search(basename):
        return True

    return False


def should_skip_rule_checks(filename: str | None) -> bool:
    """Return True for non-code documentation and test/fixture files."""
    parts = _split_normalized_path(filename)
    if not parts:
        return False

    _, ext = posixpath.splitext(parts[-1].lower())
    if ext in _NON_CODE_EXTENSIONS:
        return True
    return is_doc_file(filename) or is_test_file(filename)
