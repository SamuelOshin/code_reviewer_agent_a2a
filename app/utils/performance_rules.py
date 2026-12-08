# app/utils/performance_rules.py

"""Rule-Based Performance Checker

Pattern-based performance analysis for common issues
including N+1 queries, inefficient loops, blocking I/O, etc.
"""

import bisect
import logging
import posixpath
import re
from typing import Any

from app.models.analysis import PerformanceIssue
from app.utils.rule_filters import should_skip_rule_checks

logger = logging.getLogger(__name__)

_PYTHON_EXTENSIONS: frozenset[str] = frozenset({'', '.py', '.pyw', '.pyi'})
_QUOTED_STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'')
_ASYNC_DEF_RE = re.compile(r'^async\s+def\s+\w+\b')
_SYNC_DEF_RE = re.compile(r'^def\s+\w+\b')
_SYNC_IN_ASYNC_OFFLOAD_RE = re.compile(r'\b(?:run_in_executor|to_thread)\b')
_SYNC_IN_ASYNC_CALL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r'(?<![.\w])requests\.(?:get|post|put|patch|delete|head|options|request)\s*\(',
        re.IGNORECASE,
    ),
    re.compile(r'(?<![.\w])open\s*\(', re.IGNORECASE),
    re.compile(r'(?<![.\w])time\.sleep\s*\(', re.IGNORECASE),
    re.compile(r'(?<![.\w])urllib\.request\.urlopen\s*\(', re.IGNORECASE),
)

_SQL_BOUND_RE = re.compile(
    r'\b(?:WHERE|LIMIT|OFFSET|FETCH|ROWNUM|JOIN|GROUP\s+BY|HAVING)\b',
    re.IGNORECASE,
)
_SQL_CONT_START_RE = re.compile(
    r'^(?:\+\s*)?(?:[fruFRU]?["\']\s*)?(?:WHERE|LIMIT|OFFSET|FETCH|ROWNUM|'
    r'(?:LEFT|RIGHT|INNER|OUTER|CROSS)?\s*JOIN|GROUP\s+BY|HAVING)\b',
    re.IGNORECASE,
)
_QUOTED_CONT_PREFIXES: tuple[str, ...] = (
    '"',
    "'",
    'f"',
    "f'",
    'r"',
    "r'",
    'u"',
    "u'",
    'F"',
    "F'",
    'R"',
    "R'",
    'U"',
    "U'",
    '+',
)
_SQL_TOP_RE = re.compile(r'\bTOP\s+\d+\b', re.IGNORECASE)
_ORM_BOUND_RE = re.compile(
    r'\[\s*\d*\s*:\s*\d*\s*\]|\.(?:limit|slice|paginate|count|exists|first|last|'
    r'one|one_or_none|scalar|iterator|aggregate|delete|update|values|values_list|'
    r'only|defer|filter|filter_by|exclude|where)\b',
    re.IGNORECASE,
)
_QUERY_PRE_BOUND_RE = re.compile(
    r'\.(?:limit|slice|paginate|filter|filter_by|where)\s*\(',
    re.IGNORECASE,
)
_LIST_OP_CLAUSE_SPLIT_RE = re.compile(
    r'(?:[=;:]|\b(?:if|elif|while|return|assert|not|and|or)\b)',
    re.IGNORECASE,
)
_LIST_OP_FOR_TARGET_RE = re.compile(
    r'(?:^|[^\w.])(?:async\s+)?for\b',
    re.IGNORECASE,
)
_LIST_OP_TARGET_VAR_RE = re.compile(
    r'\bin\s+(?:self\.)?([a-zA-Z_]\w*)\s*:\s*(?:#.*)?$',
    re.IGNORECASE,
)


def _is_python_file(filename: str) -> bool:
    basename = filename.replace('\\', '/').strip().rsplit('/', 1)[-1].lower()
    _, ext = posixpath.splitext(basename)
    return ext in _PYTHON_EXTENSIONS


def _strip_strings_and_comment(line: str, *, is_python: bool = True) -> str:
    """Remove single-line quoted literals and trailing comments for code matching."""
    no_strings = _QUOTED_STRING_RE.sub('""', line)
    stripped = no_strings.split('#', 1)[0]
    if not is_python:
        stripped = stripped.split('//', 1)[0]
    return stripped


def _is_comment_line(line: str, *, is_python: bool = True) -> bool:
    stripped = line.lstrip()
    if stripped.startswith(('#', '--')):
        return True
    return not is_python and stripped.startswith('//')


def _is_inline_comment_match(line: str, match_start: int, *, is_python: bool = True) -> bool:
    prefix = _QUOTED_STRING_RE.sub('""', line[:match_start])
    if '#' in prefix:
        return True
    return not is_python and '//' in prefix


def _scan_python_line(
    line: str, state: tuple[str, bool] | None
) -> tuple[str, tuple[str, bool] | None, bool]:
    """Scan one Python line left-to-right, tracking triple-quoted strings/docstrings.

    Returns ``(code_only, next_state, is_docstring_only_line)``.
    """
    n = len(line)
    i = 0
    code_parts: list[str] = []
    entered_as_docstring = state is not None and state[1]
    saw_code_outside_string = False
    saw_doc_triple = False

    while i < n:
        if state is not None:
            quote, _is_doc = state
            if line[i] == '\\':
                i += 2
                continue
            if line.startswith(quote, i):
                i += 3
                state = None
                code_parts.append('""')
                continue
            i += 1
            continue

        ch = line[i]
        if ch == '#':
            break
        if line.startswith('"""', i) or line.startswith("'''", i):
            quote = line[i:i + 3]
            prefix = ''.join(code_parts).strip()
            is_doc = prefix in ('', 'r', 'R', 'u', 'U')
            if is_doc:
                saw_doc_triple = True
            state = (quote, is_doc)
            i += 3
            continue
        if ch in ('"', "'"):
            i += 1
            while i < n:
                if line[i] == '\\':
                    i += 2
                elif line[i] == ch:
                    i += 1
                    break
                else:
                    i += 1
            code_parts.append('""')
            continue

        if not ch.isspace():
            saw_code_outside_string = True
        code_parts.append(ch)
        i += 1

    code_only = ''.join(code_parts)
    is_docstring_only = (
        (entered_as_docstring and not saw_code_outside_string)
        or (state is not None and state[1] and not saw_code_outside_string)
        or (saw_doc_triple and not saw_code_outside_string)
    )
    return code_only, state, is_docstring_only


def _extract_def_body(code_part: str, initial_depth: int = 0) -> tuple[str | None, int]:
    """Return text after the function-header colon at paren depth 0, plus ending depth."""
    depth = initial_depth
    for idx, ch in enumerate(code_part):
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth = max(0, depth - 1)
        elif ch == ':' and depth == 0:
            return code_part[idx + 1:].strip(), depth
    return None, depth


def _matches_sync_call(code: str) -> bool:
    if not code or _SYNC_IN_ASYNC_OFFLOAD_RE.search(code):
        return False
    return any(pat.search(code) for pat in _SYNC_IN_ASYNC_CALL_PATTERNS)


class PerformanceChecker:
    """Rule-based performance issue detector"""

    # Performance anti-pattern detection rules
    PERFORMANCE_PATTERNS = {
        'n_plus_one_query': {
            'patterns': [
                r'for\s+\w+\s+in\s+.*:\s*\n\s+.*\.objects\.get\(',  # Django ORM in loop
                r'for\s+\w+\s+in\s+.*:\s*\n\s+.*\.filter\(',
                r'for\s+\w+\s+in\s+.*:\s*\n\s+.*SELECT.*FROM',  # Raw SQL in loop
                r'\.map\s*\([^)]*\.(get|find|filter)',  # Map with database calls
            ],
            'impact': 'HIGH',
            'title': 'Potential N+1 Query Problem',
            'estimated_impact': 'Can cause exponential increase in database queries (O(n) queries instead of O(1))',
            'recommendation': 'Use select_related(), prefetch_related() (Django), include() (ActiveRecord), or JOIN queries to fetch related data in a single query.'
        },
        'nested_loops': {
            'patterns': [
                r'for\s+\w+\s+in\s+.*:\s*\n\s+for\s+\w+\s+in\s+.*:\s*\n\s+for\s+\w+\s+in',  # Triple nested
                r'while.*:\s*\n\s+for\s+\w+\s+in\s+.*:\s*\n\s+for',  # While + double for
            ],
            'impact': 'HIGH',
            'title': 'Deeply Nested Loops',
            'estimated_impact': 'O(n³) or worse complexity - can cause severe performance degradation with large datasets',
            'recommendation': 'Refactor using data structures (sets, dicts), caching, or algorithmic improvements. Consider breaking into smaller functions or using generators.'
        },
        'large_loop': {
            'patterns': [
                r'for\s+\w+\s+in\s+range\s*\(\s*\d{5,}',  # Large range
                r'while.*:\s*\n.*\+=\s*1.*\n.*<\s*\d{5,}',  # Large while loop
            ],
            'impact': 'MEDIUM',
            'title': 'Large Loop Iteration',
            'estimated_impact': 'Processing large number of iterations may cause UI freezing or timeout',
            'recommendation': 'Consider batching, pagination, or async/background processing for large datasets.'
        },
        'blocking_io': {
            'patterns': [
                r'(?<![.\w])requests\.(get|post|put|delete)\s*\(',  # Synchronous HTTP
                r'(?<![.\w])urllib\.request\.urlopen\s*\(',
                r'(?<![.\w])open\s*\([^)]*\)\.read\s*\(\s*\)',  # Blocking file read
                r'(?<![.\w])time\.sleep\s*\(',  # Sleep in sync code
            ],
            'impact': 'HIGH',
            'title': 'Blocking I/O Operation',
            'estimated_impact': 'Thread/event loop blocking - reduces concurrency and responsiveness',
            'recommendation': 'Use async/await with aiohttp/httpx, asyncio.sleep(), or offload to background workers (Celery, RQ).'
        },
        'inefficient_string_concat': {
            'patterns': [
                r'for\s+\w+\s+in\s+.*:\s*\n\s+\w+\s*\+=\s*["\']',  # String concat in loop
                r'while.*:\s*\n.*\w+\s*\+=\s*str\(',
            ],
            'impact': 'MEDIUM',
            'title': 'Inefficient String Concatenation',
            'estimated_impact': 'O(n²) memory allocation - slow for large strings',
            'recommendation': 'Use list append + join(), StringIO, or f-strings for better performance.'
        },
        'missing_index': {
            'patterns': [
                r'\.filter\s*\([^)]*\w+__exact\s*=',  # Filter without index hint
                r'WHERE\s+\w+\s*=\s*\$\d+',  # SQL WHERE without index
            ],
            'impact': 'HIGH',
            'title': 'Potential Missing Database Index',
            'estimated_impact': 'Full table scan - O(n) instead of O(log n) for indexed lookups',
            'recommendation': 'Add database index on frequently queried columns. Use EXPLAIN to analyze query plans.'
        },
        'loading_all_records': {
            'patterns': [
                r'\.objects\.all\s*\(\s*\)',  # Django ORM loading all records
                r'\.query\s*\([^)]+\)\s*\.all\s*\(\s*\)',  # SQLAlchemy Model query.all()
                r'\bSELECT\s+\*\s+FROM\s+\w+\b',  # SELECT * without WHERE/LIMIT
                r'\.objects\.filter\s*\(\s*\)',  # Empty filter
            ],
            'impact': 'HIGH',
            'title': 'Loading All Records Without Pagination',
            'estimated_impact': 'Memory overflow and slow response with large tables',
            'recommendation': 'Use pagination (limit/offset), cursor-based pagination, or streaming for large result sets.'
        },
        'synchronous_in_async': {
            'patterns': [
                r'(?<![.\w])requests\.(?:get|post|put|patch|delete|head|options|request)\s*\(',
                r'(?<![.\w])open\s*\(',
                r'(?<![.\w])time\.sleep\s*\(',
                r'(?<![.\w])urllib\.request\.urlopen\s*\(',
            ],
            'impact': 'HIGH',
            'title': 'Synchronous Call in Async Function',
            'estimated_impact': 'Blocks event loop - defeats purpose of async code',
            'recommendation': 'Use async libraries (aiohttp, aiofiles) or wrap blocking calls with run_in_executor().'
        },
        'inefficient_list_operations': {
            'patterns': [
                # Linear membership test inside a loop against a non-literal variable
                r'^[ \t]*for\s+\w+\s+in\s+[^:\n]+:[ \t]*\n(?:[ \t]+[^\n]+\n)?[ \t]+if\s+[\w.]+\s+(?:not\s+)?in\s+(?:self\.)?(?!by_|known_|set\b|dict\b|frozenset\b)(?!\w*(?:set|dict|map|cache|lookup|seen|visited)\b)[a-zA-Z_]\w*[ \t]*:[ \t]*(?:#[^\n]*)?$',
                # List comprehension constructed solely for a membership test
                r'(?:\b[\w.]+|[\])])\s+(?:not\s+)?in\s+\[[^\]\n]+\bfor\s+\w+\s+in\b',
                # Wrapping an iterable in list() solely for membership testing
                r'(?:\b[\w.]+|[\])])\s+(?:not\s+)?in\s+list\s*\(',
                # O(n) front-of-list mutation inside a loop
                r'^[ \t]*for\s+\w+\s+in\s+[^:\n]+:[ \t]*\n(?:[ \t]+[^\n]*\n){0,4}?[ \t]+[\w.]+\.(?:insert\s*\(\s*0\s*,|pop\s*\(\s*0\s*\))',
            ],
            'impact': 'MEDIUM',
            'title': 'Inefficient List Operations',
            'estimated_impact': 'O(n) lookup instead of O(1) with sets/dicts',
            'recommendation': 'Convert lists to sets for membership tests. Use dict lookups instead of linear search.'
        },
        'global_state_access': {
            'patterns': [
                r'global\s+\w+',  # Global variable
                r'globals\(\)\[',  # Accessing globals dict
            ],
            'impact': 'LOW',
            'title': 'Global State Access',
            'estimated_impact': 'Potential race conditions, difficult to optimize/cache',
            'recommendation': 'Pass state as parameters, use dependency injection, or encapsulate in classes.'
        }
    }

    @classmethod
    def check(cls, file_changes: list[dict[str, Any]]) -> list[PerformanceIssue]:
        """
        Run performance checks on code changes

        Args:
            file_changes: List of dicts with {filename, additions: [{line_number, content}]}

        Returns:
            List of PerformanceIssue findings
        """
        findings: list[PerformanceIssue] = []

        for file_change in file_changes:
            filename = file_change.get('filename', 'unknown')
            if should_skip_rule_checks(filename):
                continue
            additions = file_change.get('additions', [])
            hunks = file_change.get('hunks')
            findings.extend(
                cls._check_additions(
                    filename,
                    additions,
                    hunks=hunks,
                    description_suffix=' in code change.',
                )
            )

        logger.info(f"Rule-based performance check found {len(findings)} issues")
        return findings

    @classmethod
    def check_file_content(cls, filename: str, content: str) -> list[PerformanceIssue]:
        """
        Check entire file content for performance issues

        Args:
            filename: Name of the file
            content: Full file content

        Returns:
            List of PerformanceIssue findings
        """
        if should_skip_rule_checks(filename):
            return []

        lines = content.split('\n')
        additions = [
            {'line_number': line_number, 'content': line}
            for line_number, line in enumerate(lines, start=1)
        ]
        return cls._check_additions(filename, additions, description_suffix='.')

    @classmethod
    def _check_additions(
        cls,
        filename: str,
        additions: list[dict[str, Any]],
        *,
        hunks: Any = None,
        description_suffix: str,
    ) -> list[PerformanceIssue]:
        if not additions:
            return []

        is_python = _is_python_file(filename)
        findings: list[PerformanceIssue] = []
        full_content = '\n'.join(add.get('content', '') for add in additions)
        line_starts: list[int] = []
        offset = 0
        for add in additions:
            line_starts.append(offset)
            offset += len(add.get('content', '')) + 1

        if is_python:
            sync_in_async_indices, code_by_idx, docstring_indices = cls._analyze_python_context(
                additions, hunks=hunks
            )
        else:
            sync_in_async_indices = set()
            code_by_idx = {}
            docstring_indices = set()

        for rule_name, rule_data in cls.PERFORMANCE_PATTERNS.items():
            if rule_name == 'synchronous_in_async':
                for idx in sorted(sync_in_async_indices):
                    findings.append(
                        cls._build_issue(
                            rule_name,
                            rule_data,
                            filename,
                            additions[idx],
                            description_suffix,
                        )
                    )
                continue

            reported: set[int] = set()
            for pattern in rule_data['patterns']:
                for match in re.finditer(pattern, full_content, re.IGNORECASE | re.MULTILINE):
                    idx = bisect.bisect_right(line_starts, match.start()) - 1
                    if idx < 0 or idx in reported:
                        continue
                    end_idx = bisect.bisect_right(
                        line_starts, max(match.start(), match.end() - 1)
                    ) - 1
                    if rule_name == 'blocking_io':
                        if idx in sync_in_async_indices or not cls._valid_blocking_io_match(
                            additions,
                            idx,
                            pattern,
                            is_python=is_python,
                            code_by_idx=code_by_idx,
                        ):
                            continue
                    if rule_name == 'inefficient_list_operations' and not cls._valid_list_op_match(
                        additions,
                        idx,
                        end_idx,
                        pattern,
                        match.start() - line_starts[idx],
                        is_python=is_python,
                        code_by_idx=code_by_idx,
                        docstring_indices=docstring_indices,
                    ):
                        continue
                    if rule_name == 'loading_all_records':
                        if not cls._is_unbounded_record_load(
                            additions,
                            idx,
                            end_idx,
                            match.group(0),
                            match.start() - line_starts[idx],
                            match.end() - line_starts[end_idx],
                            is_python=is_python,
                            code_by_idx=code_by_idx,
                            docstring_indices=docstring_indices,
                        ):
                            continue

                    reported.add(idx)
                    findings.append(
                        cls._build_issue(
                            rule_name,
                            rule_data,
                            filename,
                            additions[idx],
                            description_suffix,
                        )
                    )

        return findings

    @staticmethod
    def _build_issue(
        rule_name: str,
        rule_data: dict[str, Any],
        filename: str,
        addition: dict[str, Any],
        description_suffix: str,
    ) -> PerformanceIssue:
        content = addition.get('content', '')
        return PerformanceIssue(
            severity=rule_data['impact'].lower(),
            impact=rule_data['impact'],
            title=rule_data['title'],
            description=f"Performance pattern '{rule_name}' detected{description_suffix}",
            file=filename,
            line_number=addition.get('line_number', 0),
            code_snippet=content.strip()[:200],
            estimated_impact=rule_data['estimated_impact'],
            recommendation=rule_data['recommendation'],
        )

    @staticmethod
    def _valid_list_op_match(
        additions: list[dict[str, Any]],
        idx: int,
        end_idx: int,
        pattern: str,
        local_start: int,
        *,
        is_python: bool,
        code_by_idx: dict[int, str],
        docstring_indices: set[int],
    ) -> bool:
        if idx in docstring_indices or end_idx in docstring_indices:
            return False

        start_line = additions[idx].get('content', '')
        if _is_comment_line(start_line, is_python=is_python) or _is_inline_comment_match(
            start_line, local_start, is_python=is_python
        ):
            return False

        if end_idx > idx:
            # Multiline `for` loop patterns: require contiguous lines and stricter indentation.
            for_indent = len(start_line) - len(start_line.lstrip(' \t'))
            for k in range(idx, end_idx):
                ln_k = additions[k].get('line_number', 0)
                ln_next = additions[k + 1].get('line_number', 0)
                if ln_k > 0 and ln_next > 0 and ln_next != ln_k + 1:
                    return False

            for k in range(idx + 1, end_idx + 1):
                if k in docstring_indices:
                    return False
                line_k = additions[k].get('content', '')
                stripped_k = line_k.lstrip(' \t')
                if not stripped_k or _is_comment_line(line_k, is_python=is_python):
                    if k == end_idx:
                        return False
                    continue
                if len(line_k) - len(stripped_k) <= for_indent:
                    return False

            end_line = additions[end_idx].get('content', '')
            end_code = code_by_idx.get(end_idx) if is_python else _strip_strings_and_comment(
                end_line, is_python=False
            )
            if end_code is None:
                end_code = _strip_strings_and_comment(end_line, is_python=is_python)
            if not end_code.strip():
                return False

            # If Pattern 1 matched `if x in <target>:`, skip dict targets subscripted below.
            target_match = _LIST_OP_TARGET_VAR_RE.search(end_code)
            if target_match:
                target_name = target_match.group(1)
                if_indent = len(end_line) - len(end_line.lstrip(' \t'))
                subscript_re = re.compile(rf'\b{re.escape(target_name)}\s*\[')
                prev_ln = additions[end_idx].get('line_number', 0)
                for k in range(end_idx + 1, min(len(additions), end_idx + 3)):
                    cur_ln = additions[k].get('line_number', 0)
                    if prev_ln > 0 and cur_ln > 0 and cur_ln != prev_ln + 1:
                        break
                    prev_ln = cur_ln
                    next_line = additions[k].get('content', '')
                    next_stripped = next_line.lstrip(' \t')
                    if not next_stripped or _is_comment_line(next_line, is_python=is_python):
                        continue
                    if len(next_line) - len(next_stripped) <= if_indent:
                        break
                    next_code = code_by_idx.get(k) if is_python else _strip_strings_and_comment(
                        next_line, is_python=False
                    )
                    if next_code is None:
                        next_code = _strip_strings_and_comment(next_line, is_python=is_python)
                    if subscript_re.search(next_code):
                        return False
                return True

            # Multiline Pattern 4 (`insert(0, ...)` / `pop(0)`): verify call is outside strings/comments
            return re.search(
                r'[\w.]+\.(?:insert\s*\(\s*0\s*,|pop\s*\(\s*0\s*\))',
                end_code,
                re.IGNORECASE,
            ) is not None

        # Single-line patterns (`in [... for ...]` and `in list(...)`): verify in code outside strings
        code = code_by_idx.get(idx) if is_python else _strip_strings_and_comment(
            start_line, is_python=False
        )
        if code is None:
            code = _strip_strings_and_comment(start_line, is_python=is_python)
        code_match = re.search(pattern, code, re.IGNORECASE)
        if code_match is None:
            return False

        # Reject `for x in list(...)` / `[f(x) for x in list(...)]` loop headers.
        clause_tail = _LIST_OP_CLAUSE_SPLIT_RE.split(code[:code_match.start()])[-1]
        if _LIST_OP_FOR_TARGET_RE.search(clause_tail):
            return False
        return True

    @staticmethod
    def _valid_blocking_io_match(
        additions: list[dict[str, Any]],
        idx: int,
        pattern: str,
        *,
        is_python: bool,
        code_by_idx: dict[int, str],
    ) -> bool:
        line = additions[idx].get('content', '')
        if _is_comment_line(line, is_python=is_python):
            return False
        code = code_by_idx.get(idx) if is_python else _strip_strings_and_comment(
            line, is_python=False
        )
        if code is None:
            code = _strip_strings_and_comment(line, is_python=is_python)
        if _SYNC_IN_ASYNC_OFFLOAD_RE.search(code):
            return False
        return re.search(pattern, code, re.IGNORECASE) is not None

    @classmethod
    def _analyze_python_context(
        cls,
        additions: list[dict[str, Any]],
        *,
        hunks: Any = None,
    ) -> tuple[set[int], dict[int, str], set[int]]:
        """Walk Python scopes and multiline strings across hunks or additions.

        Returns ``(sync_in_async_indices, code_by_idx, docstring_indices)``.
        """
        flagged: set[int] = set()
        code_by_idx: dict[int, str] = {}
        docstring_indices: set[int] = set()

        line_to_idx: dict[int, int] = {}
        for idx, add in enumerate(additions):
            line_no = add.get('line_number', 0)
            if line_no and line_no not in line_to_idx:
                line_to_idx[line_no] = idx

        use_hunks = (
            bool(hunks)
            and bool(line_to_idx)
            and all(hasattr(h, 'new_start') and hasattr(h, 'lines') for h in hunks)
        )
        if use_hunks:
            for hunk in hunks:
                lines_seq: list[tuple[str, int, bool]] = []
                header = getattr(hunk, 'header', '') or ''
                cur_line = hunk.new_start
                for raw in hunk.lines:
                    if raw.startswith(('\\', '-')):
                        continue
                    is_add = raw.startswith('+')
                    content = raw[1:] if raw.startswith(('+', ' ')) else raw
                    lines_seq.append((content, cur_line, is_add))
                    cur_line += 1
                initial_stack: list[tuple[str, int]] = []
                if _ASYNC_DEF_RE.match(header.lstrip()):
                    initial_stack.append(('async_def', 0))
                cls._walk_python_scopes(
                    lines_seq,
                    initial_stack,
                    lambda _pos, line_no: line_to_idx.get(line_no),
                    flagged,
                    code_by_idx,
                    docstring_indices,
                )
            return flagged, code_by_idx, docstring_indices

        lines_seq = [
            (add.get('content', ''), add.get('line_number', 0), True)
            for add in additions
        ]
        idx_map = {i: i for i in range(len(additions))}
        cls._walk_python_scopes(
            lines_seq,
            [],
            lambda pos, _line_no: idx_map.get(pos),
            flagged,
            code_by_idx,
            docstring_indices,
        )
        return flagged, code_by_idx, docstring_indices

    @classmethod
    def _walk_python_scopes(
        cls,
        lines_seq: list[tuple[str, int, bool]],
        initial_stack: list[tuple[str, int]],
        resolve_idx: Any,
        flagged: set[int],
        code_by_idx: dict[int, str],
        docstring_indices: set[int],
    ) -> None:
        scope_stack = list(initial_stack)
        in_sig = False
        sig_paren_depth = 0
        str_state: tuple[str, bool] | None = None
        expr_paren_depth = 0
        prev_line_no: int | None = None

        for pos, (content, line_no, is_add) in enumerate(lines_seq):
            if (
                prev_line_no is not None
                and line_no > 0
                and prev_line_no > 0
                and line_no != prev_line_no + 1
            ):
                scope_stack.clear()
                in_sig = False
                sig_paren_depth = 0
                str_state = None
                expr_paren_depth = 0
            prev_line_no = line_no

            target_idx = resolve_idx(pos, line_no) if is_add else None
            entered_str = str_state is not None
            code_only, str_state, is_docstring_only = _scan_python_line(content, str_state)
            if target_idx is not None:
                code_by_idx[target_idx] = code_only
                if is_docstring_only:
                    docstring_indices.add(target_idx)

            code_stripped = code_only.strip()
            if not code_stripped or (entered_str and code_stripped == '""'):
                continue

            if in_sig:
                body_after, sig_paren_depth = _extract_def_body(code_stripped, sig_paren_depth)
                if body_after is not None:
                    in_sig = False
                    if body_after:
                        if is_add and scope_stack and scope_stack[-1][0] == 'async_def':
                            if _matches_sync_call(body_after) and target_idx is not None:
                                flagged.add(target_idx)
                        scope_stack.pop()
                continue

            # Inside an open multiline expression `( ... )`, keep the enclosing function scope
            # even if a continuation line happens to sit at a lower indent.
            was_in_expr = expr_paren_depth > 0
            expr_paren_depth = max(
                0,
                expr_paren_depth
                + sum(code_only.count(ch) for ch in '([{')
                - sum(code_only.count(ch) for ch in ')]}'),
            )

            stripped_ws = content.lstrip(' \t')
            indent = len(content) - len(stripped_ws)
            if not was_in_expr:
                while scope_stack and scope_stack[-1][1] >= indent:
                    scope_stack.pop()

            if _ASYNC_DEF_RE.match(stripped_ws):
                body_after, sig_paren_depth = _extract_def_body(code_stripped)
                if body_after:
                    if is_add and _matches_sync_call(body_after) and target_idx is not None:
                        flagged.add(target_idx)
                    continue
                scope_stack.append(('async_def', indent))
                in_sig = body_after is None
                expr_paren_depth = 0
                continue

            if _SYNC_DEF_RE.match(stripped_ws):
                body_after, sig_paren_depth = _extract_def_body(code_stripped)
                if body_after:
                    continue
                scope_stack.append(('sync_def', indent))
                in_sig = body_after is None
                expr_paren_depth = 0
                continue

            if not is_add or not scope_stack or scope_stack[-1][0] != 'async_def':
                continue

            if _matches_sync_call(code_stripped) and target_idx is not None:
                flagged.add(target_idx)

    @staticmethod
    def _is_unbounded_record_load(
        additions: list[dict[str, Any]],
        start_idx: int,
        end_idx: int,
        matched_text: str,
        local_start: int,
        local_end: int,
        *,
        is_python: bool,
        code_by_idx: dict[int, str],
        docstring_indices: set[int],
    ) -> bool:
        if start_idx in docstring_indices or end_idx in docstring_indices:
            return False

        start_line = additions[start_idx].get('content', '')
        end_line = additions[end_idx].get('content', '')
        if _is_comment_line(start_line, is_python=is_python) or _is_inline_comment_match(
            start_line, local_start, is_python=is_python
        ):
            return False

        if re.match(r'select\s+\*', matched_text, re.IGNORECASE):
            if _SQL_TOP_RE.search(start_line[:local_start]):
                return False
            tail = end_line[local_end:]
            if _SQL_BOUND_RE.search(tail):
                return False
            if ';' in tail:
                return True

            stripped_end = end_line.rstrip()
            has_quotes = any(q in end_line for q in ('"', "'", '`'))
            unclosed_quote = (
                end_line.count('`') % 2 == 1
                or end_line.count('"""') % 2 == 1
                or end_line.count("'''") % 2 == 1
            )
            may_continue = (
                stripped_end.endswith(('\\', '+'))
                or unclosed_quote
                or end_line.count('(') > end_line.count(')')
                or not has_quotes
            )
            prev_ln = additions[end_idx].get('line_number', 0)
            for k in range(end_idx + 1, min(len(additions), end_idx + 8)):
                cur_ln = additions[k].get('line_number', 0)
                if prev_ln > 0 and cur_ln > 0 and cur_ln != prev_ln + 1:
                    break
                prev_ln = cur_ln
                next_line = additions[k].get('content', '')
                next_stripped = next_line.strip()
                if not next_stripped:
                    break
                if _SQL_CONT_START_RE.match(next_stripped):
                    return False
                is_quoted_cont = next_stripped.startswith(_QUOTED_CONT_PREFIXES)
                if (may_continue or is_quoted_cont) and _SQL_BOUND_RE.search(next_stripped):
                    return False
                if not may_continue and not is_quoted_cont:
                    break
                if (
                    next_stripped.count('"""') % 2 == 1
                    or next_stripped.count("'''") % 2 == 1
                    or ';' in next_stripped
                ):
                    break
            return True

        # ORM patterns (.objects.all(), .objects.filter(), .query(...).all())
        if is_python:
            start_code = code_by_idx.get(start_idx, '')
            if not re.search(r'\.(?:objects|query)\b', start_code, re.IGNORECASE):
                return False

        if _ORM_BOUND_RE.search(end_line[local_end:]):
            return False
        if '.query' in matched_text.lower():
            if _QUERY_PRE_BOUND_RE.search(start_line[:local_start]):
                return False

        prev_ln = additions[end_idx].get('line_number', 0)
        for k in range(end_idx + 1, min(len(additions), end_idx + 4)):
            cur_ln = additions[k].get('line_number', 0)
            if prev_ln > 0 and cur_ln > 0 and cur_ln != prev_ln + 1:
                break
            prev_ln = cur_ln
            next_stripped = additions[k].get('content', '').strip()
            if not next_stripped.startswith(('.', '[')):
                break
            if _ORM_BOUND_RE.search(next_stripped):
                return False
        return True
