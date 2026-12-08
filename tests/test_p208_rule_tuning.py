"""Regression tests for P2-08 rule tuning and docs/test false-positive suppression."""

import asyncio

import pytest

from app.models.analysis import Severity
from app.utils.diff_parser import DiffParser
from app.utils.performance_rules import PerformanceChecker
from app.utils.rule_filters import should_skip_rule_checks
from app.utils.security_rules import SecurityChecker
from evals import harness
from evals.dataset import load_cases


def _changes(filename: str, lines: list[str], start: int = 10) -> list[dict]:
    return [
        {
            "filename": filename,
            "additions": [
                {"line_number": start + idx, "content": content}
                for idx, content in enumerate(lines)
            ],
        }
    ]


def _rule_names(findings) -> list[str]:
    names = []
    for finding in findings:
        # Description format: "Performance pattern '<rule>' detected..."
        parts = finding.description.split("'")
        if len(parts) >= 2:
            names.append(parts[1])
    return names


class TestNonCodeAndTestFileFiltering:
    @pytest.mark.parametrize(
        "filename",
        [
            "docs/contributing.md",
            "README.md",
            "CHANGELOG.rst",
            "notes.txt",
            "docs/guide.adoc",
            "docs/extra.markdown",
            "docs/page.mdx",
            "docs/manual.asciidoc",
            "README",
            "LICENSE",
            "CONTRIBUTING",
            "evals/cases/py-command-injection.diff",
            "patches/fix.patch",
            "tests/test_p203_inline_review.py",
            "tests/test_security_rules.py",
            "tests/helpers/fixtures.py",
            "pkg/tests/unit.py",
            "test/unit_helper.py",
            "test_something.py",
            "pkg/auth_test.py",
            "internal/export/orders_test.go",
            "src/utils/parser.test.ts",
            "src/utils/parser.spec.ts",
            "src/components/Button.test.tsx",
            "src/components/Button.spec.jsx",
            "src/__tests__/login.js",
            "src/__fixtures__/users.py",
            "internal/testdata/queries.sql",
            "spec/models/user_spec.rb",
            "conftest.py",
            "myapp/tests.py",
            "src/test/java/shop/OrderRepositoryTest.java",
            "src/OrderRepositoryTests.java",
            "src/OrderIT.java",
            "tests\\win_test.py",
        ],
    )
    def test_skips_docs_diffs_and_test_files(self, filename):
        assert should_skip_rule_checks(filename) is True
        sec_code = 'API_KEY = "sk_live_1234567890abcdef"\neval(user_input)\nyaml.load(data)\n'
        perf_code = 'time.sleep(5)\nUser.objects.all()\n'
        assert SecurityChecker.check(sec_code, "python", filename) == []
        assert SecurityChecker.check_file_content(filename, sec_code) == []
        assert PerformanceChecker.check(_changes(filename, perf_code.splitlines())) == []
        assert PerformanceChecker.check_file_content(filename, perf_code) == []

    @pytest.mark.parametrize(
        "filename",
        [
            "unknown",
            "",
            "app/attestation.py",
            "app/latest_report.py",
            "app/contest.py",
            "app/specification_parser.py",
            "src/main/java/shop/Latest.java",
            "src/main/java/shop/Contest.java",
            "app/calculator.py",
        ],
    )
    def test_does_not_skip_production_files_with_test_substring(self, filename):
        assert should_skip_rule_checks(filename) is False
        assert len(SecurityChecker.check("eval(user_input)", "python", filename or None)) == 1
        assert len(PerformanceChecker.check(_changes(filename or "a.py", ["time.sleep(5)"]))) == 1

    def test_diff_fixture_eval_inside_test_file_is_not_flagged(self):
        diff = "\n".join(
            [
                "diff --git a/tests/test_p203_inline_review.py b/tests/test_p203_inline_review.py",
                "--- a/tests/test_p203_inline_review.py",
                "+++ b/tests/test_p203_inline_review.py",
                "@@ -210,1 +210,4 @@",
                '+                "diff --git a/app/a.py b/app/a.py",',
                '+                "+    eval(user_input)",',
                '+                "API_KEY = \\"sk_live_1234567890abcdef\\"",',
            ]
        )
        parsed = DiffParser.parse(diff)
        file_changes = [{"filename": d.filename, "additions": d.additions, "hunks": d.hunks} for d in parsed]
        assert SecurityChecker.check(file_changes) == []
        assert PerformanceChecker.check(file_changes) == []


class TestInefficientListOperationsTuning:
    @pytest.mark.parametrize(
        "lines",
        [
            ['return status in ["delivered", "cancelled", "refunded"]'],
            ['if role in ("admin", "owner", "editor"):'],
            ['if code in {200, 201, 204}:'],
            ['for order in orders:', '    if order.status in ["delivered", "cancelled"]:', '        pass'],
            ['if user_id in groups[group_name]:'],
            ['for item in items:', '    if item in seen:', '        continue'],
            ['for item in items:', '    if item in valid_id_set:', '        continue'],
            ['for item in items:', '    if item in user_dict:', '        continue'],
            ['# if x in list(records):'],
            ['for x in list(items):', '    pass'],
            ['for a, b in list(pairs):', '    pass'],
            ['for (a, b) in list(pairs):', '    pass'],
            ['for x in [y for y in items]:', '    pass'],
            ['names = [f(x) for x in list(items)]'],
            ['logger.info("avoid x in list(items)")'],
            ['logger.info("avoid y in [u.id for u in users]")'],
            ['for item in items:', '    logger.info("avoid items.insert(0, x)")'],
            ['    for x in items: pass', '    if y in other:', '        pass'],
            ['for item in items:', '    if item in by_severity:', '        pass'],
            ['for item in items:', '    if item in by_impact:', '        pass'],
            ['for item in items:', '    if item in by_category:', '        pass'],
            ['for item in items:', '    if item in known_files:', '        pass'],
            ['for key in keys:', '    if key in counts:', '        counts[key] += 1'],
            ['for key in keys:', '    if key in self.counts:', '        self.counts[key] += 1'],
        ],
    )
    def test_clean_membership_and_set_lookups_do_not_fire(self, lines):
        findings = PerformanceChecker.check(_changes("shop/states.py", lines))
        assert "inefficient_list_operations" not in _rule_names(findings)

    def test_disconnected_hunks_do_not_trigger_loop_list_op(self):
        changes = [
            {
                "filename": "shop/states.py",
                "additions": [
                    {"line_number": 10, "content": "for item in items:"},
                    {"line_number": 50, "content": "    if item in existing_items:"},
                ],
            }
        ]
        findings = PerformanceChecker.check(changes)
        assert "inefficient_list_operations" not in _rule_names(findings)

    @pytest.mark.parametrize(
        "lines",
        [
            ['for item in items:', '    if item in existing_items:', '        duplicates.append(item)'],
            ['for user in users:', '    if user.id not in self.blocked_users:', '        keep.append(user)'],
            ['if user_id in [u.id for u in users]:'],
            ['if idx // 2 in [x for x in items]:'],
            ['if (a // b) in list(items):'],
            ['res = [x for x in items if x in list(other)]'],
            ['if key in list(records):'],
            ['for item in items:', '    result.insert(0, item)'],
            ['for _ in range(n):', '    queue.pop(0)'],
        ],
    )
    def test_real_inefficient_list_operations_still_fire(self, lines):
        findings = PerformanceChecker.check(_changes("shop/filter.py", lines))
        assert "inefficient_list_operations" in _rule_names(findings)


class TestSynchronousInAsyncTuning:
    def test_aiofiles_and_anyio_do_not_fire(self):
        lines = [
            "import aiofiles",
            "async def read_template(location):",
            '    async with aiofiles.open(location, encoding="utf-8") as handle:',
            "        return await handle.read()",
            "async def read_anyio(path):",
            "    async with await anyio.open_file(path) as handle:",
            "        return await handle.read()",
        ]
        assert PerformanceChecker.check(_changes("mail/templates.py", lines)) == []

    def test_sync_helper_after_or_nested_in_async_does_not_fire(self):
        lines = [
            "async def fetch_async():",
            '    return await client.get("/ok")',
            "",
            "def read_sync(path):",
            "    with open(path) as handle:",
            "        return handle.read()",
            "",
            "async def process_with_nested_helper(path):",
            "    def _read_local():",
            "        with open(path) as handle:",
            "            return handle.read()",
            "    return await asyncio.to_thread(_read_local)",
        ]
        findings = PerformanceChecker.check(_changes("app/worker.py", lines))
        assert "synchronous_in_async" not in _rule_names(findings)

    def test_offloaded_and_string_or_comment_calls_do_not_fire(self):
        lines = [
            "async def safe_calls(loop, path, logger):",
            "    await asyncio.to_thread(open, path)",
            "    await loop.run_in_executor(None, time.sleep, 1)",
            '    await asyncio.to_thread(lambda: requests.get("https://example.com"))',
            '    logger.info("Do not call time.sleep(1) or open(path) here")',
            '    """Example docstring: open(path) or time.sleep(1)"""',
            "    # time.sleep(1)",
        ]
        assert PerformanceChecker.check(_changes("app/safe.py", lines)) == []

    def test_non_adjacent_hunks_do_not_bleed_async_scope(self):
        changes = [
            {
                "filename": "app/mixed.py",
                "additions": [
                    {"line_number": 10, "content": "async def top():"},
                    {"line_number": 11, "content": "    return 1"},
                    {"line_number": 80, "content": "    with open('data.txt') as f:"},
                    {"line_number": 81, "content": "        return f.read()"},
                ],
            }
        ]
        assert PerformanceChecker.check(changes) == []

    def test_context_sync_def_between_additions_closes_async_scope(self):
        diff = "\n".join(
            [
                "diff --git a/app/svc.py b/app/svc.py",
                "--- a/app/svc.py",
                "+++ b/app/svc.py",
                "@@ -1,6 +1,7 @@",
                " async def fetch():",
                "     return await get()",
                " def helper():",
                "+    with open('local.txt') as f:",
                "+        return f.read()",
            ]
        )
        parsed = DiffParser.parse(diff)
        file_changes = [{"filename": d.filename, "additions": d.additions, "hunks": d.hunks} for d in parsed]
        assert PerformanceChecker.check(file_changes) == []

    @pytest.mark.parametrize(
        "lines, expected_line",
        [
            (["async def wait():", "    time.sleep(1)"], 11),
            (["async def fetch(url):", "    return requests.get(url)"], 11),
            (
                [
                    "async def load(",
                    "    path: str,",
                    ") -> str:",
                    "    with open(path) as f:",
                    "        return f.read()",
                ],
                13,
            ),
            (["async def inline_wait(x: int) -> None: time.sleep(1)"], 10),
        ],
    )
    def test_real_sync_calls_in_async_fire_once_without_duplicate_blocking_io(
        self, lines, expected_line
    ):
        findings = PerformanceChecker.check(_changes("app/async_jobs.py", lines, start=10))
        assert len(findings) == 1
        assert _rule_names(findings) == ["synchronous_in_async"]
        assert findings[0].line_number == expected_line
        assert findings[0].severity == Severity.HIGH

    def test_sync_blocking_io_still_fires_outside_async_def(self):
        findings = PerformanceChecker.check(_changes("app/sync.py", ["def wait():", "    time.sleep(1)"]))
        assert _rule_names(findings) == ["blocking_io"]
        assert findings[0].line_number == 11

    def test_triple_quotes_in_strings_and_comments_do_not_swallow_async_body(self):
        lines = [
            "async def work():",
            '    note = \'Use """ for docs\'',
            '    # see """',
            "    time.sleep(1)",
        ]
        findings = PerformanceChecker.check(_changes("app/notes.py", lines, start=10))
        assert _rule_names(findings) == ["synchronous_in_async"]
        assert findings[0].line_number == 13

    def test_sync_call_before_opening_triple_quote_still_fires(self):
        lines = [
            "async def work():",
            '    time.sleep(1); s = """',
            "    requests.get('https://example.com')",
            '    """',
        ]
        findings = PerformanceChecker.check(_changes("app/inline_doc.py", lines, start=10))
        assert _rule_names(findings) == ["synchronous_in_async"]
        assert [f.line_number for f in findings] == [11]

    def test_multiline_docstring_ignores_blocking_io_and_orm_text(self):
        lines = [
            "async def documented():",
            '    """Example usage:',
            "    time.sleep(5)",
            '    requests.get("https://example.com")',
            "    User.objects.all()",
            "    SELECT * FROM users",
            '    """',
            "    return 1",
        ]
        assert PerformanceChecker.check(_changes("app/docs_inside.py", lines)) == []

    def test_col0_closing_multiline_string_inside_async_def_keeps_scope(self):
        lines = [
            "async def build_prompt():",
            '    prompt = """line 1',
            "line 2",
            '"""',
            "    time.sleep(1)",
        ]
        findings = PerformanceChecker.check(_changes("app/prompt.py", lines, start=10))
        assert _rule_names(findings) == ["synchronous_in_async"]
        assert findings[0].line_number == 14

    def test_hunk_header_async_def_does_not_bleed_into_module_level_code(self):
        diff = "\n".join(
            [
                "diff --git a/app/mod.py b/app/mod.py",
                "--- a/app/mod.py",
                "+++ b/app/mod.py",
                "@@ -10,3 +10,5 @@ async def handle():",
                "     await step()",
                "+    requests.get('https://example.com')",
                "+",
                "+with open('local.txt') as f:",
                "+    data = f.read()",
            ]
        )
        parsed = DiffParser.parse(diff)
        file_changes = [{"filename": d.filename, "additions": d.additions, "hunks": d.hunks} for d in parsed]
        findings = PerformanceChecker.check(file_changes)
        assert _rule_names(findings) == ["synchronous_in_async"]
        assert findings[0].line_number == 11


class TestLoadingAllRecordsTuning:
    @pytest.mark.parametrize(
        "lines",
        [
            ['valid = (df["score"] > 0).all()'],
            ["all_ok = mask.all()"],
            ["users = session.execute(select(User).limit(25)).scalars().all()"],
            ["users = session.query(User).limit(50).all()"],
            ["users = session.query(User).filter(User.active.is_(True)).all()"],
            ['posts = Post.objects.all()[:100]'],
            ['posts = Post.objects.all().order_by("-created")[:100]'],
            ["total = Post.objects.all().count()"],
            ["has_any = Post.objects.all().exists()"],
            ["for post in Post.objects.all().iterator():"],
            ["posts = (", "    Post.objects.all()", '    .order_by("-created")[:100]', ")"],
            ["users = User.objects.filter(active=True)"],
            ["count = User.objects.filter().count()"],
            ["users = (", "    User.objects.filter()", "    .filter(active=True)", ")"],
            ['cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))'],
            ['cursor.execute("SELECT * FROM users LIMIT 50")'],
            ['cursor.execute("SELECT TOP 100 * FROM users")'],
            ['sql = """', "    SELECT * FROM users", "    WHERE active = true", "    LIMIT 50", '"""'],
            ['sql = (', '    "SELECT * FROM users"', '    " WHERE active = true"', ")"],
            [
                "sql = (",
                '    "SELECT * FROM users "',
                '    "ORDER BY created_at DESC "',
                '    "WHERE active = true "',
                '    "LIMIT 50"',
                ")",
            ],
            [
                "sql = (",
                '    "SELECT * FROM users "',
                '    r"ORDER BY id "',
                '    f"WHERE tenant = {tenant}"',
                ")",
            ],
            ['const rows = await db.query(`', "    SELECT * FROM users", "    WHERE org_id = $1", "`, [orgId]);"],
            ["# User.objects.all()"],
            ["-- SELECT * FROM users"],
            ['logger.info("Avoid User.objects.all()")'],
        ],
    )
    def test_clean_and_bounded_queries_do_not_fire(self, lines):
        findings = PerformanceChecker.check(_changes("app/repo.py", lines))
        assert "loading_all_records" not in _rule_names(findings)

    def test_js_inline_comment_suppresses_loading_all_records(self):
        findings = PerformanceChecker.check(
            _changes("app/repo.js", ['x = 1; // db.query("SELECT * FROM users")'])
        )
        assert "loading_all_records" not in _rule_names(findings)

    @pytest.mark.parametrize(
        "lines",
        [
            ["users = User.objects.all()"],
            ["users = list(User.objects.all())"],
            ["users = User.objects.filter()"],
            ["users = session.query(User).all()"],
            ['rows = cursor.execute("SELECT * FROM users").fetchall()'],
            [
                'cursor.execute("SELECT * FROM users")',
                'cursor.execute("SELECT id FROM orders WHERE id = 1")',
            ],
            [
                'cursor.execute("""SELECT * FROM users""").fetchall()',
                'cursor.execute("SELECT id FROM orders WHERE id = 1")',
            ],
            ['sql = """', "    SELECT * FROM users", '"""'],
            ['x = 1 // 2; cursor.execute("SELECT * FROM users")'],
            ["SELECT * FROM audit_logs;"],
        ],
    )
    def test_unbounded_queries_still_fire(self, lines):
        findings = PerformanceChecker.check(_changes("app/repo.py", lines))
        assert "loading_all_records" in _rule_names(findings)


class TestEvalRegressionChecks:
    def test_previously_failing_clean_cases_now_pass_and_tps_hold(self):
        target_ids = [
            "clean-docs-security-notes",
            "clean-py-async-file",
            "clean-py-literal-membership",
            "py-blocking-sleep-async",
            "py-n-plus-one",
            "py-sql-injection",
            "py-unsafe-yaml",
            "py-command-injection",
            "py-hardcoded-secret",
            "py-weak-password-hash",
            "js-eval-user-input",
            "js-xss-innerhtml",
        ]
        cases = load_cases(only=target_ids)
        results = asyncio.run(harness.run_cases(cases, "rules"))
        by_id = {r.score.outcome.case_id: r for r in results}

        for cid in target_ids:
            assert by_id[cid].score.passed, (cid, by_id[cid].score)
            assert by_id[cid].score.fp == 0, cid

    def test_single_line_docstring_mentioning_select_star_is_ignored(self):
        code = (
            "def list_users():\n"
            '    """Avoid SELECT * FROM users in production queries."""\n'
            "    return []\n"
        )
        assert PerformanceChecker.check_file_content("app/repo.py", code) == []
