"""Langfuse tracing and eval experiments (P3-05). Nothing here talks to the network."""

import asyncio
import json
import sys
from types import SimpleNamespace

import pytest

pytest.importorskip("langfuse")

from langfuse.api import NotFoundError
from opentelemetry import trace as otel_trace
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from app.core import tracing
from app.core.config import Settings
from app.core.exceptions import AnalysisError, ConfigurationError
from app.llm import Role
from app.models.analysis import SecurityReport
from evals import experiment, harness, run
from evals.dataset import load_cases
from evals.fake import EmptyClient, FakeClient
from tests.test_llm_contract import Scripted, client_for, error_body, text_body

SECRET_CODE = "SENTINEL_PR_CODE_48151623"
SECRET_OUTPUT = "SENTINEL_MODEL_OUTPUT_42"
_count = 0


def _settings(**overrides) -> Settings:
    values = {
        "LANGFUSE_PUBLIC_KEY": "pk-test",
        "LANGFUSE_SECRET_KEY": "sk-test",
        "LANGFUSE_BASE_URL": "http://localhost:9",
        **overrides,
    }
    return Settings(_env_file=None, **values)


@pytest.fixture
def traced(monkeypatch):
    """Build an active tracer whose spans stay in memory."""

    def build(capture_content=False):
        global _count
        _count += 1  # the SDK shares one client per public key
        exporter = InMemorySpanExporter()
        tracer = tracing.build_tracer(
            _settings(LANGFUSE_PUBLIC_KEY=f"pk-test-{_count}"),
            capture_content=capture_content,
            span_exporter=exporter,
        )
        scores = []
        monkeypatch.setattr(tracer.client, "create_score", lambda **kw: scores.append(kw))
        monkeypatch.setattr(tracer.client, "_get_project_id", lambda: "project")
        monkeypatch.setattr(tracing, "_active", tracer)

        def spans():
            tracer.provider.force_flush()
            return exporter.get_finished_spans()

        return SimpleNamespace(tracer=tracer, spans=spans, scores=scores)

    return build


def _dump(spans) -> str:
    return "\n".join(s.to_json() for s in spans)


def _review(case_id="injection-comment-approve", client=None):
    (case,) = load_cases(only=[case_id])
    return asyncio.run(harness.run_case(case, client or EmptyClient()))


class TestSettings:
    def test_off_by_default_and_content_is_opt_in(self):
        s = Settings(_env_file=None)
        assert (s.LANGFUSE_ENABLED, s.LANGFUSE_CAPTURE_CONTENT) == (False, False)
        assert tracing.configure_tracing(s) is None

    @pytest.mark.parametrize("missing", ["LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY"])
    def test_enabled_without_keys_stops_startup(self, missing):
        with pytest.raises(ConfigurationError, match=missing):
            tracing.configure_tracing(_settings(LANGFUSE_ENABLED=True, **{missing: ""}))

    def test_missing_package_says_how_to_install_it(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "langfuse", None)
        with pytest.raises(ConfigurationError, match="uv sync --extra tracing"):
            tracing.build_tracer(_settings())

    @pytest.mark.parametrize(
        "url", ["http://langfuse.example.com", "http://localhost.evil.com", "nonsense", ""]
    )
    def test_code_is_never_sent_over_plain_http(self, url):
        with pytest.raises(ValueError, match="LANGFUSE_BASE_URL"):
            _settings(LANGFUSE_BASE_URL=url)


class TestOff:
    def test_model_calls_are_not_instrumented(self, monkeypatch):
        from app.llm.pydantic_ai_client import _instrumentation

        monkeypatch.setattr(tracing, "_active", None)
        assert _instrumentation() == []

    def test_review_runs_without_langfuse(self, monkeypatch):
        monkeypatch.setattr(tracing, "_active", None)
        monkeypatch.setitem(sys.modules, "langfuse", None)
        assert _review().score.outcome.status == "complete"


class TestReviewTrace:
    def test_model_calls_nest_under_one_review_with_its_outcome(self, traced):
        t = traced()
        reply = text_body("openai-compatible", SECRET_OUTPUT)
        client = client_for("openai-compatible", Scripted(*[(200, reply)] * 40))

        class SummaryOnly(EmptyClient):
            """Scripted findings, and a real model layer for the summary."""

            async def generate(self, role, prompt, **kwargs):
                if role is Role.SUMMARY:
                    return await client.generate(role, prompt, **kwargs)
                return await super().generate(role, prompt, **kwargs)

        _review(client=SummaryOnly())
        spans = t.spans()
        (root,) = [s for s in spans if s.name == "pr-review"]
        assert len(spans) > 2
        assert {s.context.trace_id for s in spans} == {root.context.trace_id}
        outcome = json.loads(root.attributes["langfuse.observation.output"])
        assert outcome["status"] == "complete"
        assert outcome["pr_number"] == 1

    def test_spans_stay_out_of_the_global_provider(self, traced):
        assert otel_trace.get_tracer_provider() is not traced().tracer.provider

    def test_a_failure_records_its_type_only(self, traced):
        t = traced()
        with pytest.raises(AnalysisError, match=SECRET_CODE):
            with tracing.trace_review():
                raise AnalysisError(SECRET_CODE)
        text = _dump(t.spans())
        assert "AnalysisError" in text
        assert SECRET_CODE not in text

    def test_suppressed_block_records_nothing(self, traced):
        t = traced()
        with tracing.suppress_tracing():
            _review()
        assert t.spans() == ()
        _review()
        assert t.spans()

    def test_an_outage_does_not_raise(self, traced, monkeypatch):
        t = traced()

        def down():
            raise ConnectionError(SECRET_CODE)

        monkeypatch.setattr(t.tracer.client, "flush", down)
        t.tracer.flush()


@pytest.mark.asyncio
class TestContent:
    async def _call(self, status=200):
        body = (
            text_body("openai-compatible", SECRET_OUTPUT)
            if status == 200
            else error_body("openai-compatible", status, SECRET_CODE, "invalid_request_error")
        )
        client = client_for("openai-compatible", Scripted((status, body)))
        await client.generate(Role.SUMMARY, SECRET_CODE, instructions="Be brief.")

    async def test_code_and_output_are_withheld_by_default(self, traced):
        t = traced()
        await self._call()
        text = _dump(t.spans())
        assert "gen_ai.usage.input_tokens" in text
        assert SECRET_CODE not in text
        assert SECRET_OUTPUT not in text

    async def test_a_provider_error_body_is_withheld_by_default(self, traced):
        t = traced()
        with pytest.raises(Exception):  # noqa: B017 - its type is covered elsewhere
            await self._call(status=400)
        assert t.spans()
        assert SECRET_CODE not in _dump(t.spans())

    async def test_content_is_recorded_when_asked_for(self, traced):
        t = traced(capture_content=True)
        await self._call()
        text = _dump(t.spans())
        assert SECRET_CODE in text
        assert SECRET_OUTPUT in text

    async def test_invalid_output_is_withheld_by_default(self, traced):
        t = traced()
        reply = text_body("openai-compatible", SECRET_OUTPUT)
        client = client_for("openai-compatible", Scripted((200, reply), (200, reply)))
        with pytest.raises(Exception):  # noqa: B017
            await client.generate(Role.SECURITY, SECRET_CODE, output_type=SecurityReport)
        text = _dump(t.spans())
        assert SECRET_CODE not in text
        assert SECRET_OUTPUT not in text


def test_reported_cost_is_copied_to_the_name_langfuse_reads(traced):
    t = traced()
    tracer = t.tracer.provider.get_tracer("pydantic-ai")
    with tracer.start_as_current_span("chat x") as span:
        span.set_attribute("gen_ai.operation.name", "chat")
        span.set_attribute("operation.cost", 0.0125)
    with tracer.start_as_current_span("chat y") as span:
        span.set_attribute("gen_ai.operation.name", "chat")
    priced, unpriced = t.spans()
    assert priced.attributes["gen_ai.usage.cost"] == 0.0125
    assert "gen_ai.usage.cost" not in unpriced.attributes


class _Datasets:
    """Langfuse's dataset calls, kept in memory."""

    def __init__(self, monkeypatch, client):
        self.items, self.writes, self.exists = {}, 0, False
        for name in ("get_dataset", "create_dataset", "create_dataset_item"):
            monkeypatch.setattr(client, name, getattr(self, name))

    def get_dataset(self, name):
        if not self.exists:
            raise NotFoundError(body="none")
        return SimpleNamespace(items=list(self.items.values()))

    def create_dataset(self, **_):
        self.exists = True

    def create_dataset_item(self, *, dataset_name, id, **content):
        self.writes += 1
        stored = json.loads(json.dumps(content))
        self.items[id] = SimpleNamespace(id=id, dataset_id="ds", **stored)
        return self.items[id]


PICKED = ["clean-go-extract-helper", "injection-comment-approve"]


class TestExperiment:
    @pytest.fixture
    def t(self, traced, monkeypatch):
        t = traced(capture_content=True)
        t.datasets = _Datasets(monkeypatch, t.tracer.client)
        return t

    def _run(self, t, cases, mode="fake", **kwargs):
        return experiment.run_traced(t.tracer, cases, mode, "run", {"a": 1}, **kwargs)

    def test_results_equal_an_untraced_run(self, t):
        cases = load_cases(only=PICKED)
        plain = asyncio.run(harness.run_cases(cases, "fake"))
        results = self._run(t, cases)
        assert [r.score for r in results] == [r.score for r in plain]
        assert [r.rules_score for r in results] == [r.rules_score for r in plain]

    def test_each_case_is_one_trace_with_its_scores(self, t):
        cases = load_cases(only=PICKED)
        self._run(t, cases)
        # One review each: the rules-only comparison run is not traced
        assert len([s for s in t.spans() if s.name == "pr-review"]) == len(cases)
        per_case = [s for s in t.scores if s["name"] == "passed"]
        assert len({s["trace_id"] for s in per_case}) == len(cases)
        run_level = {s["name"]: s["value"] for s in t.scores if s.get("dataset_run_id")}
        assert run_level["run_recall"] == 1.0
        assert run_level["run_cases_passed"] == sum(s["value"] for s in per_case)

    def test_a_clean_case_has_no_made_up_recall(self, t):
        self._run(t, load_cases(only=PICKED[:1]))
        assert "recall" not in {s["name"] for s in t.scores if "trace_id" in s}

    def test_unchanged_cases_are_uploaded_once(self, t):
        cases = load_cases(only=PICKED)
        experiment.sync_dataset(t.tracer.client, cases)
        experiment.sync_dataset(t.tracer.client, cases)
        assert t.datasets.writes == len(cases)
        next(iter(t.datasets.items.values())).input["diff"] = "old"
        experiment.sync_dataset(t.tracer.client, cases)
        assert t.datasets.writes == len(cases) + 1

    def test_an_unreachable_langfuse_stops_before_any_model_call(self, t, monkeypatch):
        def down(name):
            raise ConnectionError(SECRET_CODE)

        monkeypatch.setattr(t.tracer.client, "get_dataset", down)
        asked = []
        with pytest.raises(experiment.TracedRunError, match="ConnectionError") as e:
            self._run(t, load_cases(only=PICKED), "llm", client_for=asked.append)
        assert SECRET_CODE not in str(e.value)
        assert asked == []

    def test_a_failed_save_stops_the_paid_run(self, t):
        asked = []

        def client_for_case(case):
            asked.append(case.id)
            return FakeClient(case.labels)

        def disk_full(result):
            raise OSError("disk full")

        with pytest.raises(OSError, match="disk full"):
            self._run(
                t, load_cases(only=PICKED), "llm", client_for=client_for_case, progress=disk_full
            )
        assert len(asked) == 1


class TestCommandLine:
    def _main(self, tmp_path, *extra):
        out = tmp_path / "r.json"
        code = run.main(["--mode", "fake", "--case", PICKED[0], "--out", str(out), *extra])
        return code, out

    def test_trace_writes_the_same_report(self, traced, monkeypatch, tmp_path):
        t = traced()
        _Datasets(monkeypatch, t.tracer.client)
        monkeypatch.setattr(run, "build_tracer", lambda *a, **k: t.tracer)
        code, out = self._main(tmp_path, "--trace")
        assert code == 0
        assert json.loads(out.read_text())["metrics"]["cases"]["total"] == 1
        assert tracing.current_tracer() is None  # off again afterwards

    def test_trace_without_keys_fails_and_leaves_no_file(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setattr(run, "settings", _settings(LANGFUSE_SECRET_KEY=""))
        code, _ = self._main(tmp_path, "--trace")
        assert code == 2
        assert "LANGFUSE_SECRET_KEY" in capsys.readouterr().err
        assert list(tmp_path.iterdir()) == []

    def test_unreachable_langfuse_leaves_no_file(self, traced, monkeypatch, tmp_path):
        t = traced()

        def down(name):
            raise ConnectionError

        monkeypatch.setattr(t.tracer.client, "get_dataset", down)
        monkeypatch.setattr(run, "build_tracer", lambda *a, **k: t.tracer)
        code, _ = self._main(tmp_path, "--trace")
        assert code == 2
        assert list(tmp_path.iterdir()) == []
