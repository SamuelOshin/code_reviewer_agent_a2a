"""Optional review tracing to Langfuse (P3-05, D-20). Off by default.

This is the only app module that imports Langfuse. With tracing off, every helper here
does nothing and the package need not be installed (`uv sync --extra tracing`).

What leaves the machine when tracing is on:

- always: repository, PR number, review status, verdict, finding counts, model names,
  token counts, cost and timings;
- only with `LANGFUSE_CAPTURE_CONTENT=true`: prompts, which contain the PR's code, and
  model output.

Spans go through a tracer provider of our own, never the global one, so other
instrumented libraries in the process cannot leak into the project.
"""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from app.core.exceptions import ConfigurationError

logger = logging.getLogger(__name__)

# Pydantic AI reports the price of a request here; Langfuse reads the other name. Without
# the copy, Langfuse prices from its own model table, which has no entry for many
# gateway model ids, and its cost would disagree with the review's.
_COST_REPORTED = "operation.cost"
_COST_READ = "gen_ai.usage.cost"


@dataclass(frozen=True)
class Tracer:
    """A connected Langfuse client and what it may record."""

    client: Any  # langfuse.Langfuse
    provider: Any  # opentelemetry.sdk.trace.TracerProvider
    capture_content: bool

    def flush(self) -> None:
        """Send what is queued. A tracing outage must not fail a finished review."""
        try:
            self.client.flush()
        except Exception as e:
            logger.warning(f"Could not send traces: {type(e).__name__}")


_active: Tracer | None = None
_suppressed: ContextVar[bool] = ContextVar("tracing_suppressed", default=False)


def _copy_cost(*, params: Any) -> Any:
    from langfuse.types import MaskOtelSpansResult, OtelSpanPatch

    return MaskOtelSpansResult(
        span_patches={
            key: OtelSpanPatch(set_attributes={_COST_READ: span.attributes[_COST_REPORTED]})
            for key, span in params.spans.items()
            if _COST_REPORTED in span.attributes
        }
    )


def build_tracer(
    settings: Any, *, capture_content: bool | None = None, span_exporter: Any = None
) -> Tracer:
    """Connect to Langfuse from settings. `span_exporter` lets tests stay offline."""
    if not (settings.LANGFUSE_PUBLIC_KEY and settings.LANGFUSE_SECRET_KEY):
        raise ConfigurationError(
            "Tracing needs LANGFUSE_PUBLIC_KEY and LANGFUSE_SECRET_KEY. Create them in the "
            "Langfuse project settings and put them in .env."
        )
    try:
        from langfuse import Langfuse
        from opentelemetry.sdk.trace import TracerProvider
    except ImportError:
        raise ConfigurationError(
            "Tracing needs the optional Langfuse package: uv sync --extra tracing"
        ) from None
    provider = TracerProvider()
    client = Langfuse(
        public_key=settings.LANGFUSE_PUBLIC_KEY,
        secret_key=settings.LANGFUSE_SECRET_KEY,
        base_url=settings.LANGFUSE_BASE_URL,
        environment=settings.ENVIRONMENT.lower(),
        tracer_provider=provider,
        span_exporter=span_exporter,
        mask_otel_spans=_copy_cost,
    )
    if capture_content is None:
        capture_content = settings.LANGFUSE_CAPTURE_CONTENT
    return Tracer(client=client, provider=provider, capture_content=capture_content)


def set_tracer(tracer: Tracer | None) -> None:
    global _active
    _active = tracer


def configure_tracing(settings: Any) -> Tracer | None:
    """Turn tracing on for this process if `LANGFUSE_ENABLED` is set."""
    set_tracer(build_tracer(settings) if settings.LANGFUSE_ENABLED else None)
    return _active


def current_tracer() -> Tracer | None:
    """The tracer to record with here, or None when tracing is off or suppressed."""
    return None if _suppressed.get() else _active


@contextmanager
def suppress_tracing() -> Iterator[None]:
    """Record nothing inside this block."""
    token = _suppressed.set(True)
    try:
        yield
    finally:
        _suppressed.reset(token)


class ReviewSpan:
    """The root span of one review, or nothing when tracing is off."""

    def __init__(self, span: Any = None):
        self._span = span

    def finish(self, result: Any) -> None:
        """Record the outcome as counts and labels, never finding text."""
        if self._span is None:
            return
        outcome = {
            "repository": result.repository,
            "pr_number": result.pr_number,
            "status": result.status.value,
            "risk_level": result.risk_level.value,
            "recommendation": result.approval_recommendation.value,
            "security_findings": len(result.security_findings),
            "performance_findings": len(result.performance_findings),
            "best_practice_findings": len(result.best_practice_findings),
            "findings_dropped_by_verifier": result.llm_findings_dropped_by_verifier,
            "input_tokens": result.llm_input_tokens,
            "output_tokens": result.llm_output_tokens,
            "cost_usd": result.llm_total_cost_usd,
        }
        self._span.update(output=outcome)


@contextmanager
def trace_review() -> Iterator[ReviewSpan]:
    """Group every model call of one PR review under one trace."""
    tracer = current_tracer()
    if tracer is None:
        yield ReviewSpan()
        return
    failure: BaseException | None = None
    with tracer.client.start_as_current_observation(name="pr-review", as_type="agent") as span:
        try:
            yield ReviewSpan(span)
        except BaseException as e:
            # Raised again outside the span: left alone, the SDK would record the message
            # and stack trace, which are not ours to vouch for (P1-08)
            failure = e
            span.update(level="ERROR", status_message=type(e).__name__)
    if failure is not None:
        raise failure
