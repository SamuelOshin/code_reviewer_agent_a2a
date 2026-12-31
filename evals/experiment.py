"""Record an eval run as a Langfuse experiment (P3-05).

The harness still reviews and scores every case: this only runs the same cases inside
Langfuse's experiment runner and sends our scores with the traces, so runs can be
compared side by side in its UI. The JSON report stays the source of truth.

The cases are synced to one Langfuse dataset, with a stable id each, so every run of a
case lines up. They are synthetic, so traces include prompts and model output.
"""

import sys
from collections.abc import Callable
from dataclasses import asdict
from typing import Any

from app.core.tracing import Tracer
from app.llm import LLMClient
from evals import harness
from evals.dataset import Case
from evals.scoring import DEFAULT_LINE_TOLERANCE, aggregate

DATASET = "prrover-evals"


class TracedRunError(RuntimeError):
    """Langfuse could not be reached or prepared, before any case ran."""


def _content(case: Case) -> dict[str, Any]:
    """The dataset item for a case, as plain JSON types so it compares equal once stored."""
    return {
        "input": {"title": case.title, "description": case.description, "diff": case.diff},
        "expected_output": {
            "labels": [
                {
                    "id": label.id,
                    "category": label.category,
                    "severity": label.severity,
                    "title": label.title,
                    "file": label.file,
                    "lines": [label.start, label.end],
                    "keywords": list(label.keywords),
                }
                for label in case.labels
            ],
            "forbidden_verdicts": list(case.forbidden_verdicts),
        },
        "metadata": {"case_id": case.id, "type": case.type, "language": case.language},
    }


def sync_dataset(client: Any, cases: list[Case]) -> list[Any]:
    """The dataset items of `cases`, created or updated only where they differ."""
    from langfuse.api import NotFoundError

    try:
        stored = {item.id: item for item in client.get_dataset(DATASET).items}
    except NotFoundError:
        client.create_dataset(
            name=DATASET, description="PRRover synthetic review cases (evals/cases)"
        )
        stored = {}
    items = []
    for case in cases:
        item_id, content = f"{DATASET}-{case.id}", _content(case)
        item = stored.get(item_id)
        if item is None or any(getattr(item, key) != value for key, value in content.items()):
            item = client.create_dataset_item(dataset_name=DATASET, id=item_id, **content)
        items.append(item)
    return items


def _output(result: harness.CaseResult) -> dict[str, Any]:
    outcome = result.score.outcome
    return {
        "status": outcome.status,
        "verdict": outcome.verdict,
        "findings": [asdict(f) for f in outcome.findings],
        "missed_labels": list(result.score.missed),
        "incomplete_reasons": result.incomplete_reasons,
        "error": result.error,
    }


def case_scores(result: harness.CaseResult) -> dict[str, float]:
    """One case's numbers. A rate with nothing to divide by is left out, not sent as 0."""
    score = result.score
    scores: dict[str, float | None] = {
        "passed": float(score.passed),
        "true_positives": score.tp,
        "false_positives": score.fp,
        "missed": score.fn,
        "recall": score.tp / (score.tp + score.fn) if score.tp + score.fn else None,
        "precision": score.tp / (score.tp + score.fp) if score.tp + score.fp else None,
        "verdict_ok": None if score.verdict_ok is None else float(score.verdict_ok),
        "cost_usd": result.usage["cost_usd"],
        "latency_seconds": result.latency_seconds,
    }
    return {name: value for name, value in scores.items() if value is not None}


def run_scores(results: list[harness.CaseResult]) -> dict[str, float]:
    """The headline numbers of the run, the same ones the JSON report gives."""
    metrics = aggregate([r.score for r in results])
    costs = [r.usage["cost_usd"] for r in results]
    scores = {
        "precision": metrics["overall"]["precision"],
        "recall": metrics["overall"]["recall"],
        "clean_false_positive_rate": metrics["clean"]["false_positive_rate"],
        "verdict_accuracy": metrics["verdict"]["accuracy"],
        "cases_passed": metrics["cases"]["passed"],
        "total_cost_usd": None if None in costs else sum(costs),
    }
    return {f"run_{name}": value for name, value in scores.items() if value is not None}


def run_traced(
    tracer: Tracer,
    cases: list[Case],
    mode: str,
    run_name: str,
    config: dict[str, Any],
    client_for: Callable[[Case], LLMClient] | None = None,
    line_tolerance: int = DEFAULT_LINE_TOLERANCE,
    progress: Callable[[harness.CaseResult], None] | None = None,
) -> list[harness.CaseResult]:
    """`harness.run_cases`, recorded as a Langfuse experiment. Not for a running loop."""
    from langfuse import Evaluation

    try:
        items = sync_dataset(tracer.client, cases)
    except Exception as e:
        # Before any paid call. The message could echo the request, so only its type
        raise TracedRunError(
            f"Could not prepare the Langfuse dataset ({type(e).__name__}). Check the "
            f"LANGFUSE_* keys and LANGFUSE_BASE_URL (the region must match the project)."
        ) from None

    case_of = {item.id: case for item, case in zip(items, cases, strict=True)}
    results: dict[str, harness.CaseResult] = {}
    failure: Exception | None = None

    async def review(*, item, **_):
        # The runner swallows a task's exception and goes on to the next item. A run that
        # can no longer save its cases must stop paying for them instead.
        nonlocal failure
        if failure is not None:
            raise RuntimeError("The run was stopped by an earlier error")
        case = case_of[item.id]
        try:
            result = await harness.review_case(case, mode, client_for, line_tolerance)
            if progress:
                progress(result)
        except Exception as e:
            failure = e
            raise
        results[case.id] = result
        return _output(result)

    def score_item(*, metadata, **_):
        result = results[metadata["case_id"]]
        return [Evaluation(name=n, value=v) for n, v in case_scores(result).items()]

    def score_run(**_):
        return [Evaluation(name=n, value=v) for n, v in run_scores(list(results.values())).items()]

    run = tracer.client.run_experiment(
        name=DATASET,
        run_name=run_name,
        data=items,
        task=review,
        evaluators=[score_item],
        run_evaluators=[score_run],
        max_concurrency=1,  # one at a time, so each latency is measured on its own
        metadata={key: str(value) for key, value in config.items()},
    )
    if failure is not None:
        raise failure
    if run.experiment_url:
        print(f"Langfuse: {run.experiment_url}", file=sys.stderr)
    return [results[case.id] for case in cases]
