"""Reproducible guardrail evaluation harness and Pareto SVG generator."""

from __future__ import annotations

import importlib
from typing import Any

from guardrail_toolkit.eval.metrics import (
    EvalMetrics,
    compute_metrics,
    compute_pareto_frontier,
    load_historical_bedrock_metrics,
    percentile,
    sha256_file,
)
from guardrail_toolkit.eval.pareto_svg import (
    PROVENANCE_FOOTER_TEXT,
    SVG_HEIGHT,
    SVG_WIDTH,
    generate_pareto_svg,
)
from guardrail_toolkit.eval.report import (
    REPORT_SCHEMA_VERSION,
    SUITE_DISPLAY_TITLES,
    write_eval_json,
    write_eval_markdown,
)

_RUNNER_EXPORTS: frozenset[str] = frozenset(
    {
        "discover_live_backends",
        "format_summary_table",
        "run_live_eval",
        "run_offline_eval",
    }
)


def __getattr__(name: str) -> Any:
    """Lazily expose runner helpers so ``python -m guardrail_toolkit.eval.runner`` emits no RuntimeWarning."""
    if name in _RUNNER_EXPORTS:
        runner_mod = importlib.import_module("guardrail_toolkit.eval.runner")
        return getattr(runner_mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "EvalMetrics",
    "PROVENANCE_FOOTER_TEXT",
    "REPORT_SCHEMA_VERSION",
    "SUITE_DISPLAY_TITLES",
    "SVG_HEIGHT",
    "SVG_WIDTH",
    "compute_metrics",
    "compute_pareto_frontier",
    "discover_live_backends",
    "format_summary_table",
    "generate_pareto_svg",
    "load_historical_bedrock_metrics",
    "percentile",
    "run_live_eval",
    "run_offline_eval",
    "sha256_file",
    "write_eval_json",
    "write_eval_markdown",
]
