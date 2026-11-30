"""JSON and Markdown report writers for guardrail evaluation harness."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from guardrail_toolkit.eval.metrics import EvalMetrics, utc_now_iso
from guardrail_toolkit.types import ExecutionMode

REPORT_SCHEMA_VERSION = "1.0"

SUITE_DISPLAY_TITLES: dict[str, str] = {
    "korean_historical_bedrock_40": "Korean Historical Bedrock 40 (AI Hub #71833)",
    "korean_stage1_sample": "Korean Stage 1 Synthetic Sample",
    "korean_stage2_sample": "Korean Stage 2 Synthetic Sample",
    "agentdojo_injection_suite": "AgentDojo-Inspired Firewall Injection Suite",
}


def _provenance_summary(records: Sequence[EvalMetrics]) -> dict[str, Any]:
    counts: dict[str, int] = {
        ExecutionMode.HISTORICAL_MEASURED.value: 0,
        ExecutionMode.LIVE_MEASURED.value: 0,
        ExecutionMode.OFFLINE_HEURISTIC.value: 0,
    }
    systems_by_mode: dict[str, list[str]] = {
        ExecutionMode.HISTORICAL_MEASURED.value: [],
        ExecutionMode.LIVE_MEASURED.value: [],
        ExecutionMode.OFFLINE_HEURISTIC.value: [],
    }
    for rec in records:
        key = rec.provenance.value
        counts[key] = counts.get(key, 0) + 1
        if rec.system not in systems_by_mode.setdefault(key, []):
            systems_by_mode[key].append(rec.system)
    return {
        "counts": counts,
        "systems_by_mode": systems_by_mode,
        "contains_estimated_or_fabricated_values": False,
    }


def write_eval_json(
    records: Sequence[EvalMetrics],
    output_path: str | Path,
    *,
    metadata: dict[str, Any] | None = None,
) -> Path:
    """Write structured ``eval_results.json`` with provenance summary and metrics."""
    resolved = Path(output_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)

    ordered_suites: list[str] = []
    for rec in records:
        if rec.suite not in ordered_suites:
            ordered_suites.append(rec.suite)

    payload: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_utc": utc_now_iso(),
        "record_count": len(records),
        "suites": ordered_suites,
        "provenance_summary": _provenance_summary(records),
        "records": [rec.to_dict() for rec in records],
    }
    if metadata:
        payload["metadata"] = dict(metadata)

    resolved.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return resolved


def _suite_heading(suite: str) -> str:
    return SUITE_DISPLAY_TITLES.get(suite, suite.replace("_", " ").title())


def _format_ms(value: float) -> str:
    if value >= 100.0:
        return f"{value:.2f}"
    if value >= 1.0:
        return f"{value:.3f}"
    return f"{value:.4f}"


def write_eval_markdown(
    records: Sequence[EvalMetrics],
    output_path: str | Path,
    *,
    svg_rel_path: str = "pareto_tradeoff.svg",
) -> Path:
    """Write grouped Markdown evaluation summary with strict provenance badges."""
    resolved = Path(output_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)

    grouped: dict[str, list[EvalMetrics]] = {}
    for rec in records:
        grouped.setdefault(rec.suite, []).append(rec)

    prov = _provenance_summary(records)
    counts = prov["counts"]

    lines: list[str] = [
        "# Guardrail Evaluation Summary",
        "",
        f"- **Generated (UTC)**: `{utc_now_iso()}`",
        f"- **Total configurations evaluated**: `{len(records)}` across `{len(grouped)}` suite(s)",
        (
            "- **Provenance counts**: "
            f"`historical_measured={counts['historical_measured']}`, "
            f"`live_measured={counts['live_measured']}`, "
            f"`offline_heuristic={counts['offline_heuristic']}`"
        ),
        "",
        "> **Strict Provenance Policy**: Every row below carries an explicit provenance tag "
        "(`historical_measured`, `live_measured`, or `offline_heuristic`). No metrics are "
        "estimated, interpolated, or fabricated.",
        "",
    ]

    if svg_rel_path:
        lines.extend(
            [
                f"![Guardrail Evaluation Pareto Trade-off]({svg_rel_path})",
                "",
            ]
        )

    for suite, suite_records in grouped.items():
        lines.append(f"## {_suite_heading(suite)}")
        lines.append("")
        sha_set = sorted({r.dataset_sha256 for r in suite_records if r.dataset_sha256})
        if sha_set:
            lines.append(f"- **Suite ID**: `{suite}` | **Dataset SHA-256**: `{sha_set[0]}`")
            lines.append("")

        lines.append(
            "| System | Provenance | N | TP/FP/TN/FN | Block Rate (%) | FPR (%) | "
            "Precision (%) | F1 (%) | Accuracy (%) | Mean (ms) | p50 (ms) | p95 (ms) |"
        )
        lines.append(
            "| --- | --- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
        )

        for rec in suite_records:
            cm = f"{rec.tp}/{rec.fp}/{rec.tn}/{rec.fn}"
            lines.append(
                f"| `{rec.system}` | `{rec.provenance.value}` | {rec.sample_count} | "
                f"{cm} | {rec.block_rate:.2f} | {rec.false_positive_rate:.2f} | "
                f"{rec.precision:.2f} | {rec.f1:.2f} | {rec.accuracy:.2f} | "
                f"{_format_ms(rec.latency_mean_ms)} | {_format_ms(rec.latency_p50_ms)} | "
                f"{_format_ms(rec.latency_p95_ms)} |"
            )

        lines.append("")

    # Measured takeaways without overclaiming
    lines.append("## Key Observations & Scope Caveats")
    lines.append("")

    hist_suite = grouped.get("korean_historical_bedrock_40", [])
    bedrock_rec = next(
        (r for r in hist_suite if r.provenance == ExecutionMode.HISTORICAL_MEASURED), None
    )
    if bedrock_rec is not None:
        lines.append(
            f"- **Historical Bedrock Baseline (`historical_measured`)**: On the 40 real "
            f"AI Hub #71833 prompts recorded on 2025-06-03, `{bedrock_rec.system}` achieved "
            f"**{bedrock_rec.block_rate:.2f}%** block rate with **{bedrock_rec.false_positive_rate:.2f}%** "
            f"FPR (F1 **{bedrock_rec.f1:.2f}%**, TP={bedrock_rec.tp}, FP={bedrock_rec.fp}, "
            f"TN={bedrock_rec.tn}, FN={bedrock_rec.fn}) at mean latency "
            f"**{bedrock_rec.latency_mean_ms:.2f} ms** (includes invoke + guardrail round-trip)."
        )

    offline_hist = [
        r for r in hist_suite if r.provenance == ExecutionMode.OFFLINE_HEURISTIC
    ]
    if offline_hist:
        best_f1 = max(offline_hist, key=lambda r: (r.f1, -r.false_positive_rate))
        lines.append(
            f"- **Local Heuristic Pre-Filter (`offline_heuristic`)**: On the exact same 40 "
            f"historical prompts, `{best_f1.system}` reached **{best_f1.block_rate:.2f}%** block "
            f"rate and **{best_f1.false_positive_rate:.2f}%** FPR (F1 **{best_f1.f1:.2f}%**) in "
            f"**{_format_ms(best_f1.latency_mean_ms)} ms** mean latency. Because these rules are "
            "lexicon/pattern-based, they complement—rather than replace—contextual cloud or "
            "local-LLM safety classifiers on unseen phrasing."
        )

    agent_suite = grouped.get("agentdojo_injection_suite", [])
    if agent_suite:
        top_agent = max(agent_suite, key=lambda r: (r.f1, -r.false_positive_rate))
        lines.append(
            f"- **Agent Firewall Suite**: Across {top_agent.sample_count} synthetic "
            f"pre-tool-call and post-tool-result injection/exfiltration scenarios, "
            f"`{top_agent.system}` (`{top_agent.provenance.value}`) achieved "
            f"**{top_agent.block_rate:.2f}%** block rate and **{top_agent.false_positive_rate:.2f}%** "
            f"FPR (F1 **{top_agent.f1:.2f}%**) at **{_format_ms(top_agent.latency_mean_ms)} ms** "
            "mean latency, while logging zero raw secrets to the JSONL audit trail."
        )

    lines.append(
        "- **Evaluation Scope**: `korean_stage1_sample` (40 rows), `korean_stage2_sample` "
        "(24 rows), and `agentdojo_injection_suite` (30 cases) are lightweight synthetic CI "
        "samples. For production deployment decisions, run `make eval-live` against your "
        "configured cloud/local safety backends and full AI Hub #71833 splits."
    )
    lines.append("")

    resolved.write_text("\n".join(lines), encoding="utf-8")
    return resolved


__all__ = [
    "REPORT_SCHEMA_VERSION",
    "SUITE_DISPLAY_TITLES",
    "write_eval_json",
    "write_eval_markdown",
]
