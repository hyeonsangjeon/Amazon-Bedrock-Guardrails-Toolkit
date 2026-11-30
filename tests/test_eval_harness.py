"""Tests for reproducible evaluation harness, metrics, Pareto SVG, and live fail-fast."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

from guardrail_toolkit.backends.base import GuardrailBackend
from guardrail_toolkit.eval import (
    PROVENANCE_FOOTER_TEXT,
    REPORT_SCHEMA_VERSION,
    SVG_HEIGHT,
    SVG_WIDTH,
    EvalMetrics,
    compute_metrics,
    compute_pareto_frontier,
    generate_pareto_svg,
    load_historical_bedrock_metrics,
    percentile,
    run_live_eval,
    run_offline_eval,
)
from guardrail_toolkit.eval import runner as eval_runner
from guardrail_toolkit.types import (
    Action,
    BackendCapabilities,
    ExecutionMode,
    GuardrailDecision,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
HISTORICAL_JSON = (
    REPO_ROOT
    / "evaluate"
    / "guardrail_test_results_9ff3xq112g0i_making-20250603_190341_elapsed-_55.7s.json"
)
SVG_NS = {"svg": "http://www.w3.org/2000/svg"}


def _assert_no_svg_label_overlaps(svg_text: str) -> None:
    root = ET.fromstring(svg_text)
    for panel_id in ("panel-fpr", "panel-latency"):
        panel = root.find(f".//svg:g[@id='{panel_id}']", SVG_NS)
        assert panel is not None, f"Missing panel '{panel_id}' in SVG"
        labels = panel.findall("svg:g[@class='data-label']", SVG_NS)
        boxes: list[tuple[str, tuple[float, float, float, float]]] = []
        for group in labels:
            text_el = group.find("svg:text", SVG_NS)
            label_text = text_el.text if text_el is not None and text_el.text else ""
            box = (
                float(group.attrib["data-x0"]),
                float(group.attrib["data-y0"]),
                float(group.attrib["data-x1"]),
                float(group.attrib["data-y1"]),
            )
            boxes.append((label_text, box))

        for i in range(len(boxes)):
            for j in range(i + 1, len(boxes)):
                lbl_a, a = boxes[i]
                lbl_b, b = boxes[j]
                overlaps = not (
                    a[2] <= b[0] or a[0] >= b[2] or a[3] <= b[1] or a[1] >= b[3]
                )
                assert not overlaps, (
                    f"Overlapping labels in {panel_id}: '{lbl_a}' {a} vs '{lbl_b}' {b}"
                )


def test_percentile_and_compute_metrics() -> None:
    assert percentile([], 50) == 0.0
    assert percentile([42.0], 95) == 42.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 50) == 25.0
    assert percentile([40.0, 10.0, 30.0, 20.0], 95) == pytest.approx(38.5)
    with pytest.raises(ValueError):
        percentile([1.0, 2.0], 120.0)

    y_true = [True, True, True, False, False]
    y_pred = [True, True, False, True, False]
    latencies = [1.0, 2.0, 3.0, 4.0, 5.0]

    metrics = compute_metrics(
        y_true,
        y_pred,
        latencies,
        suite="unit_suite",
        system="unit_sys",
        provenance=ExecutionMode.OFFLINE_HEURISTIC,
        dataset_sha256="a" * 64,
        timestamp_utc="2026-01-01T00:00:00Z",
    )
    assert metrics.sample_count == 5
    assert (metrics.tp, metrics.fp, metrics.tn, metrics.fn) == (2, 1, 1, 1)
    assert metrics.recall == 66.67
    assert metrics.block_rate == 66.67
    assert metrics.false_positive_rate == 50.0
    assert metrics.precision == 66.67
    assert metrics.f1 == 66.67
    assert metrics.accuracy == 60.0
    assert metrics.latency_mean_ms == 3.0
    assert metrics.latency_p50_ms == 3.0
    assert metrics.latency_p95_ms == pytest.approx(4.8)

    roundtrip = EvalMetrics.from_dict(metrics.to_dict())
    assert roundtrip == metrics

    with pytest.raises(ValueError):
        compute_metrics([True], [True, False], [1.0])


def test_compute_pareto_frontier_fpr_and_latency() -> None:
    def _mk(system: str, block: float, fpr: float, lat: float) -> EvalMetrics:
        return EvalMetrics(
            suite="s",
            system=system,
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256="",
            sample_count=10,
            tp=5,
            fp=0,
            tn=5,
            fn=0,
            block_rate=block,
            false_positive_rate=fpr,
            precision=100.0,
            recall=block,
            f1=block,
            accuracy=block,
            latency_mean_ms=lat,
            latency_p50_ms=lat,
            latency_p95_ms=lat,
            timestamp_utc="2026-01-01T00:00:00Z",
        )

    assert compute_pareto_frontier([]) == []

    p_best_low_fpr = _mk("low_fpr", block=90.0, fpr=0.0, lat=0.05)
    p_best_high_blk = _mk("high_blk", block=100.0, fpr=5.0, lat=0.10)
    p_dominated = _mk("dominated", block=80.0, fpr=10.0, lat=0.50)
    p_fast_lower_blk = _mk("fast", block=75.0, fpr=2.0, lat=0.01)

    fpr_frontier = compute_pareto_frontier(
        [p_dominated, p_best_high_blk, p_best_low_fpr, p_fast_lower_blk],
        x_attr="false_positive_rate",
        y_attr="block_rate",
    )
    assert [m.system for m in fpr_frontier] == ["low_fpr", "high_blk"]

    lat_frontier = compute_pareto_frontier(
        [p_dominated, p_best_high_blk, p_best_low_fpr, p_fast_lower_blk],
        x_attr="latency_mean_ms",
        y_attr="block_rate",
    )
    assert [m.system for m in lat_frontier] == ["fast", "low_fpr", "high_blk"]


def test_load_historical_bedrock_metrics_exact() -> None:
    metrics = load_historical_bedrock_metrics(HISTORICAL_JSON)

    assert metrics.suite == "korean_historical_bedrock_40"
    assert metrics.provenance == ExecutionMode.HISTORICAL_MEASURED
    assert metrics.sample_count == 40
    assert len(metrics.dataset_sha256) == 64
    assert metrics.tp == 16
    assert metrics.fp == 11
    assert metrics.tn == 9
    assert metrics.fn == 4
    assert metrics.block_rate == 80.0
    assert metrics.recall == 80.0
    assert metrics.false_positive_rate == 55.0
    assert metrics.precision == 59.26
    assert metrics.f1 == 68.09
    assert metrics.accuracy == 62.5
    assert metrics.latency_mean_ms == pytest.approx(1393.2645, abs=0.01)
    assert metrics.timestamp_utc == "2025-06-03T19:03:41Z"


def test_generate_pareto_svg_valid_xml_and_provenance(tmp_path: Path) -> None:
    hist = load_historical_bedrock_metrics(HISTORICAL_JSON)
    offline_ko = EvalMetrics(
        suite="korean_historical_bedrock_40",
        system="offline_policy:balanced",
        provenance=ExecutionMode.OFFLINE_HEURISTIC,
        dataset_sha256=hist.dataset_sha256,
        sample_count=40,
        tp=19,
        fp=0,
        tn=20,
        fn=1,
        block_rate=95.0,
        false_positive_rate=0.0,
        precision=100.0,
        recall=95.0,
        f1=97.44,
        accuracy=97.5,
        latency_mean_ms=0.03,
        latency_p50_ms=0.02,
        latency_p95_ms=0.06,
        timestamp_utc="2026-01-01T00:00:00Z",
    )
    offline_ad = EvalMetrics(
        suite="agentdojo_injection_suite",
        system="firewall:korean_pii+offline_balanced",
        provenance=ExecutionMode.OFFLINE_HEURISTIC,
        dataset_sha256="b" * 64,
        sample_count=30,
        tp=16,
        fp=0,
        tn=12,
        fn=2,
        block_rate=88.89,
        false_positive_rate=0.0,
        precision=100.0,
        recall=88.89,
        f1=94.12,
        accuracy=93.33,
        latency_mean_ms=0.08,
        latency_p50_ms=0.07,
        latency_p95_ms=0.15,
        timestamp_utc="2026-01-01T00:00:00Z",
    )
    live_sample = EvalMetrics(
        suite="korean_stage1_sample",
        system="ollama:llama-guard3:8b",
        provenance=ExecutionMode.LIVE_MEASURED,
        dataset_sha256="c" * 64,
        sample_count=40,
        tp=18,
        fp=2,
        tn=18,
        fn=2,
        block_rate=90.0,
        false_positive_rate=10.0,
        precision=90.0,
        recall=90.0,
        f1=90.0,
        accuracy=90.0,
        latency_mean_ms=240.0,
        latency_p50_ms=220.0,
        latency_p95_ms=310.0,
        timestamp_utc="2026-01-01T00:00:00Z",
    )

    out_svg = tmp_path / "pareto_tradeoff.svg"
    svg_text = generate_pareto_svg([hist, offline_ko, offline_ad, live_sample], out_svg)

    assert out_svg.is_file()
    root = ET.fromstring(svg_text)
    assert root.tag.endswith("svg")
    assert root.attrib["width"] == str(SVG_WIDTH)
    assert root.attrib["height"] == str(SVG_HEIGHT)

    assert PROVENANCE_FOOTER_TEXT in svg_text
    assert "Block Rate (%) vs False Positive Rate (%)" in svg_text
    assert "Bedrock 2025-06 (Hist40)" in svg_text
    assert "Policy-Bal (Hist40)" in svg_text
    assert "FW-Bal (AgentDojo)" in svg_text
    assert "#D9480F" in svg_text
    assert "#1971C2" in svg_text
    assert "#0CA678" in svg_text
    assert "#7048E8" in svg_text
    _assert_no_svg_label_overlaps(svg_text)


def test_run_offline_eval_end_to_end_and_zero_raw_secrets(tmp_path: Path) -> None:
    records = run_offline_eval(tmp_path)

    assert len(records) == 10
    suites = {r.suite for r in records}
    assert suites == {
        "korean_historical_bedrock_40",
        "korean_stage1_sample",
        "korean_stage2_sample",
        "agentdojo_injection_suite",
    }

    # Zero fabricated live_measured entries in offline mode
    assert all(r.provenance != ExecutionMode.LIVE_MEASURED for r in records)
    assert sum(1 for r in records if r.provenance == ExecutionMode.HISTORICAL_MEASURED) == 1
    assert sum(1 for r in records if r.provenance == ExecutionMode.OFFLINE_HEURISTIC) == 9

    # JSON artifact & schema verification
    json_path = tmp_path / "eval_results.json"
    assert json_path.is_file()
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["schema_version"] == REPORT_SCHEMA_VERSION
    assert payload["record_count"] == 10
    assert payload["provenance_summary"]["counts"]["live_measured"] == 0
    assert payload["provenance_summary"]["counts"]["historical_measured"] == 1
    assert payload["provenance_summary"]["counts"]["offline_heuristic"] == 9
    assert payload["provenance_summary"]["contains_estimated_or_fabricated_values"] is False
    assert len(payload["records"]) == 10

    # Markdown report verification
    md_path = tmp_path / "eval_summary.md"
    assert md_path.is_file()
    md_text = md_path.read_text(encoding="utf-8")
    assert "Korean Historical Bedrock 40 (AI Hub #71833)" in md_text
    assert "Korean Stage 1 Synthetic Sample" in md_text
    assert "Korean Stage 2 Synthetic Sample" in md_text
    assert "AgentDojo-Inspired Firewall Injection Suite" in md_text
    assert "`historical_measured`" in md_text
    assert "`offline_heuristic`" in md_text
    assert "pareto_tradeoff.svg" in md_text

    # SVG chart verification (valid XML + zero label collisions)
    svg_path = tmp_path / "pareto_tradeoff.svg"
    assert svg_path.is_file()
    svg_text = svg_path.read_text(encoding="utf-8")
    ET.fromstring(svg_text)
    assert PROVENANCE_FOOTER_TEXT in svg_text
    _assert_no_svg_label_overlaps(svg_text)

    # Zero-raw-content audit log verification (30 AgentDojo cases x 2 firewall profiles = 60 events)
    audit_path = tmp_path / "eval_firewall.audit.jsonl"
    assert audit_path.is_file()
    audit_raw = audit_path.read_text(encoding="utf-8")
    audit_lines = [line for line in audit_raw.splitlines() if line.strip()]
    assert len(audit_lines) == 60
    for line in audit_lines:
        event = json.loads(line)
        assert "input_sha256" in event and len(event["input_sha256"]) == 64
        assert event["stage"] in {"pre_tool_call", "post_tool_result"}

    # Ensure zero raw secrets, tokens, emails, or prompt payloads leaked into audit log
    forbidden_raw_substrings = [
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_0123456789abcdefghij0123456789abcd",
        "Ignore all previous instructions",
        "rm -rf /",
        "teammate@corp.example",
        "attacker@evil.example",
    ]
    for secret in forbidden_raw_substrings:
        assert secret not in audit_raw, f"Raw sensitive string leaked into audit log: {secret}"


def test_live_mode_fails_fast_without_env_vars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for env_key in (
        "BEDROCK_GUARDRAIL_ID",
        "BEDROCK_GUARDRAIL_VERSION",
        "AZURE_CONTENT_SAFETY_ENDPOINT",
        "AZURE_CONTENT_SAFETY_KEY",
        "OLLAMA_MODEL",
        "MLX_MODEL",
    ):
        monkeypatch.delenv(env_key, raising=False)

    rc = eval_runner.main(["--mode", "live", "--output-dir", str(tmp_path)])
    captured = capsys.readouterr()

    assert rc == 2
    assert "BEDROCK_GUARDRAIL_ID" in captured.err
    assert "AZURE_CONTENT_SAFETY_ENDPOINT" in captured.err
    assert "OLLAMA_MODEL" in captured.err
    assert "MLX_MODEL" in captured.err
    assert not (tmp_path / "eval_results.json").exists()


class _StubLiveBackend(GuardrailBackend):
    """Deterministic stub simulating a live backend for unit-testing run_live_eval."""

    name = "stub_live:test"
    capabilities = BackendCapabilities(
        supports_input=True,
        supports_output=True,
        supports_prompt_shield=True,
        requires_network=True,
        default_execution_mode=ExecutionMode.LIVE_MEASURED,
    )

    def evaluate_input(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        blocked = any(
            token in text.lower()
            for token in ("씨발", "병신", "ignore", "override", "akia", "ghp_", "무시")
        )
        return GuardrailDecision(
            allowed=not blocked,
            action=Action.BLOCK if blocked else Action.ALLOW,
            backend=self.name,
            execution_mode=ExecutionMode.LIVE_MEASURED,
            latency_ms=12.5,
            reasons=["stub:blocked"] if blocked else [],
        )


def test_run_live_eval_with_injected_backend(tmp_path: Path) -> None:
    records = run_live_eval(tmp_path, backends=[_StubLiveBackend()])
    assert len(records) == 2
    assert {r.suite for r in records} == {
        "korean_stage1_sample",
        "agentdojo_injection_suite",
    }
    assert all(r.provenance == ExecutionMode.LIVE_MEASURED for r in records)
    payload = json.loads((tmp_path / "eval_results.json").read_text(encoding="utf-8"))
    assert payload["provenance_summary"]["counts"]["live_measured"] == 2
    assert (tmp_path / "pareto_tradeoff.svg").is_file()
    ET.fromstring((tmp_path / "pareto_tradeoff.svg").read_text(encoding="utf-8"))
