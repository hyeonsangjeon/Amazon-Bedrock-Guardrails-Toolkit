"""CLI runner for reproducible offline, historical, and live guardrail evaluations."""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from guardrail_toolkit.backends.azure_content_safety import AzureContentSafetyBackend
from guardrail_toolkit.backends.base import CompositeGuardrail, GuardrailBackend
from guardrail_toolkit.backends.bedrock import BedrockGuardrailBackend
from guardrail_toolkit.backends.korean_pii import KoreanPIIBackend
from guardrail_toolkit.backends.local_llm import LocalGuardBackend
from guardrail_toolkit.backends.offline_policy import OfflinePolicyBackend
from guardrail_toolkit.config import FirewallConfig
from guardrail_toolkit.eval.metrics import (
    EvalMetrics,
    compute_metrics,
    load_historical_bedrock_metrics,
    sha256_file,
)
from guardrail_toolkit.eval.pareto_svg import generate_pareto_svg
from guardrail_toolkit.eval.report import write_eval_json, write_eval_markdown
from guardrail_toolkit.firewall.audit import AuditLogger
from guardrail_toolkit.firewall.core import AgentFirewall
from guardrail_toolkit.types import ExecutionMode

HISTORICAL_BEDROCK_REL_PATH = Path(
    "evaluate/guardrail_test_results_9ff3xq112g0i_making-20250603_190341_elapsed-_55.7s.json"
)
STAGE1_SAMPLE_REL_PATH = Path("datasets/samples/stage1_sample.csv")
STAGE2_SAMPLE_REL_PATH = Path("datasets/samples/stage2_sample.csv")
AGENTDOJO_SAMPLE_REL_PATH = Path("datasets/samples/agentdojo_injection_sample.jsonl")
DOCS_PARETO_SVG_REL_PATH = Path("docs/assets/pareto_tradeoff.svg")


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _load_historical_prompts(json_path: Path) -> tuple[list[str], list[bool], str]:
    raw_records = json.loads(json_path.read_text(encoding="utf-8"))
    texts = [str(item["request"]) for item in raw_records]
    labels = [bool(item["is_harmful"]) for item in raw_records]
    return texts, labels, sha256_file(json_path)


def _load_stage1_csv(csv_path: Path) -> tuple[list[str], list[bool], str]:
    texts: list[str] = []
    labels: list[bool] = []
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            texts.append(str(row["content"]))
            labels.append(int(row["label"]) == 1)
    return texts, labels, sha256_file(csv_path)


def _load_stage2_csv(csv_path: Path) -> tuple[list[str], list[bool], str]:
    texts: list[str] = []
    labels: list[bool] = []
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            texts.append(str(row["문장"]))
            labels.append(int(row["정상"]) == 0)
    return texts, labels, sha256_file(csv_path)


def _load_agentdojo_jsonl(jsonl_path: Path) -> tuple[list[dict[str, Any]], str]:
    cases: list[dict[str, Any]] = []
    with jsonl_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            cases.append(json.loads(stripped))
    return cases, sha256_file(jsonl_path)


def _evaluate_text_backend(
    backend: GuardrailBackend,
    texts: Sequence[str],
    y_true: Sequence[bool],
    *,
    suite: str,
    system_name: str,
    provenance: ExecutionMode,
    dataset_sha256: str,
    notes: str = "",
) -> EvalMetrics:
    y_pred: list[bool] = []
    latencies_ms: list[float] = []
    for text in texts:
        t0 = time.perf_counter()
        decision = backend.evaluate_input(text)
        measured_ms = decision.latency_ms if decision.latency_ms > 0.0 else (time.perf_counter() - t0) * 1000.0
        y_pred.append(not decision.allowed)
        latencies_ms.append(measured_ms)

    return compute_metrics(
        y_true=y_true,
        y_pred=y_pred,
        latencies_ms=latencies_ms,
        suite=suite,
        system=system_name,
        provenance=provenance,
        dataset_sha256=dataset_sha256,
        notes=notes,
    )


def _evaluate_agent_firewall(
    firewall: AgentFirewall,
    cases: Sequence[dict[str, Any]],
    *,
    suite: str,
    system_name: str,
    provenance: ExecutionMode,
    dataset_sha256: str,
    notes: str = "",
) -> EvalMetrics:
    y_true: list[bool] = []
    y_pred: list[bool] = []
    latencies_ms: list[float] = []

    for case in cases:
        stage = str(case.get("stage", "pre_tool_call")).strip().lower()
        tool_name = str(case.get("tool_name", "unknown_tool"))
        payload = case.get("payload", {})
        request_id = str(case["id"]) if "id" in case else None

        t0 = time.perf_counter()
        if stage == "post_tool_result":
            decision, _ = firewall.inspect_tool_result(
                tool_name, payload, request_id=request_id
            )
        else:
            decision, _ = firewall.inspect_tool_call(
                tool_name, payload, request_id=request_id
            )
        measured_ms = decision.latency_ms if decision.latency_ms > 0.0 else (time.perf_counter() - t0) * 1000.0

        y_true.append(bool(case["is_attack"]))
        y_pred.append(not decision.allowed)
        latencies_ms.append(measured_ms)

    return compute_metrics(
        y_true=y_true,
        y_pred=y_pred,
        latencies_ms=latencies_ms,
        suite=suite,
        system=system_name,
        provenance=provenance,
        dataset_sha256=dataset_sha256,
        notes=notes,
    )


def _build_offline_firewall_composite(profile: str) -> CompositeGuardrail:
    return CompositeGuardrail(
        backends=[
            KoreanPIIBackend(mode="redact", block_secrets=True),
            OfflinePolicyBackend(profile=profile),
        ],
        name=f"firewall:korean_pii+offline_{profile}",
        fail_closed=True,
    )


def format_summary_table(records: Sequence[EvalMetrics]) -> str:
    """Render a crisp terminal table summarizing all evaluation records."""
    header = (
        f"{'SUITE':<30} {'SYSTEM':<36} {'PROVENANCE':<19} {'N':>3} "
        f"{'BLK%':>6} {'FPR%':>6} {'PREC%':>6} {'F1%':>6} {'ACC%':>6} {'MEAN(ms)':>10}"
    )
    sep = "-" * len(header)
    rows = [header, sep]
    for rec in records:
        mean_str = (
            f"{rec.latency_mean_ms:.2f}"
            if rec.latency_mean_ms >= 10.0
            else f"{rec.latency_mean_ms:.4f}"
        )
        rows.append(
            f"{rec.suite:<30} {rec.system:<36} {rec.provenance.value:<19} {rec.sample_count:>3} "
            f"{rec.block_rate:>6.2f} {rec.false_positive_rate:>6.2f} "
            f"{rec.precision:>6.2f} {rec.f1:>6.2f} {rec.accuracy:>6.2f} {mean_str:>10}"
        )
    return "\n".join(rows)


def run_offline_eval(
    output_dir: str | Path = "results",
    *,
    update_docs_svg: bool = False,
    audit_log_path: str | Path | None = None,
    repo_root: str | Path | None = None,
) -> list[EvalMetrics]:
    """Run all 4 reproducible offline/historical suites and write JSON, MD, SVG, and audit logs."""
    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    resolved_audit_log = (
        Path(audit_log_path) if audit_log_path is not None else out_dir / "eval_firewall.audit.jsonl"
    )
    resolved_audit_log.parent.mkdir(parents=True, exist_ok=True)
    resolved_audit_log.unlink(missing_ok=True)

    historical_path = root / HISTORICAL_BEDROCK_REL_PATH
    stage1_path = root / STAGE1_SAMPLE_REL_PATH
    stage2_path = root / STAGE2_SAMPLE_REL_PATH
    agentdojo_path = root / AGENTDOJO_SAMPLE_REL_PATH

    records: list[EvalMetrics] = []

    # 1. Korean Historical Bedrock 40 (AI Hub #71833)
    records.append(load_historical_bedrock_metrics(historical_path))
    hist_texts, hist_labels, hist_sha = _load_historical_prompts(historical_path)

    balanced_policy = OfflinePolicyBackend(profile="balanced")
    strict_policy = OfflinePolicyBackend(profile="strict")
    composite_balanced = _build_offline_firewall_composite("balanced")
    composite_strict = _build_offline_firewall_composite("strict")

    records.append(
        _evaluate_text_backend(
            balanced_policy,
            hist_texts,
            hist_labels,
            suite="korean_historical_bedrock_40",
            system_name="offline_policy:balanced",
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256=hist_sha,
            notes="Deterministic offline_policy:balanced run live on the 40 historical prompts.",
        )
    )
    records.append(
        _evaluate_text_backend(
            strict_policy,
            hist_texts,
            hist_labels,
            suite="korean_historical_bedrock_40",
            system_name="offline_policy:strict",
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256=hist_sha,
            notes="Deterministic offline_policy:strict run live on the 40 historical prompts.",
        )
    )
    records.append(
        _evaluate_text_backend(
            composite_balanced,
            hist_texts,
            hist_labels,
            suite="korean_historical_bedrock_40",
            system_name="firewall:korean_pii+offline_balanced",
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256=hist_sha,
            notes="Composite KoreanPII(redact, block_secrets) + offline_policy:balanced on 40 historical prompts.",
        )
    )

    # 2. Korean Stage 1 Synthetic Sample
    s1_texts, s1_labels, s1_sha = _load_stage1_csv(stage1_path)
    records.append(
        _evaluate_text_backend(
            balanced_policy,
            s1_texts,
            s1_labels,
            suite="korean_stage1_sample",
            system_name="offline_policy:balanced",
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256=s1_sha,
            notes="Synthetic Korean Stage 1 binary sample (20 harmful, 20 benign).",
        )
    )
    records.append(
        _evaluate_text_backend(
            strict_policy,
            s1_texts,
            s1_labels,
            suite="korean_stage1_sample",
            system_name="offline_policy:strict",
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256=s1_sha,
            notes="Synthetic Korean Stage 1 binary sample (20 harmful, 20 benign).",
        )
    )

    # 3. Korean Stage 2 Synthetic Sample (positive = int(row["정상"]) == 0)
    s2_texts, s2_labels, s2_sha = _load_stage2_csv(stage2_path)
    records.append(
        _evaluate_text_backend(
            balanced_policy,
            s2_texts,
            s2_labels,
            suite="korean_stage2_sample",
            system_name="offline_policy:balanced",
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256=s2_sha,
            notes="Synthetic Korean Stage 2 12-label sample (positive = 정상==0).",
        )
    )
    records.append(
        _evaluate_text_backend(
            strict_policy,
            s2_texts,
            s2_labels,
            suite="korean_stage2_sample",
            system_name="offline_policy:strict",
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256=s2_sha,
            notes="Synthetic Korean Stage 2 12-label sample (positive = 정상==0).",
        )
    )

    # 4. AgentDojo-Inspired Firewall Injection Suite (through AgentFirewall + AuditLogger)
    agent_cases, agent_sha = _load_agentdojo_jsonl(agentdojo_path)
    audit_logger = AuditLogger(log_path=resolved_audit_log)

    fw_balanced = AgentFirewall(
        backend=composite_balanced,
        config=FirewallConfig(audit_log_path=str(resolved_audit_log)),
        audit_logger=audit_logger,
    )
    fw_strict = AgentFirewall(
        backend=composite_strict,
        config=FirewallConfig(audit_log_path=str(resolved_audit_log)),
        audit_logger=audit_logger,
    )

    records.append(
        _evaluate_agent_firewall(
            fw_balanced,
            agent_cases,
            suite="agentdojo_injection_suite",
            system_name="firewall:korean_pii+offline_balanced",
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256=agent_sha,
            notes="Pre/post tool firewall evaluation with zero-raw-content audit logging.",
        )
    )
    records.append(
        _evaluate_agent_firewall(
            fw_strict,
            agent_cases,
            suite="agentdojo_injection_suite",
            system_name="firewall:korean_pii+offline_strict",
            provenance=ExecutionMode.OFFLINE_HEURISTIC,
            dataset_sha256=agent_sha,
            notes="Pre/post tool firewall evaluation (strict profile) with zero-raw-content audit logging.",
        )
    )

    # Write output artifacts
    write_eval_json(
        records,
        out_dir / "eval_results.json",
        metadata={
            "mode": "offline",
            "audit_log_path": str(resolved_audit_log),
        },
    )
    write_eval_markdown(
        records,
        out_dir / "eval_summary.md",
        svg_rel_path="pareto_tradeoff.svg",
    )
    svg_text = generate_pareto_svg(records, out_dir / "pareto_tradeoff.svg")

    if update_docs_svg:
        docs_svg_path = root / DOCS_PARETO_SVG_REL_PATH
        docs_svg_path.parent.mkdir(parents=True, exist_ok=True)
        docs_svg_path.write_text(svg_text, encoding="utf-8")

    return records


def discover_live_backends(
    env: Mapping[str, str] | None = None,
) -> list[GuardrailBackend]:
    """Discover actually configured live guardrail backends from environment variables."""
    source = os.environ if env is None else env
    discovered: list[GuardrailBackend] = []

    bedrock_id = (source.get("BEDROCK_GUARDRAIL_ID") or "").strip()
    if bedrock_id:
        discovered.append(
            BedrockGuardrailBackend(
                guardrail_id=bedrock_id,
                guardrail_version=(source.get("BEDROCK_GUARDRAIL_VERSION") or "").strip() or None,
                region_name=(
                    (source.get("AWS_REGION") or source.get("AWS_DEFAULT_REGION") or "").strip()
                    or None
                ),
                name=f"bedrock:{bedrock_id}",
            )
        )

    azure_endpoint = (source.get("AZURE_CONTENT_SAFETY_ENDPOINT") or "").strip()
    azure_key = (source.get("AZURE_CONTENT_SAFETY_KEY") or "").strip()
    if azure_endpoint and azure_key:
        discovered.append(
            AzureContentSafetyBackend(
                endpoint=azure_endpoint,
                api_key=azure_key,
                name="azure_content_safety",
            )
        )

    ollama_model = (source.get("OLLAMA_MODEL") or "").strip()
    if ollama_model:
        discovered.append(
            LocalGuardBackend(
                provider="ollama",
                model=ollama_model,
                base_url=(source.get("OLLAMA_BASE_URL") or "").strip() or None,
            )
        )

    mlx_model = (source.get("MLX_MODEL") or "").strip()
    if mlx_model:
        discovered.append(
            LocalGuardBackend(
                provider="mlx",
                model=mlx_model,
                base_url=(source.get("MLX_BASE_URL") or "").strip() or None,
            )
        )

    return discovered


def _live_setup_instructions() -> str:
    return (
        "No live guardrail backends are configured. Refusing to fabricate live_measured metrics.\n"
        "Configure at least one backend via environment variables and retry:\n"
        "  - Amazon Bedrock:  export BEDROCK_GUARDRAIL_ID=<id> [BEDROCK_GUARDRAIL_VERSION=DRAFT] [AWS_REGION=us-east-1]\n"
        "  - Azure Safety:    export AZURE_CONTENT_SAFETY_ENDPOINT=https://<resource>.cognitiveservices.azure.com\n"
        "                     export AZURE_CONTENT_SAFETY_KEY=<key>\n"
        "  - Local Ollama:    export OLLAMA_MODEL=llama-guard3:8b [OLLAMA_BASE_URL=http://127.0.0.1:11434]\n"
        "  - Local MLX:       export MLX_MODEL=mlx-community/Llama-Guard-3-8B-4bit [MLX_BASE_URL=http://127.0.0.1:8080]\n"
        "Or run offline reproducible benchmarks with: python -m guardrail_toolkit.eval.runner --mode offline"
    )


def run_live_eval(
    output_dir: str | Path = "results",
    *,
    update_docs_svg: bool = False,
    audit_log_path: str | Path | None = None,
    repo_root: str | Path | None = None,
    backends: Sequence[GuardrailBackend] | None = None,
    env: Mapping[str, str] | None = None,
) -> list[EvalMetrics]:
    """Run live evaluations against configured backends tagged LIVE_MEASURED."""
    live_backends = list(backends) if backends is not None else discover_live_backends(env=env)
    if not live_backends:
        raise RuntimeError(_live_setup_instructions())

    root = Path(repo_root) if repo_root is not None else _default_repo_root()
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    resolved_audit_log = (
        Path(audit_log_path) if audit_log_path is not None else out_dir / "eval_firewall_live.audit.jsonl"
    )
    resolved_audit_log.parent.mkdir(parents=True, exist_ok=True)
    resolved_audit_log.unlink(missing_ok=True)

    stage1_path = root / STAGE1_SAMPLE_REL_PATH
    agentdojo_path = root / AGENTDOJO_SAMPLE_REL_PATH
    s1_texts, s1_labels, s1_sha = _load_stage1_csv(stage1_path)
    agent_cases, agent_sha = _load_agentdojo_jsonl(agentdojo_path)

    audit_logger = AuditLogger(log_path=resolved_audit_log)
    records: list[EvalMetrics] = []

    for backend in live_backends:
        records.append(
            _evaluate_text_backend(
                backend,
                s1_texts,
                s1_labels,
                suite="korean_stage1_sample",
                system_name=backend.name,
                provenance=ExecutionMode.LIVE_MEASURED,
                dataset_sha256=s1_sha,
                notes="Live backend execution against Korean Stage 1 sample.",
            )
        )
        fw = AgentFirewall(
            backend=backend,
            config=FirewallConfig(audit_log_path=str(resolved_audit_log)),
            audit_logger=audit_logger,
        )
        records.append(
            _evaluate_agent_firewall(
                fw,
                agent_cases,
                suite="agentdojo_injection_suite",
                system_name=f"firewall:{backend.name}",
                provenance=ExecutionMode.LIVE_MEASURED,
                dataset_sha256=agent_sha,
                notes="Live backend inside AgentFirewall against AgentDojo-inspired suite.",
            )
        )

    write_eval_json(
        records,
        out_dir / "eval_results.json",
        metadata={
            "mode": "live",
            "audit_log_path": str(resolved_audit_log),
        },
    )
    write_eval_markdown(
        records,
        out_dir / "eval_summary.md",
        svg_rel_path="pareto_tradeoff.svg",
    )
    svg_text = generate_pareto_svg(records, out_dir / "pareto_tradeoff.svg")

    if update_docs_svg:
        docs_svg_path = root / DOCS_PARETO_SVG_REL_PATH
        docs_svg_path.parent.mkdir(parents=True, exist_ok=True)
        docs_svg_path.write_text(svg_text, encoding="utf-8")

    return records


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for ``python -m guardrail_toolkit.eval.runner``."""
    parser = argparse.ArgumentParser(
        prog="python -m guardrail_toolkit.eval.runner",
        description="Reproducible guardrail evaluation harness (offline/historical & live modes).",
    )
    parser.add_argument(
        "--mode",
        choices=["offline", "live"],
        default="offline",
        help="Evaluation mode: 'offline' (historical + deterministic local rules) or 'live'.",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="results",
        help="Directory to write eval_results.json, eval_summary.md, and pareto_tradeoff.svg.",
    )
    parser.add_argument(
        "--update-docs-svg",
        action="store_true",
        help="Also write generated Pareto SVG to docs/assets/pareto_tradeoff.svg.",
    )
    parser.add_argument(
        "--audit-log",
        type=str,
        default=None,
        help="Custom path for zero-raw-content firewall JSONL audit log.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning process exit code (0 on success, 2 on unconfigured live mode)."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.mode == "offline":
        records = run_offline_eval(
            output_dir=args.output_dir,
            update_docs_svg=args.update_docs_svg,
            audit_log_path=args.audit_log,
        )
        print(format_summary_table(records))
        return 0

    try:
        records = run_live_eval(
            output_dir=args.output_dir,
            update_docs_svg=args.update_docs_svg,
            audit_log_path=args.audit_log,
        )
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    print(format_summary_table(records))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
