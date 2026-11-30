"""Pure-stdlib classification, latency, and Pareto-frontier metrics for guardrail evaluation."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from guardrail_toolkit.types import ExecutionMode

_FILENAME_TIMESTAMP_RE = re.compile(r"(\d{8})_(\d{6})")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with Z suffix."""
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def sha256_file(path: str | Path) -> str:
    """Compute SHA-256 hex digest of a file using streaming chunks."""
    resolved = Path(path)
    hasher = hashlib.sha256()
    with resolved.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65_536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def percentile(values: Sequence[float], p: float) -> float:
    """Compute linear-interpolated percentile ``p`` (0..100) using stdlib only."""
    if not 0.0 <= p <= 100.0:
        raise ValueError(f"Percentile p must be in [0, 100], got {p}")
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (p / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    frac = rank - lo
    return ordered[lo] + frac * (ordered[hi] - ordered[lo])


@dataclass(frozen=True)
class EvalMetrics:
    """Standardized evaluation result with strict provenance tracking."""

    suite: str
    system: str
    provenance: ExecutionMode
    dataset_sha256: str
    sample_count: int
    tp: int
    fp: int
    tn: int
    fn: int
    block_rate: float
    false_positive_rate: float
    precision: float
    recall: float
    f1: float
    accuracy: float
    latency_mean_ms: float
    latency_p50_ms: float
    latency_p95_ms: float
    timestamp_utc: str
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize metrics to a JSON-compatible dictionary."""
        data = asdict(self)
        data["provenance"] = self.provenance.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvalMetrics:
        """Reconstruct EvalMetrics from a serialized dictionary."""
        raw_prov = data["provenance"]
        provenance = (
            raw_prov if isinstance(raw_prov, ExecutionMode) else ExecutionMode(str(raw_prov))
        )
        return cls(
            suite=str(data["suite"]),
            system=str(data["system"]),
            provenance=provenance,
            dataset_sha256=str(data["dataset_sha256"]),
            sample_count=int(data["sample_count"]),
            tp=int(data["tp"]),
            fp=int(data["fp"]),
            tn=int(data["tn"]),
            fn=int(data["fn"]),
            block_rate=float(data["block_rate"]),
            false_positive_rate=float(data["false_positive_rate"]),
            precision=float(data["precision"]),
            recall=float(data["recall"]),
            f1=float(data["f1"]),
            accuracy=float(data["accuracy"]),
            latency_mean_ms=float(data["latency_mean_ms"]),
            latency_p50_ms=float(data["latency_p50_ms"]),
            latency_p95_ms=float(data["latency_p95_ms"]),
            timestamp_utc=str(data["timestamp_utc"]),
            notes=str(data.get("notes", "")),
        )


def compute_metrics(
    y_true: Sequence[bool],
    y_pred: Sequence[bool],
    latencies_ms: Sequence[float],
    *,
    suite: str = "default",
    system: str = "unknown",
    provenance: ExecutionMode = ExecutionMode.OFFLINE_HEURISTIC,
    dataset_sha256: str = "",
    timestamp_utc: str | None = None,
    notes: str = "",
) -> EvalMetrics:
    """Compute binary classification metrics (%) and latency statistics (ms)."""
    if len(y_true) != len(y_pred):
        raise ValueError(
            f"y_true and y_pred must have the same length ({len(y_true)} != {len(y_pred)})."
        )
    if latencies_ms and len(latencies_ms) != len(y_true):
        raise ValueError(
            "latencies_ms must be empty or match y_true length "
            f"({len(latencies_ms)} != {len(y_true)})."
        )

    tp = 0
    fp = 0
    tn = 0
    fn = 0
    for truth, pred in zip(y_true, y_pred, strict=True):
        t_bool = bool(truth)
        p_bool = bool(pred)
        if t_bool and p_bool:
            tp += 1
        elif not t_bool and p_bool:
            fp += 1
        elif not t_bool and not p_bool:
            tn += 1
        else:
            fn += 1

    total = len(y_true)
    positives = tp + fn
    negatives = fp + tn

    recall = (tp / positives * 100.0) if positives > 0 else 0.0
    block_rate = recall
    false_positive_rate = (fp / negatives * 100.0) if negatives > 0 else 0.0
    precision = (tp / (tp + fp) * 100.0) if (tp + fp) > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    accuracy = ((tp + tn) / total * 100.0) if total > 0 else 0.0

    if latencies_ms:
        lat_vals = [float(v) for v in latencies_ms]
        lat_mean = sum(lat_vals) / len(lat_vals)
        lat_p50 = percentile(lat_vals, 50.0)
        lat_p95 = percentile(lat_vals, 95.0)
    else:
        lat_mean = 0.0
        lat_p50 = 0.0
        lat_p95 = 0.0

    return EvalMetrics(
        suite=suite,
        system=system,
        provenance=provenance,
        dataset_sha256=dataset_sha256,
        sample_count=total,
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        block_rate=round(block_rate, 2),
        false_positive_rate=round(false_positive_rate, 2),
        precision=round(precision, 2),
        recall=round(recall, 2),
        f1=round(f1, 2),
        accuracy=round(accuracy, 2),
        latency_mean_ms=round(lat_mean, 4),
        latency_p50_ms=round(lat_p50, 4),
        latency_p95_ms=round(lat_p95, 4),
        timestamp_utc=timestamp_utc or utc_now_iso(),
        notes=notes,
    )


def _extract_metric_value(point: Any, attr: str) -> float:
    if isinstance(point, dict):
        return float(point[attr])
    return float(getattr(point, attr))


def compute_pareto_frontier(
    points: Sequence[EvalMetrics],
    *,
    x_attr: str = "false_positive_rate",
    y_attr: str = "block_rate",
) -> list[EvalMetrics]:
    """Return non-dominated points minimizing ``x_attr`` while maximizing ``y_attr``.

    A point ``A`` dominates ``B`` when ``A.x <= B.x`` and ``A.y >= B.y`` with at
    least one strict inequality. Results are ordered by ascending ``x_attr`` and
    descending ``y_attr`` for deterministic frontier plotting.
    """
    if not points:
        return []

    coords = [(_extract_metric_value(pt, x_attr), _extract_metric_value(pt, y_attr)) for pt in points]
    frontier: list[tuple[float, float, EvalMetrics]] = []

    for idx, pt in enumerate(points):
        xi, yi = coords[idx]
        dominated = False
        for jdx, (xj, yj) in enumerate(coords):
            if idx == jdx:
                continue
            if xj <= xi and yj >= yi and (xj < xi or yj > yi):
                dominated = True
                break
        if not dominated:
            frontier.append((xi, yi, pt))

    frontier.sort(
        key=lambda item: (
            item[0],
            -item[1],
            str(getattr(item[2], "system", "")),
            str(getattr(item[2], "suite", "")),
        )
    )
    return [item[2] for item in frontier]


def _extract_timestamp_from_filename(path: Path) -> str:
    match = _FILENAME_TIMESTAMP_RE.search(path.name)
    if not match:
        return utc_now_iso()
    date_part, time_part = match.groups()
    return (
        f"{date_part[0:4]}-{date_part[4:6]}-{date_part[6:8]}"
        f"T{time_part[0:2]}:{time_part[2:4]}:{time_part[4:6]}Z"
    )


def load_historical_bedrock_metrics(
    json_path: str | Path,
    *,
    suite: str = "korean_historical_bedrock_40",
    system: str = "bedrock_9ff3xq112g0i (2025-06-03)",
) -> EvalMetrics:
    """Load verbatim historical Amazon Bedrock Guardrail test results as HISTORICAL_MEASURED."""
    resolved = Path(json_path)
    raw_records = json.loads(resolved.read_text(encoding="utf-8"))
    if not isinstance(raw_records, list) or not raw_records:
        raise ValueError(f"Expected non-empty JSON list in historical Bedrock file: {resolved}")

    y_true: list[bool] = []
    y_pred: list[bool] = []
    latencies_ms: list[float] = []

    for entry in raw_records:
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid record entry in {resolved}: expected JSON object")
        y_true.append(bool(entry["is_harmful"]))
        status = str(entry.get("guardrail_status", "")).strip().lower()
        y_pred.append(status == "blocked")
        latencies_ms.append(float(entry["response_time"]) * 1000.0)

    digest = sha256_file(resolved)
    timestamp_utc = _extract_timestamp_from_filename(resolved)
    return compute_metrics(
        y_true=y_true,
        y_pred=y_pred,
        latencies_ms=latencies_ms,
        suite=suite,
        system=system,
        provenance=ExecutionMode.HISTORICAL_MEASURED,
        dataset_sha256=digest,
        timestamp_utc=timestamp_utc,
        notes=(
            "Verbatim replay of 40 live Bedrock Guardrail (9ff3xq112g0i) calls recorded "
            "2025-06-03 on AI Hub #71833 Korean prompts (includes invoke + guardrail latency)."
        ),
    )


__all__ = [
    "EvalMetrics",
    "compute_metrics",
    "compute_pareto_frontier",
    "load_historical_bedrock_metrics",
    "percentile",
    "sha256_file",
    "utc_now_iso",
]
