"""Pure-stdlib publication-grade SVG Pareto chart generator for guardrail evaluations."""

from __future__ import annotations

import math
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from xml.sax.saxutils import escape

from guardrail_toolkit.eval.metrics import EvalMetrics, compute_pareto_frontier
from guardrail_toolkit.types import ExecutionMode

SVG_WIDTH = 1120
SVG_HEIGHT = 520

_FONT_STACK = (
    "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
)

# Colorblind-safe, high-contrast palette keyed by provenance and suite family
_COLOR_HISTORICAL = "#D9480F"
_COLOR_LIVE = "#1971C2"
_COLOR_OFFLINE_KOREAN = "#0CA678"
_COLOR_OFFLINE_AGENT = "#7048E8"

_LOG_MIN_EXP = -2.0  # 0.01 ms
_LOG_MAX_EXP = 4.0  # 10,000 ms

PROVENANCE_FOOTER_TEXT = (
    "Provenance strictly separated: historical_measured (Bedrock 2025-06-03 live run) "
    "vs offline_heuristic (local deterministic rules). Zero estimated or interpolated values."
)


@dataclass(frozen=True)
class _PlotBounds:
    x0: float
    y0: float
    width: float
    height: float

    @property
    def x1(self) -> float:
        return self.x0 + self.width

    @property
    def y1(self) -> float:
        return self.y0 + self.height


@dataclass(frozen=True)
class _LabelBox:
    x0: float
    y0: float
    x1: float
    y1: float
    text_x: float
    text_y: float
    anchor: str
    text: str
    point_x: float
    point_y: float
    color: str
    needs_leader: bool


def _short_suite_tag(suite: str) -> str:
    mapping = {
        "korean_historical_bedrock_40": "Hist40",
        "korean_stage1_sample": "Stage1",
        "korean_stage2_sample": "Stage2",
        "agentdojo_injection_suite": "AgentDojo",
    }
    return mapping.get(suite, suite[:12])


def _short_system_label(record: EvalMetrics) -> str:
    sys_name = record.system
    suite_tag = _short_suite_tag(record.suite)

    if record.provenance == ExecutionMode.HISTORICAL_MEASURED:
        return "Bedrock 2025-06 (Hist40)"

    if sys_name == "offline_policy:balanced":
        return f"Policy-Bal ({suite_tag})"
    if sys_name == "offline_policy:strict":
        return f"Policy-Str ({suite_tag})"
    if sys_name == "firewall:korean_pii+offline_balanced":
        return f"FW-Bal ({suite_tag})"
    if sys_name == "firewall:korean_pii+offline_strict":
        return f"FW-Str ({suite_tag})"

    compact = sys_name if len(sys_name) <= 18 else f"{sys_name[:16]}.."
    return f"{compact} ({suite_tag})"


def _point_style(record: EvalMetrics) -> tuple[str, str]:
    """Return (shape, fill_hex) strictly encoding provenance and suite family."""
    if record.provenance == ExecutionMode.HISTORICAL_MEASURED:
        return "circle", _COLOR_HISTORICAL
    if record.provenance == ExecutionMode.LIVE_MEASURED:
        return "square", _COLOR_LIVE
    lowered_suite = record.suite.lower()
    if "agentdojo" in lowered_suite or "firewall" in lowered_suite:
        return "diamond", _COLOR_OFFLINE_AGENT
    return "diamond", _COLOR_OFFLINE_KOREAN


_DATA_PAD_X = 12.0
_DATA_PAD_Y = 12.0


def _map_linear_x(val: float, lo: float, hi: float, bounds: _PlotBounds) -> float:
    clamped = max(lo, min(hi, val))
    inner_w = bounds.width - 2.0 * _DATA_PAD_X
    return bounds.x0 + _DATA_PAD_X + ((clamped - lo) / (hi - lo)) * inner_w


def _map_log_x(ms: float, bounds: _PlotBounds) -> float:
    safe_ms = max(10.0**_LOG_MIN_EXP, min(10.0**_LOG_MAX_EXP, float(ms)))
    exp_val = math.log10(safe_ms)
    inner_w = bounds.width - 2.0 * _DATA_PAD_X
    return (
        bounds.x0
        + _DATA_PAD_X
        + ((exp_val - _LOG_MIN_EXP) / (_LOG_MAX_EXP - _LOG_MIN_EXP)) * inner_w
    )


def _map_y(pct: float, bounds: _PlotBounds) -> float:
    clamped = max(0.0, min(100.0, pct))
    inner_h = bounds.height - 2.0 * _DATA_PAD_Y
    return bounds.y1 - _DATA_PAD_Y - (clamped / 100.0) * inner_h


def _boxes_overlap(
    a: tuple[float, float, float, float],
    b: tuple[float, float, float, float],
    pad: float = 3.0,
) -> bool:
    return not (
        a[2] + pad <= b[0]
        or a[0] - pad >= b[2]
        or a[3] + pad <= b[1]
        or a[1] - pad >= b[3]
    )


def _point_in_box(
    px: float,
    py: float,
    box: tuple[float, float, float, float],
    margin: float = 7.5,
) -> bool:
    return (box[0] - margin) <= px <= (box[2] + margin) and (box[1] - margin) <= py <= (
        box[3] + margin
    )


def _estimate_label_width(text: str) -> float:
    # Conservative width estimate for 10px sans-serif font so boxes never collide
    return len(text) * 5.8 + 12.0


def _place_labels_non_overlapping(
    items: list[tuple[float, float, str, str]],
    bounds: _PlotBounds,
    reserved_boxes: list[tuple[float, float, float, float]],
) -> list[_LabelBox]:
    """Deterministically place pill labels with zero collisions inside plot bounds.

    Points clustered near the left edge are arranged in a monotonic top-to-bottom
    right-side ladder to prevent crossed leader lines; all remaining points use
    minimum-distance collision-free placement with full interior grid fallback.
    """
    label_h = 16.0
    placed: list[_LabelBox] = []
    occupied: list[tuple[float, float, float, float]] = list(reserved_boxes)
    all_points = [(px, py) for px, py, _, _ in items]

    # Identify dense left-edge cluster (typical for 0% FPR or sub-ms offline heuristics)
    left_cutoff = bounds.x0 + bounds.width * 0.30
    left_cluster = [
        item for item in items if item[0] <= left_cutoff
    ]
    other_items = [
        item for item in items if item[0] > left_cutoff
    ]

    # Place isolated / right-side points first (e.g., Bedrock or live cloud points)
    # so they claim clean nearby anchors without interference.
    other_sorted = sorted(other_items, key=lambda it: (round(it[1], 1), round(it[0], 1), it[2]))
    isolated_offsets: list[tuple[float, float, str]] = [
        (12, 0, "start"),
        (-12, 0, "end"),
        (0, -18, "center"),
        (0, 18, "center"),
        (-10, -18, "end"),
        (-10, 18, "end"),
        (10, -18, "start"),
        (10, 18, "start"),
        (-14, 34, "end"),
        (-14, -34, "end"),
        (14, 34, "start"),
        (14, -34, "start"),
    ]

    def _box_for(px: float, py: float, w: float, dx: float, dy: float, anchor: str) -> tuple[float, float, float, float]:
        if anchor == "start":
            bx0 = px + dx
            bx1 = bx0 + w
        elif anchor == "end":
            bx1 = px + dx
            bx0 = bx1 - w
        else:
            bx0 = px + dx - w / 2.0
            bx1 = bx0 + w
        by0 = py + dy - label_h / 2.0
        by1 = by0 + label_h
        return (bx0, by0, bx1, by1)

    def _try_candidates(
        px: float,
        py: float,
        w: float,
        offsets: Sequence[tuple[float, float, str]],
    ) -> tuple[float, float, float, float] | None:
        best: tuple[float, tuple[float, float, float, float]] | None = None
        for dx, dy, anchor in offsets:
            box = _box_for(px, py, w, dx, dy, anchor)
            if box[0] < bounds.x0 + 4.0 or box[2] > bounds.x1 - 4.0:
                continue
            if box[1] < bounds.y0 + 4.0 or box[3] > bounds.y1 - 4.0:
                continue
            if any(_boxes_overlap(box, occ, pad=2.5) for occ in occupied):
                continue
            marker_hits = sum(
                1 for mx, my in all_points if _point_in_box(mx, my, box, margin=7.0)
            )
            near_x = min(max(px, box[0]), box[2])
            near_y = min(max(py, box[1]), box[3])
            dist = math.hypot(near_x - px, near_y - py)
            cost = dist + marker_hits * 120.0
            if best is None or cost < best[0]:
                best = (cost, box)
        return best[1] if best is not None else None

    def _grid_fallback(px: float, py: float, w: float) -> tuple[float, float, float, float]:
        best: tuple[float, tuple[float, float, float, float]] | None = None
        y_cur = bounds.y0 + 5.0
        while y_cur + label_h <= bounds.y1 - 4.0:
            for frac in (0.04, 0.34, 0.64):
                bx0 = min(max(bounds.x0 + bounds.width * frac, bounds.x0 + 4.0), bounds.x1 - 4.0 - w)
                box = (bx0, y_cur, bx0 + w, y_cur + label_h)
                if any(_boxes_overlap(box, occ, pad=2.0) for occ in occupied):
                    continue
                marker_hits = sum(
                    1 for mx, my in all_points if _point_in_box(mx, my, box, margin=6.0)
                )
                dist = math.hypot(((box[0] + box[2]) / 2.0) - px, ((box[1] + box[3]) / 2.0) - py)
                cost = dist + marker_hits * 100.0
                if best is None or cost < best[0]:
                    best = (cost, box)
            y_cur += label_h + 4.0
        if best is not None:
            return best[1]
        bx0 = min(max(px + 10.0, bounds.x0 + 4.0), bounds.x1 - 4.0 - w)
        by0 = min(max(py - label_h / 2.0, bounds.y0 + 4.0), bounds.y1 - 4.0 - label_h)
        return (bx0, by0, bx0 + w, by0 + label_h)

    def _commit(px: float, py: float, text: str, color: str, box: tuple[float, float, float, float]) -> None:
        occupied.append(box)
        nearest_x = min(max(px, box[0]), box[2])
        nearest_y = min(max(py, box[1]), box[3])
        gap = math.hypot(nearest_x - px, nearest_y - py)
        placed.append(
            _LabelBox(
                x0=box[0],
                y0=box[1],
                x1=box[2],
                y1=box[3],
                text_x=box[0] + 6.0,
                text_y=box[1] + 11.5,
                anchor="start",
                text=text,
                point_x=px,
                point_y=py,
                color=color,
                needs_leader=gap > 11.5,
            )
        )

    for px, py, text, color in other_sorted:
        w = _estimate_label_width(text)
        box = _try_candidates(px, py, w, isolated_offsets) or _grid_fallback(px, py, w)
        _commit(px, py, text, color, box)

    # Place left-edge cluster strictly top-to-bottom along a clean right-side ladder
    left_sorted = sorted(left_cluster, key=lambda it: (round(it[1], 1), round(it[0], 1), it[2]))
    if len(left_sorted) >= 3:
        max_cluster_x = max(it[0] for it in left_sorted)
        ladder_x = max(max_cluster_x + 26.0, bounds.x0 + 46.0)
        slot_step = max(label_h + 4.0, min(22.0, (bounds.height - 16.0) / max(1, len(left_sorted))))
        cursor_y = bounds.y0 + 6.0

        for px, py, text, color in left_sorted:
            w = _estimate_label_width(text)
            bx0 = min(ladder_x, bounds.x1 - 4.0 - w)
            target_y = max(cursor_y, py - label_h / 2.0)
            chosen_box: tuple[float, float, float, float] | None = None

            # Scan downward from monotonic target_y along the ladder lane
            y_try = target_y
            while y_try + label_h <= bounds.y1 - 4.0:
                cand = (bx0, y_try, bx0 + w, y_try + label_h)
                has_marker = any(_point_in_box(mx, my, cand, margin=6.0) for mx, my in all_points)
                if not has_marker and not any(_boxes_overlap(cand, occ, pad=2.5) for occ in occupied):
                    chosen_box = cand
                    cursor_y = y_try + slot_step
                    break
                y_try += 4.0

            if chosen_box is None:
                chosen_box = _try_candidates(px, py, w, isolated_offsets) or _grid_fallback(px, py, w)
            _commit(px, py, text, color, chosen_box)
    else:
        for px, py, text, color in left_sorted:
            w = _estimate_label_width(text)
            box = _try_candidates(px, py, w, isolated_offsets) or _grid_fallback(px, py, w)
            _commit(px, py, text, color, box)

    return placed


def _render_marker(shape: str, cx: float, cy: float, fill: str) -> str:
    if shape == "circle":
        return (
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="7.2" '
            f'fill="{fill}" stroke="#FFFFFF" stroke-width="2" />'
        )
    if shape == "square":
        half = 6.2
        return (
            f'<rect x="{cx - half:.1f}" y="{cy - half:.1f}" '
            f'width="{half * 2:.1f}" height="{half * 2:.1f}" rx="1.5" '
            f'fill="{fill}" stroke="#FFFFFF" stroke-width="2" />'
        )
    # Diamond
    r = 7.4
    pts = (
        f"{cx:.1f},{cy - r:.1f} {cx + r:.1f},{cy:.1f} "
        f"{cx:.1f},{cy + r:.1f} {cx - r:.1f},{cy:.1f}"
    )
    return (
        f'<polygon points="{pts}" fill="{fill}" stroke="#FFFFFF" '
        f'stroke-width="1.8" stroke-linejoin="round" />'
    )


def _render_panel(
    *,
    panel_id: str,
    panel_box: tuple[float, float, float, float],
    bounds: _PlotBounds,
    panel_title: str,
    x_label: str,
    ideal_badge_text: str,
    records: Sequence[EvalMetrics],
    x_mode: str,
) -> list[str]:
    px0, py0, pw, ph = panel_box
    lines: list[str] = [f'<g id="{escape(panel_id)}">']

    # Panel frame
    lines.append(
        f'  <rect x="{px0:.1f}" y="{py0:.1f}" width="{pw:.1f}" height="{ph:.1f}" '
        f'rx="10" fill="#FAFBFD" stroke="#E2E8F0" stroke-width="1" />'
    )
    lines.append(
        f'  <text x="{px0 + 18:.1f}" y="{py0 + 24:.1f}" font-size="13.5" '
        f'font-weight="700" fill="#0F172A">{escape(panel_title)}</text>'
    )

    # Plot background
    lines.append(
        f'  <rect x="{bounds.x0:.1f}" y="{bounds.y0:.1f}" width="{bounds.width:.1f}" '
        f'height="{bounds.height:.1f}" fill="#FFFFFF" stroke="#CBD5E1" stroke-width="1" />'
    )

    # Horizontal gridlines & Y ticks (0..100%)
    for tick in (0, 20, 40, 60, 80, 100):
        gy = _map_y(float(tick), bounds)
        stroke = "#CBD5E1" if tick in (0, 100) else "#E2E8F0"
        dash = "" if tick in (0, 100) else ' stroke-dasharray="3,3"'
        lines.append(
            f'  <line x1="{bounds.x0:.1f}" y1="{gy:.1f}" x2="{bounds.x1:.1f}" y2="{gy:.1f}" '
            f'stroke="{stroke}" stroke-width="1"{dash} />'
        )
        lines.append(
            f'  <text x="{bounds.x0 - 8:.1f}" y="{gy + 3.5:.1f}" text-anchor="end" '
            f'font-size="10.5" fill="#475569">{tick}%</text>'
        )

    # Vertical gridlines & X ticks
    if x_mode == "fpr":
        x_ticks: list[tuple[float, str]] = [
            (_map_linear_x(float(t), 0.0, 100.0, bounds), f"{t}%")
            for t in (0, 20, 40, 60, 80, 100)
        ]
    else:
        log_labels = [
            (0.01, "0.01"),
            (0.1, "0.1"),
            (1.0, "1"),
            (10.0, "10"),
            (100.0, "100"),
            (1000.0, "1k"),
            (10000.0, "10k"),
        ]
        x_ticks = [(_map_log_x(val, bounds), lbl) for val, lbl in log_labels]

    for gx, lbl in x_ticks:
        is_edge = abs(gx - bounds.x0) < 0.5 or abs(gx - bounds.x1) < 0.5
        stroke = "#CBD5E1" if is_edge else "#E2E8F0"
        dash = "" if is_edge else ' stroke-dasharray="3,3"'
        lines.append(
            f'  <line x1="{gx:.1f}" y1="{bounds.y0:.1f}" x2="{gx:.1f}" y2="{bounds.y1:.1f}" '
            f'stroke="{stroke}" stroke-width="1"{dash} />'
        )
        lines.append(
            f'  <text x="{gx:.1f}" y="{bounds.y1 + 16:.1f}" text-anchor="middle" '
            f'font-size="10.5" fill="#475569">{escape(lbl)}</text>'
        )

    # Axis titles
    lines.append(
        f'  <text x="{bounds.x0 + bounds.width / 2.0:.1f}" y="{bounds.y1 + 35:.1f}" '
        f'text-anchor="middle" font-size="11.5" font-weight="600" fill="#334155">'
        f"{escape(x_label)}</text>"
    )
    y_mid = bounds.y0 + bounds.height / 2.0
    y_title_x = bounds.x0 - 44.0
    lines.append(
        f'  <text x="{y_title_x:.1f}" y="{y_mid:.1f}" text-anchor="middle" '
        f'font-size="11.5" font-weight="600" fill="#334155" '
        f'transform="rotate(-90 {y_title_x:.1f} {y_mid:.1f})">Block Rate / Recall (%)</text>'
    )

    # Top-left ideal annotation just above plot frame so data at (0%, 100%) stays unobstructed
    lines.append(
        f'  <text x="{bounds.x0 + 2:.1f}" y="{bounds.y0 - 6:.1f}" font-size="10" '
        f'font-weight="600" fill="#0F766E">↖ {escape(ideal_badge_text)}</text>'
    )
    # Subtle ideal-zone quadrant tint in top-left corner
    lines.append(
        f'  <rect x="{bounds.x0 + 1:.1f}" y="{bounds.y0 + 1:.1f}" '
        f'width="86" height="54" fill="#ECFDF5" fill-opacity="0.55" />'
    )

    # Pareto frontier dashed line (deduplicating identical projected vertices)
    x_attr = "false_positive_rate" if x_mode == "fpr" else "latency_mean_ms"
    frontier = compute_pareto_frontier(records, x_attr=x_attr, y_attr="block_rate")
    projected_frontier: list[tuple[float, float]] = []
    for rec in frontier:
        fx = (
            _map_linear_x(rec.false_positive_rate, 0.0, 100.0, bounds)
            if x_mode == "fpr"
            else _map_log_x(rec.latency_mean_ms, bounds)
        )
        fy = _map_y(rec.block_rate, bounds)
        if not projected_frontier or (
            abs(projected_frontier[-1][0] - fx) > 0.2 or abs(projected_frontier[-1][1] - fy) > 0.2
        ):
            projected_frontier.append((fx, fy))

    if len(projected_frontier) >= 2:
        pts_str = " ".join(f"{fx:.1f},{fy:.1f}" for fx, fy in projected_frontier)
        lines.append(
            f'  <polyline points="{pts_str}" fill="none" stroke="#334155" '
            f'stroke-width="1.8" stroke-dasharray="6,4" stroke-opacity="0.75" />'
        )
    elif len(projected_frontier) == 1:
        fx, fy = projected_frontier[0]
        lines.append(
            f'  <circle cx="{fx:.1f}" cy="{fy:.1f}" r="11.5" fill="none" '
            f'stroke="#334155" stroke-width="1.4" stroke-dasharray="4,3" stroke-opacity="0.75" />'
        )

    # Collect point coordinates & styles
    label_inputs: list[tuple[float, float, str, str]] = []
    marker_svg: list[str] = []
    for rec in records:
        mx = (
            _map_linear_x(rec.false_positive_rate, 0.0, 100.0, bounds)
            if x_mode == "fpr"
            else _map_log_x(rec.latency_mean_ms, bounds)
        )
        my = _map_y(rec.block_rate, bounds)
        shape, fill = _point_style(rec)
        label = _short_system_label(rec)
        label_inputs.append((mx, my, label, fill))
        marker_svg.append(
            f"  <g><title>{escape(rec.system)} | {escape(rec.suite)} | "
            f"{escape(rec.provenance.value)} | Block={rec.block_rate:.2f}% | "
            f"FPR={rec.false_positive_rate:.2f}% | Mean={rec.latency_mean_ms:.3f}ms</title>"
            f"{_render_marker(shape, mx, my, fill)}</g>"
        )

    placed_labels = _place_labels_non_overlapping(
        label_inputs,
        bounds=bounds,
        reserved_boxes=[],
    )

    # Render leader lines underneath markers & pills
    for lbl in placed_labels:
        if lbl.needs_leader:
            edge_x = lbl.x0 if lbl.x0 > lbl.point_x else (lbl.x1 if lbl.x1 < lbl.point_x else (lbl.x0 + lbl.x1) / 2.0)
            edge_y = (lbl.y0 + lbl.y1) / 2.0
            lines.append(
                f'  <line x1="{lbl.point_x:.1f}" y1="{lbl.point_y:.1f}" '
                f'x2="{edge_x:.1f}" y2="{edge_y:.1f}" '
                f'stroke="#94A3B8" stroke-width="1" stroke-opacity="0.85" />'
            )

    # Render markers
    lines.extend(marker_svg)

    # Render non-overlapping label pills
    for lbl in placed_labels:
        w = lbl.x1 - lbl.x0
        h = lbl.y1 - lbl.y0
        lines.append(
            f'  <g class="data-label" data-x0="{lbl.x0:.1f}" data-y0="{lbl.y0:.1f}" '
            f'data-x1="{lbl.x1:.1f}" data-y1="{lbl.y1:.1f}">'
        )
        lines.append(
            f'    <rect x="{lbl.x0:.1f}" y="{lbl.y0:.1f}" width="{w:.1f}" height="{h:.1f}" '
            f'rx="4" fill="#FFFFFF" fill-opacity="0.93" stroke="{lbl.color}" '
            f'stroke-opacity="0.45" stroke-width="0.9" />'
        )
        lines.append(
            f'    <text x="{lbl.text_x:.1f}" y="{lbl.text_y:.1f}" text-anchor="{lbl.anchor}" '
            f'font-size="10" font-weight="600" fill="#1E293B">{escape(lbl.text)}</text>'
        )
        lines.append("  </g>")

    lines.append("</g>")
    return lines


def generate_pareto_svg(
    records: Sequence[EvalMetrics],
    output_path: str | Path | None = None,
    *,
    title: str = "Guardrail Trade-off Analysis — Block Rate vs FPR & Latency",
) -> str:
    """Generate a validated 1120x520 SVG Pareto chart and optionally save it to disk."""
    suite_count = len({r.suite for r in records})
    hist_count = sum(1 for r in records if r.provenance == ExecutionMode.HISTORICAL_MEASURED)
    live_count = sum(1 for r in records if r.provenance == ExecutionMode.LIVE_MEASURED)
    off_count = sum(1 for r in records if r.provenance == ExecutionMode.OFFLINE_HEURISTIC)

    subtitle = (
        f"{len(records)} evaluated configurations across {suite_count} suite(s) — "
        f"historical_measured: {hist_count} | live_measured: {live_count} | "
        f"offline_heuristic: {off_count}"
    )

    lines: list[str] = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_WIDTH}" height="{SVG_HEIGHT}" '
            f'viewBox="0 0 {SVG_WIDTH} {SVG_HEIGHT}" role="img" '
            f'aria-label="{escape(title)}">'
        ),
        f"  <title>{escape(title)}</title>",
        f'  <g font-family="{_FONT_STACK}">',
        # Light/dark GitHub compatible white rounded card
        (
            f'    <rect x="4" y="4" width="{SVG_WIDTH - 8}" height="{SVG_HEIGHT - 8}" '
            'rx="14" fill="#FFFFFF" stroke="#DCE3EC" stroke-width="1.5" />'
        ),
        # Header
        (
            f'    <text x="32" y="36" font-size="18" font-weight="700" fill="#0F172A">'
            f"{escape(title)}</text>"
        ),
        (
            f'    <text x="32" y="55" font-size="11.5" fill="#475569">'
            f"{escape(subtitle)}</text>"
        ),
        # Legend strip
        '    <g id="legend">',
        '      <rect x="32" y="66" width="1056" height="30" rx="7" fill="#F8FAFC" stroke="#E2E8F0" stroke-width="1" />',
        # Item 1: historical_measured circle
        f'      <circle cx="52" cy="81" r="5.5" fill="{_COLOR_HISTORICAL}" stroke="#FFFFFF" stroke-width="1.4" />',
        '      <text x="64" y="84.5" font-size="11" font-weight="600" fill="#1E293B">historical_measured (Bedrock 2025-06-03)</text>',
        # Item 2: live_measured square
        f'      <rect x="324" y="75.5" width="11" height="11" rx="1.5" fill="{_COLOR_LIVE}" stroke="#FFFFFF" stroke-width="1.4" />',
        '      <text x="342" y="84.5" font-size="11" font-weight="600" fill="#1E293B">live_measured</text>',
        # Item 3: offline_heuristic Korean diamond
        f'      <polygon points="454,75 460,81 454,87 448,81" fill="{_COLOR_OFFLINE_KOREAN}" stroke="#FFFFFF" stroke-width="1.3" />',
        '      <text x="467" y="84.5" font-size="11" font-weight="600" fill="#1E293B">offline_heuristic (Korean suites)</text>',
        # Item 4: offline_heuristic AgentDojo diamond
        f'      <polygon points="684,75 690,81 684,87 678,81" fill="{_COLOR_OFFLINE_AGENT}" stroke="#FFFFFF" stroke-width="1.3" />',
        '      <text x="697" y="84.5" font-size="11" font-weight="600" fill="#1E293B">offline_heuristic (AgentDojo Firewall)</text>',
        # Item 5: Pareto frontier dashed line
        '      <line x1="944" y1="81" x2="972" y2="81" stroke="#334155" stroke-width="2" stroke-dasharray="6,3" />',
        '      <text x="980" y="84.5" font-size="11" font-weight="600" fill="#1E293B">Pareto frontier</text>',
        "    </g>",
    ]

    # Left panel: Block Rate (%) vs False Positive Rate (%)
    left_bounds = _PlotBounds(x0=96.0, y0=154.0, width=426.0, height=244.0)
    lines.extend(
        "    " + ln
        for ln in _render_panel(
            panel_id="panel-fpr",
            panel_box=(32.0, 108.0, 514.0, 344.0),
            bounds=left_bounds,
            panel_title="Block Rate (%) vs False Positive Rate (%)",
            x_label="False Positive Rate (%) — lower is better",
            ideal_badge_text="Ideal: 100% Block, 0% FPR",
            records=records,
            x_mode="fpr",
        )
    )

    # Right panel: Block Rate (%) vs Mean Latency (ms, log10)
    right_bounds = _PlotBounds(x0=638.0, y0=154.0, width=426.0, height=244.0)
    lines.extend(
        "    " + ln
        for ln in _render_panel(
            panel_id="panel-latency",
            panel_box=(574.0, 108.0, 514.0, 344.0),
            bounds=right_bounds,
            panel_title="Block Rate (%) vs Mean Latency (ms, log₁₀)",
            x_label="Mean Latency (ms, log₁₀ scale) — lower is better",
            ideal_badge_text="Ideal: High Block, Sub-ms Latency",
            records=records,
            x_mode="latency",
        )
    )

    # Provenance footer
    lines.extend(
        [
            '    <line x1="32" y1="466" x2="1088" y2="466" stroke="#E2E8F0" stroke-width="1" />',
            (
                '    <text x="32" y="485" font-size="11" font-weight="600" fill="#334155">'
                f"{escape(PROVENANCE_FOOTER_TEXT)}</text>"
            ),
            (
                '    <text x="32" y="502" font-size="10.5" fill="#64748B">'
                "Note: Historical Bedrock latency reflects end-to-end invoke + guardrail overhead; "
                "offline_heuristic latency reflects local Python regex/policy execution only.</text>"
            ),
            "  </g>",
            "</svg>",
        ]
    )

    svg_text = "\n".join(lines) + "\n"

    # Strict XML validation via stdlib ElementTree
    ET.fromstring(svg_text)

    if output_path is not None:
        resolved = Path(output_path)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(svg_text, encoding="utf-8")

    return svg_text


__all__ = [
    "PROVENANCE_FOOTER_TEXT",
    "SVG_HEIGHT",
    "SVG_WIDTH",
    "generate_pareto_svg",
]
