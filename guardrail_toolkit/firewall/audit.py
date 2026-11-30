"""Zero-raw-content JSONL audit logger for Pre-Execution Agent Firewall."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from guardrail_toolkit.types import GuardrailDecision, Stage, sha256_text

_UNSAFE_META_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "args",
        "arguments",
        "body",
        "content",
        "output",
        "password",
        "payload",
        "prompt",
        "raw",
        "raw_input",
        "raw_input_text",
        "raw_output",
        "raw_text",
        "redacted_text",
        "result",
        "secret",
        "text",
        "token",
        "value",
    }
)


def _sanitize_meta_value(value: Any, *, raw_input_text: str) -> Any:
    """Recursively keep only safe scalar counts, flags, and bounded non-raw labels."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        if raw_input_text and len(raw_input_text) >= 8 and raw_input_text in value:
            return "[omitted]"
        return value[:128]
    if isinstance(value, (list, tuple)):
        return [
            _sanitize_meta_value(item, raw_input_text=raw_input_text)
            for item in value[:64]
        ]
    if isinstance(value, dict):
        return _sanitize_meta_dict(value, raw_input_text=raw_input_text)
    return type(value).__name__


def _sanitize_meta_dict(
    meta: dict[str, Any] | None, *, raw_input_text: str
) -> dict[str, Any]:
    """Filter out keys that could carry raw content and sanitize remaining values."""
    if not meta:
        return {}
    sanitized: dict[str, Any] = {}
    for key, val in meta.items():
        key_str = str(key)
        if key_str.lower() in _UNSAFE_META_KEYS:
            continue
        sanitized[key_str] = _sanitize_meta_value(val, raw_input_text=raw_input_text)
    return sanitized


class AuditLogger:
    """Thread-safe JSONL audit logger guaranteeing zero raw content leakage.

    Records only hashes, lengths, policy reason codes, categories, entity types,
    and safe scalar metadata. Raw prompts, tool arguments, PII, and secrets are
    never serialized to disk or stored in memory.
    """

    def __init__(
        self,
        log_path: str | Path | None = None,
        stream: TextIO | None = None,
        *,
        keep_in_memory: bool = True,
        max_memory_events: int | None = 10_000,
    ) -> None:
        self.log_path: Path | None = Path(log_path) if log_path is not None else None
        self.stream: TextIO | None = stream
        self.keep_in_memory: bool = keep_in_memory
        self.max_memory_events: int | None = max_memory_events
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def record(
        self,
        stage: Stage,
        tool_name: str | None,
        decision: GuardrailDecision,
        *,
        raw_input_text: str,
        request_id: str | None = None,
        extra_safe_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build and persist a strictly safe audit event without any raw text."""
        timestamp_utc = (
            datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
        event: dict[str, Any] = {
            "timestamp_utc": timestamp_utc,
            "event_id": uuid.uuid4().hex,
            "request_id": request_id,
            "stage": stage.value,
            "tool_name": tool_name,
            "decision": decision.action.value,
            "allowed": bool(decision.allowed),
            "backend": decision.backend,
            "execution_mode": decision.execution_mode.value,
            "latency_ms": round(float(decision.latency_ms), 3),
            "reasons": [str(reason) for reason in decision.reasons],
            "categories": {
                str(category): round(float(score), 4)
                for category, score in decision.categories.items()
            },
            "pii_types": sorted({match.entity_type for match in decision.pii_matches}),
            "pii_match_count": len(decision.pii_matches),
            "input_sha256": sha256_text(raw_input_text),
            "input_length": len(raw_input_text),
            "meta": _sanitize_meta_dict(
                extra_safe_meta, raw_input_text=raw_input_text
            ),
        }

        line = json.dumps(event, ensure_ascii=False) + "\n"
        with self._lock:
            if self.keep_in_memory:
                self.events.append(event)
                if (
                    self.max_memory_events is not None
                    and len(self.events) > self.max_memory_events
                ):
                    overflow = len(self.events) - self.max_memory_events
                    del self.events[:overflow]

            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()

            if self.stream is not None:
                self.stream.write(line)
                self.stream.flush()

        return event

    def clear_memory(self) -> None:
        """Clear in-memory buffered events."""
        with self._lock:
            self.events.clear()
