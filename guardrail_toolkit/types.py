"""Core types and provenance contracts for guardrail_toolkit."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ExecutionMode(str, Enum):
    """Explicit provenance of a guardrail decision or benchmark result."""

    LIVE_MEASURED = "live_measured"
    OFFLINE_HEURISTIC = "offline_heuristic"
    HISTORICAL_MEASURED = "historical_measured"


class Action(str, Enum):
    """Normalized enforcement action returned by any backend or firewall."""

    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"


class Stage(str, Enum):
    """Execution stage where the guardrail inspection occurred."""

    INPUT = "input"
    OUTPUT = "output"
    PRE_TOOL_CALL = "pre_tool_call"
    POST_TOOL_RESULT = "post_tool_result"
    MCP_REQUEST = "mcp_request"
    MCP_RESPONSE = "mcp_response"


def sha256_text(text: str) -> str:
    """Return hex SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PIIMatch:
    """Metadata describing a detected PII or secret span without storing raw text."""

    entity_type: str
    start: int
    end: int
    placeholder: str
    confidence: float = 1.0
    value_sha256: str = ""

    def to_safe_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "start": self.start,
            "end": self.end,
            "placeholder": self.placeholder,
            "confidence": round(self.confidence, 4),
            "value_sha256": self.value_sha256,
        }


@dataclass(frozen=True)
class BackendCapabilities:
    """Declared capabilities of a guardrail backend."""

    supports_input: bool = True
    supports_output: bool = True
    supports_prompt_shield: bool = False
    supports_pii_redaction: bool = False
    requires_network: bool = False
    default_execution_mode: ExecutionMode = ExecutionMode.OFFLINE_HEURISTIC


@dataclass
class GuardrailDecision:
    """Normalized decision emitted by any backend or composite pipeline."""

    allowed: bool
    action: Action
    backend: str
    execution_mode: ExecutionMode
    latency_ms: float
    reasons: list[str] = field(default_factory=list)
    categories: dict[str, float] = field(default_factory=dict)
    redacted_text: str | None = None
    pii_matches: list[PIIMatch] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_safe_dict(self) -> dict[str, Any]:
        """Serialize decision for audit logs with zero raw input/secret exposure."""
        return {
            "allowed": self.allowed,
            "action": self.action.value,
            "backend": self.backend,
            "execution_mode": self.execution_mode.value,
            "latency_ms": round(self.latency_ms, 3),
            "reasons": list(self.reasons),
            "categories": {k: round(float(v), 4) for k, v in self.categories.items()},
            "pii_types": sorted({m.entity_type for m in self.pii_matches}),
            "pii_match_count": len(self.pii_matches),
            "redacted": self.redacted_text is not None,
        }
