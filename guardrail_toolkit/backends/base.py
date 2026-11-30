"""Abstract backend interface, composite pipeline, and registry."""

from __future__ import annotations

import importlib
import time
from abc import ABC, abstractmethod
from typing import Any

from guardrail_toolkit.types import (
    Action,
    BackendCapabilities,
    ExecutionMode,
    GuardrailDecision,
    PIIMatch,
)


class GuardrailBackend(ABC):
    """Unified interface implemented by every guardrail backend."""

    name: str = "base"
    capabilities: BackendCapabilities = BackendCapabilities()

    @abstractmethod
    def evaluate_input(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        """Inspect user prompt or pre-execution tool arguments."""

    def evaluate_output(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        """Inspect model response or post-execution tool output."""
        return self.evaluate_input(text, context=context)

    def healthcheck(self) -> dict[str, Any]:
        """Return lightweight readiness metadata without leaking secrets."""
        return {
            "backend": self.name,
            "ready": True,
            "requires_network": self.capabilities.requires_network,
            "execution_mode": self.capabilities.default_execution_mode.value,
        }


class CompositeGuardrail(GuardrailBackend):
    """Ordered guardrail pipeline chaining redaction, local filters, and cloud APIs."""

    def __init__(
        self,
        backends: list[GuardrailBackend],
        *,
        name: str = "composite",
        fail_closed: bool = True,
        short_circuit_on_block: bool = True,
    ) -> None:
        if not backends:
            raise ValueError("CompositeGuardrail requires at least one backend.")
        self.backends = list(backends)
        self.name = name
        self.fail_closed = fail_closed
        self.short_circuit_on_block = short_circuit_on_block
        self.capabilities = BackendCapabilities(
            supports_input=any(b.capabilities.supports_input for b in self.backends),
            supports_output=any(b.capabilities.supports_output for b in self.backends),
            supports_prompt_shield=any(b.capabilities.supports_prompt_shield for b in self.backends),
            supports_pii_redaction=any(b.capabilities.supports_pii_redaction for b in self.backends),
            requires_network=any(b.capabilities.requires_network for b in self.backends),
            default_execution_mode=(
                ExecutionMode.LIVE_MEASURED
                if any(
                    b.capabilities.default_execution_mode == ExecutionMode.LIVE_MEASURED
                    for b in self.backends
                )
                else ExecutionMode.OFFLINE_HEURISTIC
            ),
        )

    def _run_stage(
        self, text: str, *, is_output: bool, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        start = time.perf_counter()
        current_text = text
        redacted_any = False
        blocked = False
        reasons: list[str] = []
        categories: dict[str, float] = {}
        pii_matches: list[PIIMatch] = []
        stage_breakdown: list[dict[str, Any]] = []
        saw_live = False

        for backend in self.backends:
            try:
                decision = (
                    backend.evaluate_output(current_text, context=context)
                    if is_output
                    else backend.evaluate_input(current_text, context=context)
                )
            except Exception as exc:
                stage_ms = (time.perf_counter() - start) * 1000.0
                reason = f"{backend.name}:error:{type(exc).__name__}"
                reasons.append(reason)
                stage_breakdown.append(
                    {
                        "backend": backend.name,
                        "action": Action.BLOCK.value if self.fail_closed else Action.ALLOW.value,
                        "error": type(exc).__name__,
                    }
                )
                if self.fail_closed:
                    return GuardrailDecision(
                        allowed=False,
                        action=Action.BLOCK,
                        backend=self.name,
                        execution_mode=self.capabilities.default_execution_mode,
                        latency_ms=stage_ms,
                        reasons=reasons,
                        categories=categories,
                        redacted_text=current_text if redacted_any else None,
                        pii_matches=pii_matches,
                        metadata={"stages": stage_breakdown, "fail_closed": True},
                    )
                continue

            if decision.execution_mode == ExecutionMode.LIVE_MEASURED:
                saw_live = True

            stage_breakdown.append(
                {
                    "backend": decision.backend,
                    "action": decision.action.value,
                    "execution_mode": decision.execution_mode.value,
                    "latency_ms": round(decision.latency_ms, 3),
                }
            )
            reasons.extend(decision.reasons)
            for cat, score in decision.categories.items():
                categories[cat] = max(categories.get(cat, 0.0), float(score))
            pii_matches.extend(decision.pii_matches)

            if decision.redacted_text is not None:
                current_text = decision.redacted_text
                redacted_any = True

            if decision.action == Action.BLOCK or not decision.allowed:
                blocked = True
                if self.short_circuit_on_block:
                    break

        total_ms = (time.perf_counter() - start) * 1000.0
        final_action = Action.BLOCK if blocked else (Action.REDACT if redacted_any else Action.ALLOW)
        final_mode = (
            ExecutionMode.LIVE_MEASURED if saw_live else ExecutionMode.OFFLINE_HEURISTIC
        )
        return GuardrailDecision(
            allowed=not blocked,
            action=final_action,
            backend=self.name,
            execution_mode=final_mode,
            latency_ms=total_ms,
            reasons=reasons,
            categories=categories,
            redacted_text=current_text if redacted_any else None,
            pii_matches=pii_matches,
            metadata={"stages": stage_breakdown},
        )

    def evaluate_input(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        return self._run_stage(text, is_output=False, context=context)

    def evaluate_output(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        return self._run_stage(text, is_output=True, context=context)

    def healthcheck(self) -> dict[str, Any]:
        checks = [b.healthcheck() for b in self.backends]
        return {
            "backend": self.name,
            "ready": all(c.get("ready", False) for c in checks),
            "stages": checks,
        }


_BUILTIN_BACKENDS: dict[str, tuple[str, str]] = {
    "bedrock": ("guardrail_toolkit.backends.bedrock", "BedrockGuardrailBackend"),
    "azure": ("guardrail_toolkit.backends.azure_content_safety", "AzureContentSafetyBackend"),
    "azure_content_safety": (
        "guardrail_toolkit.backends.azure_content_safety",
        "AzureContentSafetyBackend",
    ),
    "ollama": ("guardrail_toolkit.backends.local_llm", "LocalGuardBackend"),
    "mlx": ("guardrail_toolkit.backends.local_llm", "LocalGuardBackend"),
    "local_llm": ("guardrail_toolkit.backends.local_llm", "LocalGuardBackend"),
    "korean_pii": ("guardrail_toolkit.backends.korean_pii", "KoreanPIIBackend"),
    "offline_policy": ("guardrail_toolkit.backends.offline_policy", "OfflinePolicyBackend"),
}


class BackendRegistry:
    """Registry supporting lazy loading of built-in and custom guardrail backends."""

    def __init__(self) -> None:
        self._custom: dict[str, type[GuardrailBackend]] = {}

    def register(self, name: str, cls: type[GuardrailBackend]) -> None:
        self._custom[name.lower()] = cls

    def list_names(self) -> list[str]:
        return sorted(set(_BUILTIN_BACKENDS.keys()) | set(self._custom.keys()))

    def create(self, backend_type: str, **kwargs: Any) -> GuardrailBackend:
        key = backend_type.lower()
        if key in self._custom:
            return self._custom[key](**kwargs)
        if key not in _BUILTIN_BACKENDS:
            available = ", ".join(self.list_names())
            raise ValueError(f"Unknown backend '{backend_type}'. Available: {available}")
        module_path, class_name = _BUILTIN_BACKENDS[key]
        module = importlib.import_module(module_path)
        cls = getattr(module, class_name)
        if key in ("ollama", "mlx") and "provider" not in kwargs:
            kwargs["provider"] = key
        return cls(**kwargs)


default_registry = BackendRegistry()


def create_backend(backend_type: str, **kwargs: Any) -> GuardrailBackend:
    """Instantiate a registered guardrail backend by short name."""
    return default_registry.create(backend_type, **kwargs)
