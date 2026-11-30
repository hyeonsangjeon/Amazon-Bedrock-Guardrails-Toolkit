"""Configuration loaders for multi-backend policies and Agent Firewall."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from guardrail_toolkit.backends.base import (
    CompositeGuardrail,
    GuardrailBackend,
    create_backend,
)


@dataclass
class ToolPolicy:
    """Per-tool allow/deny and argument safety rules."""

    allowed_tools: set[str] | None = None
    denied_tools: set[str] = field(default_factory=set)
    block_shell_metachars_for: set[str] = field(
        default_factory=lambda: {"shell", "bash", "exec", "run_command", "terminal"}
    )
    max_argument_chars: int = 32_768


@dataclass
class FirewallConfig:
    """Configuration for Pre-Execution Agent Firewall."""

    fail_closed: bool = True
    redact_pii_in_args: bool = True
    inspect_outputs: bool = True
    audit_log_path: str | None = None
    tool_policy: ToolPolicy = field(default_factory=ToolPolicy)


@dataclass
class ToolkitConfig:
    """Top-level configuration combining backends and firewall settings."""

    backends: list[dict[str, Any]] = field(default_factory=list)
    firewall: FirewallConfig = field(default_factory=FirewallConfig)


def default_offline_config(audit_log_path: str | None = None) -> ToolkitConfig:
    """Return a zero-credential offline pipeline (Korean PII + Offline Policy)."""
    return ToolkitConfig(
        backends=[
            {"type": "korean_pii", "mode": "redact", "block_secrets": True},
            {"type": "offline_policy", "enable_injection_detection": True},
        ],
        firewall=FirewallConfig(
            fail_closed=True,
            redact_pii_in_args=True,
            inspect_outputs=True,
            audit_log_path=audit_log_path,
        ),
    )


def load_toolkit_config(path: str | Path) -> ToolkitConfig:
    """Load ToolkitConfig from a UTF-8 JSON file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    fw_raw = data.get("firewall", {})
    tp_raw = fw_raw.get("tool_policy", {})
    allowed_raw = tp_raw.get("allowed_tools")
    tool_policy = ToolPolicy(
        allowed_tools=set(allowed_raw) if allowed_raw is not None else None,
        denied_tools=set(tp_raw.get("denied_tools", [])),
        block_shell_metachars_for=set(
            tp_raw.get(
                "block_shell_metachars_for",
                ["shell", "bash", "exec", "run_command", "terminal"],
            )
        ),
        max_argument_chars=int(tp_raw.get("max_argument_chars", 32_768)),
    )
    firewall = FirewallConfig(
        fail_closed=bool(fw_raw.get("fail_closed", True)),
        redact_pii_in_args=bool(fw_raw.get("redact_pii_in_args", True)),
        inspect_outputs=bool(fw_raw.get("inspect_outputs", True)),
        audit_log_path=fw_raw.get("audit_log_path"),
        tool_policy=tool_policy,
    )
    backends = list(data.get("backends", []))
    return ToolkitConfig(backends=backends, firewall=firewall)


def build_pipeline_from_config(config: ToolkitConfig) -> GuardrailBackend:
    """Instantiate a single or composite guardrail backend from ToolkitConfig."""
    if not config.backends:
        config = default_offline_config(audit_log_path=config.firewall.audit_log_path)
    instances: list[GuardrailBackend] = []
    for spec in config.backends:
        spec_copy = dict(spec)
        backend_type = spec_copy.pop("type")
        instances.append(create_backend(backend_type, **spec_copy))
    if len(instances) == 1:
        return instances[0]
    return CompositeGuardrail(instances, fail_closed=config.firewall.fail_closed)
