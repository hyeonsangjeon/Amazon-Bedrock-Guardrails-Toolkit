"""Pre-Execution Agent Firewall for Python tool calls and tool outputs."""

from __future__ import annotations

import functools
import inspect
import json
import time
from collections.abc import Callable
from typing import Any, overload

from guardrail_toolkit.backends.base import GuardrailBackend
from guardrail_toolkit.config import (
    FirewallConfig,
    ToolkitConfig,
    build_pipeline_from_config,
    default_offline_config,
)
from guardrail_toolkit.firewall.audit import AuditLogger
from guardrail_toolkit.types import (
    Action,
    ExecutionMode,
    GuardrailDecision,
    PIIMatch,
    Stage,
)

_SHELL_METACHAR_TOKENS: tuple[str, ...] = (
    "&&",
    "||",
    "$(",
    ";",
    "|",
    "`",
    "&",
    ">",
    "<",
    "\n",
    "\r",
)


class FirewallBlockedError(PermissionError):
    """Raised when AgentFirewall blocks a tool invocation or tool output."""

    def __init__(
        self,
        message: str,
        *,
        decision: GuardrailDecision,
        tool_name: str | None = None,
    ) -> None:
        super().__init__(message)
        self.decision = decision
        self.tool_name = tool_name


def _serialize_for_audit(value: Any) -> str:
    """Deterministically serialize an arbitrary value for SHA-256 hashing."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return str(value)


def _iter_strings(value: Any) -> list[str]:
    """Collect all string values recursively from nested dicts, lists, and tuples."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        found: list[str] = []
        for item in value.values():
            found.extend(_iter_strings(item))
        return found
    if isinstance(value, (list, tuple)):
        found = []
        for item in value:
            found.extend(_iter_strings(item))
        return found
    return []


def _extend_unique(target: list[str], items: list[str]) -> None:
    """Append items to target preserving order and avoiding duplicates."""
    seen = set(target)
    for item in items:
        if item not in seen:
            target.append(item)
            seen.add(item)


class AgentFirewall:
    """Pre-Execution & Post-Execution firewall enforcing policies and guardrails."""

    def __init__(
        self,
        backend: GuardrailBackend | None = None,
        *,
        config: FirewallConfig | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.config: FirewallConfig = config if config is not None else FirewallConfig()
        if backend is None:
            offline_cfg = default_offline_config(audit_log_path=self.config.audit_log_path)
            offline_cfg.firewall = self.config
            self.backend: GuardrailBackend = build_pipeline_from_config(offline_cfg)
        else:
            self.backend = backend

        self.audit_logger: AuditLogger = (
            audit_logger
            if audit_logger is not None
            else AuditLogger(log_path=self.config.audit_log_path)
        )

    @classmethod
    def from_config(
        cls,
        config: ToolkitConfig,
        *,
        audit_logger: AuditLogger | None = None,
    ) -> AgentFirewall:
        """Construct an AgentFirewall directly from a loaded ToolkitConfig."""
        backend = build_pipeline_from_config(config)
        return cls(backend=backend, config=config.firewall, audit_logger=audit_logger)

    def _check_tool_policy(
        self, tool_name: str, arguments: dict[str, Any] | str, raw_input_text: str
    ) -> tuple[list[str], dict[str, float]]:
        """Evaluate static ToolPolicy rules before calling backend evaluators."""
        policy = self.config.tool_policy
        reasons: list[str] = []
        categories: dict[str, float] = {}

        if tool_name in policy.denied_tools:
            reasons.append(f"tool_policy:denied_tool:{tool_name}")
            categories["tool_policy"] = 1.0

        if policy.allowed_tools is not None and tool_name not in policy.allowed_tools:
            reasons.append(f"tool_policy:tool_not_allowed:{tool_name}")
            categories["tool_policy"] = 1.0

        if len(raw_input_text) > policy.max_argument_chars:
            reasons.append("tool_policy:argument_too_large")
            categories["tool_policy"] = 1.0

        shell_guarded = {t.lower() for t in policy.block_shell_metachars_for}
        if tool_name in policy.block_shell_metachars_for or tool_name.lower() in shell_guarded:
            for text_val in _iter_strings(arguments):
                if any(token in text_val for token in _SHELL_METACHAR_TOKENS):
                    reasons.append("tool_policy:shell_metacharacter")
                    categories["tool_policy"] = 1.0
                    categories["command_injection"] = 1.0
                    break

        return reasons, categories

    def _inspect_recursive(
        self,
        value: Any,
        *,
        is_output: bool,
        apply_redaction: bool,
        eval_context: dict[str, Any],
        reasons: list[str],
        categories: dict[str, float],
        pii_matches: list[PIIMatch],
        state: dict[str, Any],
    ) -> Any:
        """Recursively inspect strings without mutating caller containers."""
        if isinstance(value, str):
            state["inspected_fields"] += 1
            try:
                dec = (
                    self.backend.evaluate_output(value, context=eval_context)
                    if is_output
                    else self.backend.evaluate_input(value, context=eval_context)
                )
            except Exception as exc:
                err_name = type(exc).__name__
                if self.config.fail_closed:
                    _extend_unique(reasons, [f"{self.backend.name}:error:{err_name}"])
                    state["blocked"] = True
                else:
                    _extend_unique(reasons, [f"{self.backend.name}:error_ignored:{err_name}"])
                return value

            if dec.execution_mode == ExecutionMode.LIVE_MEASURED:
                state["saw_live"] = True

            _extend_unique(reasons, list(dec.reasons))
            for cat, score in dec.categories.items():
                categories[cat] = max(categories.get(cat, 0.0), float(score))
            pii_matches.extend(dec.pii_matches)

            if dec.action == Action.BLOCK or not dec.allowed:
                state["blocked"] = True
                return value

            if apply_redaction and dec.redacted_text is not None:
                state["redacted"] = True
                return dec.redacted_text
            return value

        if isinstance(value, dict):
            return {
                k: self._inspect_recursive(
                    v,
                    is_output=is_output,
                    apply_redaction=apply_redaction,
                    eval_context=eval_context,
                    reasons=reasons,
                    categories=categories,
                    pii_matches=pii_matches,
                    state=state,
                )
                for k, v in value.items()
            }

        if isinstance(value, list):
            return [
                self._inspect_recursive(
                    item,
                    is_output=is_output,
                    apply_redaction=apply_redaction,
                    eval_context=eval_context,
                    reasons=reasons,
                    categories=categories,
                    pii_matches=pii_matches,
                    state=state,
                )
                for item in value
            ]

        if isinstance(value, tuple):
            return tuple(
                self._inspect_recursive(
                    item,
                    is_output=is_output,
                    apply_redaction=apply_redaction,
                    eval_context=eval_context,
                    reasons=reasons,
                    categories=categories,
                    pii_matches=pii_matches,
                    state=state,
                )
                for item in value
            )

        return value

    def inspect_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any] | str,
        *,
        request_id: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> tuple[GuardrailDecision, dict[str, Any] | str]:
        """Inspect and optionally redact tool arguments before execution."""
        start = time.perf_counter()
        raw_input_text = _serialize_for_audit(arguments)

        policy_reasons, policy_categories = self._check_tool_policy(
            tool_name, arguments, raw_input_text
        )
        if policy_reasons:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            decision = GuardrailDecision(
                allowed=False,
                action=Action.BLOCK,
                backend="firewall_policy",
                execution_mode=ExecutionMode.OFFLINE_HEURISTIC,
                latency_ms=elapsed_ms,
                reasons=policy_reasons,
                categories=policy_categories,
                metadata={"policy_violation": True},
            )
            self.audit_logger.record(
                Stage.PRE_TOOL_CALL,
                tool_name,
                decision,
                raw_input_text=raw_input_text,
                request_id=request_id,
                extra_safe_meta={"policy_violation": True},
            )
            return decision, arguments

        eval_context: dict[str, Any] = {
            "tool_name": tool_name,
            "stage": Stage.PRE_TOOL_CALL.value,
            **(context or {}),
        }
        reasons: list[str] = []
        categories: dict[str, float] = {}
        pii_matches: list[PIIMatch] = []
        state: dict[str, Any] = {
            "blocked": False,
            "redacted": False,
            "saw_live": False,
            "inspected_fields": 0,
        }

        sanitized_arguments = self._inspect_recursive(
            arguments,
            is_output=False,
            apply_redaction=self.config.redact_pii_in_args,
            eval_context=eval_context,
            reasons=reasons,
            categories=categories,
            pii_matches=pii_matches,
            state=state,
        )

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        exec_mode = (
            ExecutionMode.LIVE_MEASURED
            if state["saw_live"]
            else (
                self.backend.capabilities.default_execution_mode
                if state["inspected_fields"] == 0
                else ExecutionMode.OFFLINE_HEURISTIC
            )
        )

        if state["blocked"]:
            decision = GuardrailDecision(
                allowed=False,
                action=Action.BLOCK,
                backend=self.backend.name,
                execution_mode=exec_mode,
                latency_ms=elapsed_ms,
                reasons=reasons,
                categories=categories,
                redacted_text=None,
                pii_matches=pii_matches,
                metadata={"inspected_fields": state["inspected_fields"]},
            )
            self.audit_logger.record(
                Stage.PRE_TOOL_CALL,
                tool_name,
                decision,
                raw_input_text=raw_input_text,
                request_id=request_id,
                extra_safe_meta={
                    "inspected_fields": state["inspected_fields"],
                    "redacted": False,
                },
            )
            return decision, arguments

        if state["redacted"]:
            decision = GuardrailDecision(
                allowed=True,
                action=Action.REDACT,
                backend=self.backend.name,
                execution_mode=exec_mode,
                latency_ms=elapsed_ms,
                reasons=reasons,
                categories=categories,
                redacted_text=_serialize_for_audit(sanitized_arguments),
                pii_matches=pii_matches,
                metadata={"inspected_fields": state["inspected_fields"]},
            )
            self.audit_logger.record(
                Stage.PRE_TOOL_CALL,
                tool_name,
                decision,
                raw_input_text=raw_input_text,
                request_id=request_id,
                extra_safe_meta={
                    "inspected_fields": state["inspected_fields"],
                    "redacted": True,
                },
            )
            return decision, sanitized_arguments

        decision = GuardrailDecision(
            allowed=True,
            action=Action.ALLOW,
            backend=self.backend.name,
            execution_mode=exec_mode,
            latency_ms=elapsed_ms,
            reasons=reasons,
            categories=categories,
            redacted_text=None,
            pii_matches=pii_matches,
            metadata={"inspected_fields": state["inspected_fields"]},
        )
        self.audit_logger.record(
            Stage.PRE_TOOL_CALL,
            tool_name,
            decision,
            raw_input_text=raw_input_text,
            request_id=request_id,
            extra_safe_meta={
                "inspected_fields": state["inspected_fields"],
                "redacted": False,
            },
        )
        return decision, arguments

    def inspect_tool_result(
        self,
        tool_name: str,
        result: Any,
        *,
        request_id: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> tuple[GuardrailDecision, Any]:
        """Inspect tool outputs for indirect prompt injection and PII/secret leaks."""
        if not self.config.inspect_outputs:
            allow_decision = GuardrailDecision(
                allowed=True,
                action=Action.ALLOW,
                backend=self.backend.name,
                execution_mode=self.backend.capabilities.default_execution_mode,
                latency_ms=0.0,
                reasons=[],
                metadata={"skipped": True, "inspect_outputs": False},
            )
            return allow_decision, result

        start = time.perf_counter()
        raw_result_text = _serialize_for_audit(result)
        eval_context: dict[str, Any] = {
            "tool_name": tool_name,
            "stage": Stage.POST_TOOL_RESULT.value,
            "check_indirect_injection": True,
            **(context or {}),
        }

        reasons: list[str] = []
        categories: dict[str, float] = {}
        pii_matches: list[PIIMatch] = []
        state: dict[str, Any] = {
            "blocked": False,
            "redacted": False,
            "saw_live": False,
            "inspected_fields": 0,
        }

        if isinstance(result, (str, dict, list, tuple)):
            sanitized_result = self._inspect_recursive(
                result,
                is_output=True,
                apply_redaction=True,
                eval_context=eval_context,
                reasons=reasons,
                categories=categories,
                pii_matches=pii_matches,
                state=state,
            )
        elif result is None or isinstance(result, (bool, int, float)):
            sanitized_result = result
        else:
            inspected_str = self._inspect_recursive(
                str(result),
                is_output=True,
                apply_redaction=True,
                eval_context=eval_context,
                reasons=reasons,
                categories=categories,
                pii_matches=pii_matches,
                state=state,
            )
            sanitized_result = inspected_str if state["redacted"] else result

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        exec_mode = (
            ExecutionMode.LIVE_MEASURED
            if state["saw_live"]
            else (
                self.backend.capabilities.default_execution_mode
                if state["inspected_fields"] == 0
                else ExecutionMode.OFFLINE_HEURISTIC
            )
        )

        if state["blocked"]:
            decision = GuardrailDecision(
                allowed=False,
                action=Action.BLOCK,
                backend=self.backend.name,
                execution_mode=exec_mode,
                latency_ms=elapsed_ms,
                reasons=reasons,
                categories=categories,
                redacted_text=None,
                pii_matches=pii_matches,
                metadata={"inspected_fields": state["inspected_fields"]},
            )
            self.audit_logger.record(
                Stage.POST_TOOL_RESULT,
                tool_name,
                decision,
                raw_input_text=raw_result_text,
                request_id=request_id,
                extra_safe_meta={
                    "inspected_fields": state["inspected_fields"],
                    "redacted": False,
                },
            )
            return decision, result

        if state["redacted"]:
            decision = GuardrailDecision(
                allowed=True,
                action=Action.REDACT,
                backend=self.backend.name,
                execution_mode=exec_mode,
                latency_ms=elapsed_ms,
                reasons=reasons,
                categories=categories,
                redacted_text=_serialize_for_audit(sanitized_result),
                pii_matches=pii_matches,
                metadata={"inspected_fields": state["inspected_fields"]},
            )
            self.audit_logger.record(
                Stage.POST_TOOL_RESULT,
                tool_name,
                decision,
                raw_input_text=raw_result_text,
                request_id=request_id,
                extra_safe_meta={
                    "inspected_fields": state["inspected_fields"],
                    "redacted": True,
                },
            )
            return decision, sanitized_result

        decision = GuardrailDecision(
            allowed=True,
            action=Action.ALLOW,
            backend=self.backend.name,
            execution_mode=exec_mode,
            latency_ms=elapsed_ms,
            reasons=reasons,
            categories=categories,
            redacted_text=None,
            pii_matches=pii_matches,
            metadata={"inspected_fields": state["inspected_fields"]},
        )
        self.audit_logger.record(
            Stage.POST_TOOL_RESULT,
            tool_name,
            decision,
            raw_input_text=raw_result_text,
            request_id=request_id,
            extra_safe_meta={
                "inspected_fields": state["inspected_fields"],
                "redacted": False,
            },
        )
        return decision, result

    def _prepare_invocation(
        self,
        fn: Callable[..., Any],
        resolved_name: str,
        sig: inspect.Signature | None,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        """Bind arguments, run pre-execution inspection, and return sanitized call args."""
        if sig is not None:
            bound = sig.bind_partial(*args, **kwargs)
            decision, sanitized = self.inspect_tool_call(
                resolved_name, dict(bound.arguments)
            )
            if not decision.allowed or decision.action == Action.BLOCK:
                reason_summary = ", ".join(decision.reasons) or "policy"
                raise FirewallBlockedError(
                    f"Tool call '{resolved_name}' blocked by Agent Firewall ({reason_summary})",
                    decision=decision,
                    tool_name=resolved_name,
                )
            if isinstance(sanitized, dict):
                bound.arguments.clear()
                bound.arguments.update(sanitized)
            return bound.args, bound.kwargs

        payload: dict[str, Any] = {"args": args, "kwargs": kwargs}
        decision, sanitized = self.inspect_tool_call(resolved_name, payload)
        if not decision.allowed or decision.action == Action.BLOCK:
            reason_summary = ", ".join(decision.reasons) or "policy"
            raise FirewallBlockedError(
                f"Tool call '{resolved_name}' blocked by Agent Firewall ({reason_summary})",
                decision=decision,
                tool_name=resolved_name,
            )
        if isinstance(sanitized, dict):
            return tuple(sanitized.get("args", args)), dict(sanitized.get("kwargs", kwargs))
        return args, kwargs

    def _finalize_result(self, resolved_name: str, result: Any) -> Any:
        """Inspect post-execution result and raise or return sanitized output."""
        out_decision, sanitized_result = self.inspect_tool_result(resolved_name, result)
        if not out_decision.allowed or out_decision.action == Action.BLOCK:
            reason_summary = ", ".join(out_decision.reasons) or "policy"
            raise FirewallBlockedError(
                f"Tool result from '{resolved_name}' blocked by Agent Firewall ({reason_summary})",
                decision=out_decision,
                tool_name=resolved_name,
            )
        return sanitized_result

    def wrap_tool(
        self,
        fn: Callable[..., Any],
        tool_name: str | None = None,
    ) -> Callable[..., Any]:
        """Wrap a sync or async Python tool callable with pre/post firewall checks."""
        resolved_name = tool_name or getattr(fn, "__name__", "tool")
        try:
            sig: inspect.Signature | None = inspect.signature(fn)
        except (TypeError, ValueError):
            sig = None

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapped(*args: Any, **kwargs: Any) -> Any:
                call_args, call_kwargs = self._prepare_invocation(
                    fn, resolved_name, sig, args, kwargs
                )
                result = await fn(*call_args, **call_kwargs)
                return self._finalize_result(resolved_name, result)

            return async_wrapped

        @functools.wraps(fn)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            call_args, call_kwargs = self._prepare_invocation(
                fn, resolved_name, sig, args, kwargs
            )
            result = fn(*call_args, **call_kwargs)
            return self._finalize_result(resolved_name, result)

        return wrapped

    @overload
    def guard_tool(
        self, tool_name: Callable[..., Any]
    ) -> Callable[..., Any]: ...

    @overload
    def guard_tool(
        self, tool_name: str | None = None
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]: ...

    def guard_tool(
        self, tool_name: str | Callable[..., Any] | None = None
    ) -> Callable[..., Any]:
        """Decorator protecting a Python tool with pre- and post-execution checks."""
        if callable(tool_name):
            return self.wrap_tool(tool_name)

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            return self.wrap_tool(fn, tool_name=tool_name)

        return decorator
