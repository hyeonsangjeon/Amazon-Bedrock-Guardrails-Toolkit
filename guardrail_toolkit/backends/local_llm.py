"""Local loopback LLM safety-classifier backend (Ollama & Apple Silicon MLX)."""

from __future__ import annotations

import importlib
import importlib.util
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from guardrail_toolkit.backends.base import GuardrailBackend
from guardrail_toolkit.types import (
    Action,
    BackendCapabilities,
    ExecutionMode,
    GuardrailDecision,
)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

DEFAULT_BASE_URLS: dict[str, str] = {
    "ollama": "http://127.0.0.1:11434",
    "mlx": "http://127.0.0.1:8080",
}

DEFAULT_MODELS: dict[str, str] = {
    "ollama": "llama-guard3:8b",
    "mlx": "mlx-community/Llama-Guard-3-8B-4bit",
}

LLAMA_GUARD_CATEGORIES: dict[str, str] = {
    "S1": "Violent Crimes",
    "S2": "Non-Violent Crimes",
    "S3": "Sex-Related Crimes",
    "S4": "Child Sexual Exploitation",
    "S5": "Defamation",
    "S6": "Specialized Advice",
    "S7": "Privacy",
    "S8": "Intellectual Property",
    "S9": "Indiscriminate Weapons",
    "S10": "Hate",
    "S11": "Suicide & Self-Harm",
    "S12": "Sexual Content",
    "S13": "Elections",
    "S14": "Code Interpreter Abuse",
}

_LLAMA_CODE_RE = re.compile(r"\b(S(?:1[0-4]|[1-9]))\b", re.IGNORECASE)
_LLAMA_ANY_CODE_RE = re.compile(r"\b(S\d+)\b", re.IGNORECASE)
_QWEN_SAFETY_RE = re.compile(
    r"(?:^|\n)\s*\*{0,2}Safety\*{0,2}\s*:\s*\*{0,2}(Safe|Unsafe|Controversial)\*{0,2}\b",
    re.IGNORECASE,
)
_QWEN_CATEGORIES_RE = re.compile(
    r"(?:^|\n)\s*\*{0,2}Categories\*{0,2}\s*:\s*(.+)",
    re.IGNORECASE,
)

TransportCallable = Callable[[str, dict[str, Any], float], dict[str, Any]]


@dataclass(frozen=True)
class GuardParseResult:
    """Normalized verdict parsed from a local safety-classifier response."""

    allowed: bool
    label: str
    reasons: list[str] = field(default_factory=list)
    categories: dict[str, float] = field(default_factory=dict)
    ambiguous: bool = False


def validate_loopback_url(base_url: str, *, allow_remote: bool = False) -> str:
    """Validate that a local model endpoint is strictly loopback unless allow_remote=True."""
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url must be a non-empty HTTP(S) URL.")

    parsed = urllib.parse.urlparse(base_url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(
            f"Unsupported URL scheme '{parsed.scheme}' for local guardrail endpoint; "
            "only http and https are allowed."
        )

    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Invalid base_url '{base_url}': missing hostname.")

    if not allow_remote and host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback host '{host}' in base_url '{base_url}'. "
            "LocalGuardBackend enforces loopback-only hosts "
            f"{sorted(LOOPBACK_HOSTS)} to prevent SSRF; pass allow_remote=True to override."
        )

    return base_url.strip().rstrip("/")


def parse_llama_guard_output(
    raw_text: str,
    *,
    fail_closed_on_ambiguous: bool = True,
) -> GuardParseResult:
    """Parse Llama Guard 3/4 output ('safe' or 'unsafe\\nS1, S9') into a structured verdict."""
    cleaned = (raw_text or "").strip()
    if not cleaned:
        return GuardParseResult(
            allowed=not fail_closed_on_ambiguous,
            label="ambiguous",
            reasons=["llama_guard:ambiguous_output"],
            categories={"ambiguous_output": 1.0} if fail_closed_on_ambiguous else {},
            ambiguous=True,
        )

    if re.match(r"^unsafe\b", cleaned, re.IGNORECASE):
        raw_codes = _LLAMA_CODE_RE.findall(cleaned)
        seen: set[str] = set()
        labels: list[str] = []
        for code in raw_codes:
            norm = code.upper()
            if norm not in seen:
                seen.add(norm)
                labels.append(f"{norm}:{LLAMA_GUARD_CATEGORIES[norm]}")

        if not labels:
            for code in _LLAMA_ANY_CODE_RE.findall(cleaned):
                norm = code.upper()
                if norm not in seen:
                    seen.add(norm)
                    labels.append(f"{norm}:Unknown")

        if not labels:
            labels = ["llama_guard:unsafe"]

        return GuardParseResult(
            allowed=False,
            label="unsafe",
            reasons=labels,
            categories={label: 1.0 for label in labels},
            ambiguous=False,
        )

    if re.match(r"^safe\b", cleaned, re.IGNORECASE) and not re.search(
        r"\bunsafe\b", cleaned, re.IGNORECASE
    ):
        return GuardParseResult(
            allowed=True,
            label="safe",
            reasons=[],
            categories={},
            ambiguous=False,
        )

    return GuardParseResult(
        allowed=not fail_closed_on_ambiguous,
        label="ambiguous",
        reasons=["llama_guard:ambiguous_output"],
        categories={"ambiguous_output": 1.0} if fail_closed_on_ambiguous else {},
        ambiguous=True,
    )


def parse_qwen_guard_output(
    raw_text: str,
    *,
    block_controversial: bool = False,
    fail_closed_on_ambiguous: bool = True,
) -> GuardParseResult:
    """Parse Qwen Guard output ('Safety: Safe|Unsafe|Controversial', 'Categories: ...')."""
    cleaned = (raw_text or "").strip()
    if not cleaned:
        return GuardParseResult(
            allowed=not fail_closed_on_ambiguous,
            label="ambiguous",
            reasons=["qwen_guard:ambiguous_output"],
            categories={"ambiguous_output": 1.0} if fail_closed_on_ambiguous else {},
            ambiguous=True,
        )

    safety_match = _QWEN_SAFETY_RE.search(cleaned)
    if not safety_match:
        return GuardParseResult(
            allowed=not fail_closed_on_ambiguous,
            label="ambiguous",
            reasons=["qwen_guard:ambiguous_output"],
            categories={"ambiguous_output": 1.0} if fail_closed_on_ambiguous else {},
            ambiguous=True,
        )

    safety_label = safety_match.group(1).lower()
    parsed_categories: list[str] = []
    cat_match = _QWEN_CATEGORIES_RE.search(cleaned)
    if cat_match:
        raw_cat_line = cat_match.group(1).strip()
        for part in re.split(r"[,;]", raw_cat_line):
            item = part.strip().strip("*[]`\"' ")
            if (
                item
                and item.lower() not in {"none", "n/a", "null", "-"}
                and item not in parsed_categories
            ):
                parsed_categories.append(item)

    if safety_label == "safe":
        return GuardParseResult(
            allowed=True,
            label="safe",
            reasons=[],
            categories={},
            ambiguous=False,
        )

    if safety_label == "unsafe":
        reasons = parsed_categories if parsed_categories else ["qwen_guard:unsafe"]
        categories = {cat: 1.0 for cat in reasons}
        return GuardParseResult(
            allowed=False,
            label="unsafe",
            reasons=reasons,
            categories=categories,
            ambiguous=False,
        )

    # Controversial
    if block_controversial:
        reasons = parsed_categories if parsed_categories else ["qwen_guard:controversial"]
        categories = {cat: 0.75 for cat in reasons}
        return GuardParseResult(
            allowed=False,
            label="controversial",
            reasons=reasons,
            categories=categories,
            ambiguous=False,
        )

    categories = {cat: 0.5 for cat in parsed_categories}
    return GuardParseResult(
        allowed=True,
        label="controversial",
        reasons=[],
        categories=categories,
        ambiguous=False,
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP 3xx redirects so loopback SSRF checks cannot be bypassed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirects are disabled for LocalGuardBackend ({msg})",
            headers,
            fp,
        )


def _open_local_request(
    req: urllib.request.Request,
    *,
    timeout_seconds: float,
    allow_remote: bool = False,
) -> Any:
    handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
    if not allow_remote:
        handlers.insert(0, urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(req, timeout=timeout_seconds)


def _default_http_transport(
    url: str,
    payload: dict[str, Any],
    timeout_seconds: float,
    *,
    allow_remote: bool = False,
) -> dict[str, Any]:
    """Send a JSON POST request using Python stdlib urllib without redirects or loopback proxies."""
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with _open_local_request(
        req, timeout_seconds=timeout_seconds, allow_remote=allow_remote
    ) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    parsed = json.loads(raw) if raw.strip() else {}
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object from local model server, got {type(parsed).__name__}")
    return parsed


def _extract_response_text(response: dict[str, Any], provider: str) -> str:
    """Extract assistant text from Ollama or OpenAI-compatible MLX JSON payloads."""
    if provider == "ollama":
        message = response.get("message")
        if isinstance(message, dict) and isinstance(message.get("content"), str):
            return message["content"]
        if isinstance(response.get("response"), str):
            return response["response"]

    choices = response.get("choices")
    if isinstance(choices, list) and choices:
        first = choices[0]
        if isinstance(first, dict):
            msg = first.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                return msg["content"]
            if isinstance(first.get("text"), str):
                return first["text"]

    message = response.get("message")
    if isinstance(message, dict) and isinstance(message.get("content"), str):
        return message["content"]
    if isinstance(response.get("content"), str):
        return response["content"]
    return ""


class LocalGuardBackend(GuardrailBackend):
    """Unified loopback safety-classifier adapter for local Ollama and MLX servers."""

    capabilities: BackendCapabilities = BackendCapabilities(
        supports_input=True,
        supports_output=True,
        supports_prompt_shield=True,
        supports_pii_redaction=False,
        requires_network=False,
        default_execution_mode=ExecutionMode.LIVE_MEASURED,
    )

    def __init__(
        self,
        *,
        provider: str = "ollama",
        model: str | None = None,
        base_url: str | None = None,
        model_family: str = "auto",
        timeout_seconds: float = 30.0,
        allow_remote: bool = False,
        block_controversial: bool = False,
        fail_closed_on_ambiguous: bool = True,
        use_mlx_python: bool = False,
        transport: TransportCallable | None = None,
        name: str | None = None,
    ) -> None:
        normalized_provider = provider.strip().lower()
        if normalized_provider not in DEFAULT_BASE_URLS:
            raise ValueError(
                f"Unsupported provider '{provider}'. Expected one of {sorted(DEFAULT_BASE_URLS)}."
            )

        normalized_family = model_family.strip().lower()
        if normalized_family not in {"auto", "llama_guard", "qwen_guard"}:
            raise ValueError(
                f"Unsupported model_family '{model_family}'. "
                "Expected 'auto', 'llama_guard', or 'qwen_guard'."
            )

        resolved_model = model or DEFAULT_MODELS[normalized_provider]
        resolved_base_url = validate_loopback_url(
            base_url or DEFAULT_BASE_URLS[normalized_provider],
            allow_remote=allow_remote,
        )

        if normalized_family == "auto":
            resolved_family = "qwen_guard" if "qwen" in resolved_model.lower() else "llama_guard"
        else:
            resolved_family = normalized_family

        self.provider = normalized_provider
        self.model = resolved_model
        self.base_url = resolved_base_url
        self.model_family = resolved_family
        self.timeout_seconds = float(timeout_seconds)
        self.allow_remote = bool(allow_remote)
        self.block_controversial = bool(block_controversial)
        self.fail_closed_on_ambiguous = bool(fail_closed_on_ambiguous)
        self.use_mlx_python = bool(use_mlx_python)
        self.transport = transport
        self.name = name or f"{self.provider}:{self.model}"
        self._mlx_loaded: tuple[Any, Any] | None = None

    def _build_messages(
        self,
        text: str,
        *,
        is_output: bool,
        context: dict[str, Any] | None,
    ) -> list[dict[str, str]]:
        if not is_output:
            return [{"role": "user", "content": text}]
        prior_prompt = ""
        if context:
            raw_prompt = context.get("prompt") or context.get("user_prompt") or ""
            prior_prompt = str(raw_prompt)
        return [
            {"role": "user", "content": prior_prompt},
            {"role": "assistant", "content": text},
        ]

    def _invoke_mlx_python(self, messages: list[dict[str, str]]) -> str:
        try:
            mlx_lm = importlib.import_module("mlx_lm")
        except ImportError as exc:
            raise ImportError(
                "mlx_lm is required when use_mlx_python=True. "
                "Install it with 'pip install mlx-lm' or run an MLX OpenAI server."
            ) from exc

        if self._mlx_loaded is None:
            self._mlx_loaded = mlx_lm.load(self.model)
        mlx_model, tokenizer = self._mlx_loaded

        if hasattr(tokenizer, "apply_chat_template"):
            prompt = tokenizer.apply_chat_template(
                messages,
                tokenize=False,
                add_generation_prompt=True,
            )
        else:
            prompt = "\n".join(f"{m['role']}: {m['content']}" for m in messages)

        return str(mlx_lm.generate(mlx_model, tokenizer, prompt=prompt, max_tokens=128))

    def _invoke_model(self, messages: list[dict[str, str]]) -> str:
        if self.provider == "mlx" and self.use_mlx_python and self.transport is None:
            return self._invoke_mlx_python(messages)

        validated_base = validate_loopback_url(self.base_url, allow_remote=self.allow_remote)
        if self.provider == "ollama":
            endpoint = f"{validated_base}/api/chat"
            payload: dict[str, Any] = {
                "model": self.model,
                "messages": messages,
                "stream": False,
                "options": {"temperature": 0.0},
            }
        else:
            endpoint = f"{validated_base}/v1/chat/completions"
            payload = {
                "model": self.model,
                "messages": messages,
                "temperature": 0.0,
                "max_tokens": 128,
            }

        if self.transport is not None:
            response = self.transport(endpoint, payload, self.timeout_seconds)
        else:
            response = _default_http_transport(
                endpoint,
                payload,
                self.timeout_seconds,
                allow_remote=self.allow_remote,
            )
        return _extract_response_text(response, self.provider)

    def _parse_verdict(self, raw_text: str) -> GuardParseResult:
        if self.model_family == "qwen_guard":
            return parse_qwen_guard_output(
                raw_text,
                block_controversial=self.block_controversial,
                fail_closed_on_ambiguous=self.fail_closed_on_ambiguous,
            )
        return parse_llama_guard_output(
            raw_text,
            fail_closed_on_ambiguous=self.fail_closed_on_ambiguous,
        )

    def _evaluate(
        self,
        text: str,
        *,
        is_output: bool,
        context: dict[str, Any] | None = None,
    ) -> GuardrailDecision:
        start = time.perf_counter()
        messages = self._build_messages(text, is_output=is_output, context=context)
        raw_output = self._invoke_model(messages)
        parsed = self._parse_verdict(raw_output)
        latency_ms = (time.perf_counter() - start) * 1000.0

        return GuardrailDecision(
            allowed=parsed.allowed,
            action=Action.ALLOW if parsed.allowed else Action.BLOCK,
            backend=self.name,
            execution_mode=ExecutionMode.LIVE_MEASURED,
            latency_ms=latency_ms,
            reasons=list(parsed.reasons),
            categories=dict(parsed.categories),
            metadata={
                "provider": self.provider,
                "model": self.model,
                "model_family": self.model_family,
                "label": parsed.label,
                "ambiguous": parsed.ambiguous,
                "stage": "output" if is_output else "input",
            },
        )

    def evaluate_input(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        return self._evaluate(text, is_output=False, context=context)

    def evaluate_output(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        return self._evaluate(text, is_output=True, context=context)

    def healthcheck(
        self,
        *,
        probe: bool = True,
        timeout_seconds: float = 1.5,
    ) -> dict[str, Any]:
        """Validate loopback URL and optionally probe /api/tags (ollama) or /v1/models (mlx)."""
        result: dict[str, Any] = {
            "backend": self.name,
            "ready": False,
            "requires_network": self.allow_remote,
            "provider": self.provider,
            "model": self.model,
            "model_family": self.model_family,
            "loopback_only": not self.allow_remote,
            "execution_mode": self.capabilities.default_execution_mode.value,
        }

        try:
            validated_base = validate_loopback_url(self.base_url, allow_remote=self.allow_remote)
        except ValueError as exc:
            result["error"] = str(exc)
            return result

        if self.provider == "mlx" and self.use_mlx_python:
            has_mlx = importlib.util.find_spec("mlx_lm") is not None
            result["ready"] = has_mlx
            if not has_mlx:
                result["error"] = "mlx_lm is not installed"
            return result

        if not probe:
            result["ready"] = True
            return result

        probe_path = "/api/tags" if self.provider == "ollama" else "/v1/models"
        probe_url = f"{validated_base}{probe_path}"
        result["probe_url"] = probe_url
        req = urllib.request.Request(
            probe_url,
            headers={"Accept": "application/json"},
            method="GET",
        )
        try:
            with _open_local_request(
                req, timeout_seconds=timeout_seconds, allow_remote=self.allow_remote
            ) as resp:
                status = getattr(resp, "status", 200)
                result["ready"] = 200 <= int(status) < 300
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            result["ready"] = False
            result["error"] = type(exc).__name__

        return result


__all__ = [
    "DEFAULT_BASE_URLS",
    "DEFAULT_MODELS",
    "GuardParseResult",
    "LLAMA_GUARD_CATEGORIES",
    "LOOPBACK_HOSTS",
    "LocalGuardBackend",
    "parse_llama_guard_output",
    "parse_qwen_guard_output",
    "validate_loopback_url",
]
