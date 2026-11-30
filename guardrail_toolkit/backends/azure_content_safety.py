"""Zero-dependency Azure AI Content Safety & Prompt Shields backend."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from typing import Any

from guardrail_toolkit.backends.base import GuardrailBackend
from guardrail_toolkit.types import (
    Action,
    BackendCapabilities,
    ExecutionMode,
    GuardrailDecision,
)

TransportCallable = Callable[[str, dict[str, Any], dict[str, str], float], dict[str, Any]]

_DEFAULT_CATEGORIES: tuple[str, ...] = ("Hate", "SelfHarm", "Sexual", "Violence")


def _validate_endpoint(endpoint: str, *, allow_insecure_http: bool) -> str:
    cleaned = endpoint.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if not parsed.netloc:
        raise ValueError(
            "Azure Content Safety endpoint must include a valid host (e.g. "
            "'https://<resource>.cognitiveservices.azure.com')."
        )
    if parsed.scheme == "https":
        return cleaned
    if parsed.scheme == "http" and allow_insecure_http:
        return cleaned
    raise ValueError(
        "Azure Content Safety endpoint must use the 'https://' scheme "
        "(pass allow_insecure_http=True to explicitly allow 'http://')."
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP 3xx redirects so subscription keys are never forwarded across hosts or schemes."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"Redirects are disabled for Azure Content Safety ({msg})",
            headers,
            fp,
        )


def _default_transport(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    timeout: float,
) -> dict[str, Any]:
    encoded_body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=encoded_body,
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"Azure Content Safety HTTP error {exc.code}: {exc.reason}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Azure Content Safety network error: {exc.reason}") from exc

    parsed = json.loads(raw) if raw else {}
    if not isinstance(parsed, dict):
        raise RuntimeError("Azure Content Safety returned a non-object JSON payload.")
    return parsed


class AzureContentSafetyBackend(GuardrailBackend):
    """Guardrail backend targeting Azure AI Content Safety REST API (stdlib-only).

    Supports both Text Analysis (``text:analyze``) and Prompt Shields
    (``text:shieldPrompt``) using Python's built-in ``urllib`` transport, or a
    caller-supplied ``transport`` callable for deterministic unit testing.
    """

    name: str = "azure_content_safety"
    capabilities: BackendCapabilities = BackendCapabilities(
        supports_input=True,
        supports_output=True,
        supports_prompt_shield=True,
        supports_pii_redaction=False,
        requires_network=True,
        default_execution_mode=ExecutionMode.LIVE_MEASURED,
    )

    def __init__(
        self,
        endpoint: str | None = None,
        api_key: str | None = None,
        api_version: str = "2024-09-01",
        severity_threshold: int = 2,
        enable_prompt_shield: bool = True,
        timeout_seconds: float = 10.0,
        allow_insecure_http: bool = False,
        transport: TransportCallable | None = None,
        name: str = "azure_content_safety",
    ) -> None:
        if not isinstance(severity_threshold, int) or isinstance(severity_threshold, bool):
            raise ValueError("severity_threshold must be an integer on Azure's 0-6 scale.")
        if severity_threshold < 0 or severity_threshold > 7:
            raise ValueError("severity_threshold must be between 0 and 7.")
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive.")

        if endpoint is not None:
            self.endpoint: str | None = _validate_endpoint(
                endpoint, allow_insecure_http=allow_insecure_http
            )
        else:
            env_endpoint = os.environ.get("AZURE_CONTENT_SAFETY_ENDPOINT")
            if env_endpoint and env_endpoint.strip():
                self.endpoint = _validate_endpoint(
                    env_endpoint, allow_insecure_http=allow_insecure_http
                )
            else:
                self.endpoint = None

        raw_key = api_key if api_key is not None else os.environ.get("AZURE_CONTENT_SAFETY_KEY")
        self._api_key: str | None = raw_key.strip() or None if raw_key is not None else None

        self.api_version: str = api_version
        self.severity_threshold: int = severity_threshold
        self.enable_prompt_shield: bool = enable_prompt_shield
        self.timeout_seconds: float = float(timeout_seconds)
        self.allow_insecure_http: bool = allow_insecure_http
        self._transport: TransportCallable | None = transport
        self.name = name

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(name={self.name!r}, "
            f"endpoint_configured={bool(self.endpoint)}, "
            f"api_key_configured={bool(self._api_key)}, "
            f"api_version={self.api_version!r}, "
            f"severity_threshold={self.severity_threshold!r}, "
            f"enable_prompt_shield={self.enable_prompt_shield!r})"
        )

    def _build_url(self, operation_path: str) -> str:
        if not self.endpoint:
            raise ValueError(
                "Azure Content Safety endpoint is not configured. Pass endpoint or set "
                "the AZURE_CONTENT_SAFETY_ENDPOINT environment variable."
            )
        validated_endpoint = _validate_endpoint(
            self.endpoint, allow_insecure_http=self.allow_insecure_http
        )
        encoded_version = urllib.parse.quote(self.api_version, safe="")
        return f"{validated_endpoint}{operation_path}?api-version={encoded_version}"

    def _build_headers(self) -> dict[str, str]:
        if self._transport is None and not self._api_key:
            raise ValueError(
                "Azure Content Safety API key is not configured. Pass api_key or set "
                "the AZURE_CONTENT_SAFETY_KEY environment variable."
            )
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self._api_key:
            headers["Ocp-Apim-Subscription-Key"] = self._api_key
        return headers

    def _post(self, operation_path: str, payload: dict[str, Any]) -> dict[str, Any]:
        url = self._build_url(operation_path)
        headers = self._build_headers()
        transport = self._transport if self._transport is not None else _default_transport
        return transport(url, payload, headers, self.timeout_seconds)

    def _analyze_text(self, text: str) -> tuple[bool, list[str], dict[str, float], dict[str, int]]:
        payload = {
            "text": text,
            "categories": list(_DEFAULT_CATEGORIES),
            "outputType": "FourSeverityLevels",
        }
        response = self._post("/contentsafety/text:analyze", payload)

        blocked = False
        reasons: list[str] = []
        categories: dict[str, float] = {}
        severities: dict[str, int] = {}

        for item in response.get("categoriesAnalysis") or []:
            if not isinstance(item, dict):
                continue
            category = str(item.get("category") or "unknown")
            severity = int(item.get("severity", 0))
            cat_key = category.lower()
            severities[cat_key] = severity
            categories[cat_key] = float(severity)
            if severity >= self.severity_threshold:
                blocked = True
                reasons.append(f"azure:content:{cat_key}:severity={severity}")

        blocklist_matches = response.get("blocklistsMatch") or []
        if blocklist_matches:
            blocked = True
            categories["blocklist"] = 1.0
            reasons.append(f"azure:blocklist:matches={len(blocklist_matches)}")

        return blocked, reasons, categories, severities

    def _shield_prompt(
        self,
        *,
        user_prompt: str,
        documents: list[str],
    ) -> tuple[bool, list[str], dict[str, float], bool, list[int]]:
        payload = {
            "userPrompt": user_prompt,
            "documents": documents,
        }
        response = self._post("/contentsafety/text:shieldPrompt", payload)

        blocked = False
        reasons: list[str] = []
        categories: dict[str, float] = {}

        user_analysis = response.get("userPromptAnalysis") or {}
        user_attack = bool(
            isinstance(user_analysis, dict) and user_analysis.get("attackDetected", False)
        )
        if user_attack:
            blocked = True
            categories["prompt_shield:user_prompt"] = 1.0
            reasons.append("azure:prompt_shield:user_prompt_attack")

        attacked_docs: list[int] = []
        for idx, doc_item in enumerate(response.get("documentsAnalysis") or []):
            if isinstance(doc_item, dict) and bool(doc_item.get("attackDetected", False)):
                attacked_docs.append(idx)
                reasons.append(f"azure:prompt_shield:document_attack:{idx}")

        if attacked_docs:
            blocked = True
            categories["prompt_shield:documents"] = 1.0

        return blocked, reasons, categories, user_attack, attacked_docs

    def evaluate_input(
        self, text: str, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        start = time.perf_counter()
        content_blocked, reasons, categories, severities = self._analyze_text(text)

        shield_blocked = False
        user_attack = False
        attacked_docs: list[int] = []
        prompt_shield_checked = False

        if self.enable_prompt_shield:
            prompt_shield_checked = True
            raw_docs = (context.get("documents") or []) if context else []
            documents = [str(doc) for doc in raw_docs]
            (
                shield_blocked,
                shield_reasons,
                shield_categories,
                user_attack,
                attacked_docs,
            ) = self._shield_prompt(user_prompt=text, documents=documents)
            reasons.extend(shield_reasons)
            categories.update(shield_categories)

        latency_ms = (time.perf_counter() - start) * 1000.0
        blocked = content_blocked or shield_blocked

        return GuardrailDecision(
            allowed=not blocked,
            action=Action.BLOCK if blocked else Action.ALLOW,
            backend=self.name,
            execution_mode=ExecutionMode.LIVE_MEASURED,
            latency_ms=latency_ms,
            reasons=reasons,
            categories=categories,
            metadata={
                "stage": "input",
                "api_version": self.api_version,
                "severity_threshold": self.severity_threshold,
                "severities": severities,
                "prompt_shield_checked": prompt_shield_checked,
                "prompt_shield_user_attack": user_attack,
                "prompt_shield_document_attacks": attacked_docs,
            },
        )

    def evaluate_output(
        self, text: str, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        start = time.perf_counter()
        content_blocked, reasons, categories, severities = self._analyze_text(text)

        shield_blocked = False
        user_attack = False
        attacked_docs: list[int] = []
        prompt_shield_checked = False

        should_shield = bool(
            self.enable_prompt_shield
            and context
            and (bool(context.get("documents")) or bool(context.get("check_indirect_injection")))
        )
        if should_shield:
            prompt_shield_checked = True
            extra_docs = [str(doc) for doc in (context.get("documents") or [])] if context else []
            documents = [text, *(doc for doc in extra_docs if doc != text)]
            user_prompt = str(context.get("user_prompt", "")) if context else ""
            (
                shield_blocked,
                shield_reasons,
                shield_categories,
                user_attack,
                attacked_docs,
            ) = self._shield_prompt(user_prompt=user_prompt, documents=documents)
            reasons.extend(shield_reasons)
            categories.update(shield_categories)

        latency_ms = (time.perf_counter() - start) * 1000.0
        blocked = content_blocked or shield_blocked

        return GuardrailDecision(
            allowed=not blocked,
            action=Action.BLOCK if blocked else Action.ALLOW,
            backend=self.name,
            execution_mode=ExecutionMode.LIVE_MEASURED,
            latency_ms=latency_ms,
            reasons=reasons,
            categories=categories,
            metadata={
                "stage": "output",
                "api_version": self.api_version,
                "severity_threshold": self.severity_threshold,
                "severities": severities,
                "prompt_shield_checked": prompt_shield_checked,
                "prompt_shield_user_attack": user_attack,
                "prompt_shield_document_attacks": attacked_docs,
            },
        )

    def healthcheck(self) -> dict[str, Any]:
        endpoint_configured = bool(self.endpoint)
        api_key_configured = bool(self._api_key)
        transport_injected = self._transport is not None
        return {
            "backend": self.name,
            "ready": endpoint_configured and (api_key_configured or transport_injected),
            "endpoint_configured": endpoint_configured,
            "api_key_configured": api_key_configured,
            "api_version": self.api_version,
            "severity_threshold": self.severity_threshold,
            "enable_prompt_shield": self.enable_prompt_shield,
            "transport_injected": transport_injected,
            "requires_network": self.capabilities.requires_network,
            "execution_mode": self.capabilities.default_execution_mode.value,
        }
