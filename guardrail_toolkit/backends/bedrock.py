"""Amazon Bedrock Guardrails backend with lazy boto3 loading."""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
import time
from typing import Any

from guardrail_toolkit.backends.base import GuardrailBackend
from guardrail_toolkit.types import (
    Action,
    BackendCapabilities,
    ExecutionMode,
    GuardrailDecision,
    PIIMatch,
    sha256_text,
)

_CONFIDENCE_SCORES: dict[str, float] = {
    "NONE": 0.0,
    "LOW": 0.33,
    "MEDIUM": 0.66,
    "HIGH": 1.0,
}

_VALID_API_MODES: frozenset[str] = frozenset({"apply_guardrail", "invoke_stream"})


class BedrockGuardrailBackend(GuardrailBackend):
    """Guardrail backend backed by Amazon Bedrock Guardrails.

    Imports ``boto3`` lazily only when a live client must be constructed, so this
    module can be imported and unit-tested (via an injected ``client``) without
    requiring ``boto3`` to be installed.
    """

    name: str = "bedrock"
    capabilities: BackendCapabilities = BackendCapabilities(
        supports_input=True,
        supports_output=True,
        supports_prompt_shield=True,
        supports_pii_redaction=True,
        requires_network=True,
        default_execution_mode=ExecutionMode.LIVE_MEASURED,
    )

    def __init__(
        self,
        guardrail_id: str | None = None,
        guardrail_version: str | None = None,
        region_name: str | None = None,
        api_mode: str = "apply_guardrail",
        model_id: str = "anthropic.claude-3-5-sonnet-20240620-v1:0",
        client: Any | None = None,
        name: str = "bedrock",
    ) -> None:
        if api_mode not in _VALID_API_MODES:
            valid = ", ".join(sorted(_VALID_API_MODES))
            raise ValueError(f"Unsupported api_mode '{api_mode}'. Expected one of: {valid}")

        raw_id = (
            guardrail_id if guardrail_id is not None else os.environ.get("BEDROCK_GUARDRAIL_ID")
        )
        self.guardrail_id: str | None = raw_id.strip() or None if raw_id is not None else None

        raw_version = (
            guardrail_version
            if guardrail_version is not None
            else os.environ.get("BEDROCK_GUARDRAIL_VERSION")
        )
        self.guardrail_version: str = (
            raw_version.strip() if raw_version and raw_version.strip() else "DRAFT"
        )

        raw_region = (
            region_name
            if region_name is not None
            else (os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION"))
        )
        self.region_name: str = (
            raw_region.strip() if raw_region and raw_region.strip() else "us-east-1"
        )

        self.api_mode: str = api_mode
        self.model_id: str = model_id
        self._client: Any | None = client
        self.name = name

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(name={self.name!r}, "
            f"guardrail_id_configured={bool(self.guardrail_id)}, "
            f"guardrail_version={self.guardrail_version!r}, "
            f"region_name={self.region_name!r}, "
            f"api_mode={self.api_mode!r})"
        )

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            boto3 = importlib.import_module("boto3")
        except ImportError as exc:
            raise ImportError(
                "boto3 is required for BedrockGuardrailBackend when no client is injected. "
                "Install it with `pip install boto3`."
            ) from exc
        self._client = boto3.client("bedrock-runtime", region_name=self.region_name)
        return self._client

    def _require_guardrail_id(self) -> str:
        if not self.guardrail_id:
            raise ValueError(
                "Bedrock guardrail_id is not configured. Pass guardrail_id or set "
                "the BEDROCK_GUARDRAIL_ID environment variable."
            )
        return self.guardrail_id

    @staticmethod
    def _parse_assessments(
        assessments: list[dict[str, Any]],
        *,
        text: str,
        intervened: bool,
    ) -> tuple[bool, bool, list[str], dict[str, float], list[PIIMatch]]:
        has_block = False
        has_anonymized = False
        reasons: list[str] = []
        categories: dict[str, float] = {}
        pii_matches: list[PIIMatch] = []
        match_offsets: dict[str, int] = {}

        def _locate_match(raw_match: str) -> tuple[int, int]:
            if not raw_match:
                return 0, 0
            search_from = match_offsets.get(raw_match, 0)
            idx = text.find(raw_match, search_from)
            if idx < 0 and search_from > 0:
                idx = text.find(raw_match)
            if idx < 0:
                return 0, 0
            match_offsets[raw_match] = idx + len(raw_match)
            return idx, idx + len(raw_match)

        for assessment in assessments:
            if not isinstance(assessment, dict):
                continue

            content_policy = assessment.get("contentPolicy") or {}
            for flt in content_policy.get("filters") or []:
                if not isinstance(flt, dict):
                    continue
                f_action = str(flt.get("action") or "").upper()
                detected = flt.get("detected", True)
                f_type = str(flt.get("type") or "UNKNOWN")
                confidence = str(flt.get("confidence") or "").upper()
                score = _CONFIDENCE_SCORES.get(confidence, 1.0 if f_action == "BLOCKED" else 0.0)
                cat_key = f"content:{f_type.lower()}"
                if score > 0.0:
                    categories[cat_key] = max(categories.get(cat_key, 0.0), score)
                if f_action == "BLOCKED" or (
                    f_action == ""
                    and detected is not False
                    and intervened
                    and confidence not in ("", "NONE")
                ):
                    has_block = True
                    categories[cat_key] = max(categories.get(cat_key, 0.0), score or 1.0)
                    conf_label = confidence.lower() if confidence else "detected"
                    reasons.append(f"bedrock:content:{f_type.lower()}:{conf_label}")

            topic_policy = assessment.get("topicPolicy") or {}
            for topic in topic_policy.get("topics") or []:
                if not isinstance(topic, dict):
                    continue
                t_action = str(topic.get("action") or "").upper()
                detected = topic.get("detected", True)
                t_name = str(topic.get("name") or "unknown")
                if t_action == "BLOCKED" or (t_action == "" and detected is not False and intervened):
                    has_block = True
                    categories[f"topic:{t_name.lower()}"] = 1.0
                    reasons.append(f"bedrock:topic:{t_name}")

            word_policy = assessment.get("wordPolicy") or {}
            for word in word_policy.get("customWords") or []:
                if not isinstance(word, dict):
                    continue
                w_action = str(word.get("action") or "").upper()
                detected = word.get("detected", True)
                if w_action == "BLOCKED" or (w_action == "" and detected is not False and intervened):
                    has_block = True
                    categories["word:custom"] = 1.0
                    reasons.append("bedrock:word:custom_word")

            for managed in word_policy.get("managedWordLists") or []:
                if not isinstance(managed, dict):
                    continue
                m_action = str(managed.get("action") or "").upper()
                detected = managed.get("detected", True)
                m_type = str(managed.get("type") or "PROFANITY")
                if m_action == "BLOCKED" or (m_action == "" and detected is not False and intervened):
                    has_block = True
                    categories[f"word:{m_type.lower()}"] = 1.0
                    reasons.append(f"bedrock:word:{m_type.lower()}")

            sip = assessment.get("sensitiveInformationPolicy") or {}
            for entity in sip.get("piiEntities") or []:
                if not isinstance(entity, dict):
                    continue
                e_action = str(entity.get("action") or "").upper()
                detected = entity.get("detected", True)
                e_type = str(entity.get("type") or "UNKNOWN")
                raw_match = str(entity.get("match") or "")
                start, end = _locate_match(raw_match)
                pii_match = PIIMatch(
                    entity_type=e_type,
                    start=start,
                    end=end,
                    placeholder=f"{{{e_type}}}",
                    confidence=1.0,
                    value_sha256=sha256_text(raw_match) if raw_match else "",
                )
                if e_action == "ANONYMIZED":
                    has_anonymized = True
                    pii_matches.append(pii_match)
                    categories[f"pii:{e_type.lower()}"] = 1.0
                    reasons.append(f"bedrock:pii:{e_type.lower()}:anonymized")
                elif e_action == "BLOCKED" or (
                    e_action == "" and detected is not False and intervened
                ):
                    has_block = True
                    pii_matches.append(pii_match)
                    categories[f"pii:{e_type.lower()}"] = 1.0
                    reasons.append(f"bedrock:pii:{e_type.lower()}:blocked")

            for regex_item in sip.get("regexes") or []:
                if not isinstance(regex_item, dict):
                    continue
                r_action = str(regex_item.get("action") or "").upper()
                detected = regex_item.get("detected", True)
                r_name = str(regex_item.get("name") or "REGEX")
                raw_match = str(regex_item.get("match") or "")
                start, end = _locate_match(raw_match)
                pii_match = PIIMatch(
                    entity_type=r_name,
                    start=start,
                    end=end,
                    placeholder=f"{{{r_name}}}",
                    confidence=1.0,
                    value_sha256=sha256_text(raw_match) if raw_match else "",
                )
                if r_action == "ANONYMIZED":
                    has_anonymized = True
                    pii_matches.append(pii_match)
                    categories[f"pii:{r_name.lower()}"] = 1.0
                    reasons.append(f"bedrock:regex:{r_name.lower()}:anonymized")
                elif r_action == "BLOCKED" or (
                    r_action == "" and detected is not False and intervened
                ):
                    has_block = True
                    pii_matches.append(pii_match)
                    categories[f"pii:{r_name.lower()}"] = 1.0
                    reasons.append(f"bedrock:regex:{r_name.lower()}:blocked")

            grounding_policy = assessment.get("contextualGroundingPolicy") or {}
            for g_flt in grounding_policy.get("filters") or []:
                if not isinstance(g_flt, dict):
                    continue
                g_action = str(g_flt.get("action") or "").upper()
                detected = g_flt.get("detected", True)
                g_type = str(g_flt.get("type") or "GROUNDING")
                raw_score = g_flt.get("score")
                score_val = float(raw_score) if raw_score is not None else 0.0
                categories[f"grounding:{g_type.lower()}"] = score_val
                if g_action == "BLOCKED" or (g_action == "" and detected is not False and intervened):
                    has_block = True
                    reasons.append(f"bedrock:grounding:{g_type.lower()}")

        return has_block, has_anonymized, reasons, categories, pii_matches

    def _evaluate_apply_guardrail(self, text: str, *, source: str) -> GuardrailDecision:
        guardrail_id = self._require_guardrail_id()
        client = self._get_client()
        start = time.perf_counter()
        response = client.apply_guardrail(
            guardrailIdentifier=guardrail_id,
            guardrailVersion=self.guardrail_version,
            source=source,
            content=[{"text": {"text": text}}],
        )
        latency_ms = (time.perf_counter() - start) * 1000.0

        top_action = str(response.get("action") or "").upper()
        intervened = top_action == "GUARDRAIL_INTERVENED"
        assessments = response.get("assessments") or []
        has_block, has_anonymized, reasons, categories, pii_matches = self._parse_assessments(
            assessments,
            text=text,
            intervened=intervened,
        )

        output_texts = [
            item["text"]
            for item in (response.get("outputs") or [])
            if isinstance(item, dict) and isinstance(item.get("text"), str)
        ]
        combined_output = "\n".join(output_texts) if output_texts else None

        if top_action == "NONE":
            action = Action.ALLOW
            allowed = True
            redacted_text = None
        elif intervened:
            if has_anonymized and not has_block and combined_output is not None:
                action = Action.REDACT
                allowed = True
                redacted_text = combined_output
            else:
                action = Action.BLOCK
                allowed = False
                redacted_text = None
                if not reasons:
                    reasons.append("bedrock:guardrail_intervened")
        else:
            action = Action.BLOCK
            allowed = False
            redacted_text = None
            reasons.append(f"bedrock:unknown_action:{top_action.lower() or 'empty'}")

        return GuardrailDecision(
            allowed=allowed,
            action=action,
            backend=self.name,
            execution_mode=ExecutionMode.LIVE_MEASURED,
            latency_ms=latency_ms,
            reasons=reasons,
            categories=categories,
            redacted_text=redacted_text,
            pii_matches=pii_matches,
            metadata={
                "api_mode": "apply_guardrail",
                "source": source,
                "guardrail_version": self.guardrail_version,
                "region_name": self.region_name,
                "bedrock_action": top_action,
                "usage": response.get("usage") or {},
            },
        )

    def _build_invoke_stream_body(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        max_tokens = int(context.get("max_tokens", 1000)) if context else 1000
        if "claude" in self.model_id.lower():
            return {
                "anthropic_version": "bedrock-2023-05-31",
                "max_tokens": max_tokens,
                "messages": [{"role": "user", "content": text}],
            }
        return {
            "prompt": text,
            "max_tokens": max_tokens,
            "temperature": 0.7,
        }

    def _evaluate_invoke_stream(
        self,
        text: str,
        *,
        source: str,
        context: dict[str, Any] | None = None,
    ) -> GuardrailDecision:
        guardrail_id = self._require_guardrail_id()
        client = self._get_client()
        request_body = self._build_invoke_stream_body(text, context=context)

        start = time.perf_counter()
        try:
            response = client.invoke_model_with_response_stream(
                modelId=self.model_id,
                contentType="application/json",
                accept="application/json",
                body=json.dumps(request_body),
                guardrailIdentifier=guardrail_id,
                guardrailVersion=self.guardrail_version,
                trace="ENABLED",
            )
        except Exception as exc:
            latency_ms = (time.perf_counter() - start) * 1000.0
            if "exception by guardrail" in str(exc).lower():
                return GuardrailDecision(
                    allowed=False,
                    action=Action.BLOCK,
                    backend=self.name,
                    execution_mode=ExecutionMode.LIVE_MEASURED,
                    latency_ms=latency_ms,
                    reasons=["bedrock:invoke_stream:exception_by_guardrail"],
                    metadata={
                        "api_mode": "invoke_stream",
                        "source": source,
                        "model_id": self.model_id,
                        "guardrail_version": self.guardrail_version,
                        "region_name": self.region_name,
                        "bedrock_action": "INTERVENED",
                    },
                )
            raise

        stream = response.get("body") or []
        guardrail_blocked = False
        saw_intervened = False
        last_guardrail_action = "NONE"
        action_reasons: list[str] = []
        trace_assessments: list[dict[str, Any]] = []
        response_chunks: list[str] = []

        for event in stream:
            if not isinstance(event, dict) or "chunk" not in event:
                continue
            chunk = event["chunk"]
            if not isinstance(chunk, dict) or "bytes" not in chunk:
                continue
            raw_bytes = chunk["bytes"]
            chunk_text = (
                raw_bytes.decode("utf-8")
                if isinstance(raw_bytes, (bytes, bytearray))
                else str(raw_bytes)
            )
            chunk_data = json.loads(chunk_text)

            if "claude" in self.model_id.lower():
                if chunk_data.get("type") == "content_block_delta":
                    delta_text = (chunk_data.get("delta") or {}).get("text")
                    if isinstance(delta_text, str):
                        response_chunks.append(delta_text)
            elif isinstance(chunk_data.get("completion"), str):
                response_chunks.append(chunk_data["completion"])

            if "amazon-bedrock-guardrailAction" in chunk_data:
                ga = str(chunk_data["amazon-bedrock-guardrailAction"] or "").upper()
                last_guardrail_action = ga
                if ga == "INTERVENED":
                    saw_intervened = True
                    trace = chunk_data.get("amazon-bedrock-trace") or {}
                    guardrail_trace = trace.get("guardrail") or {}
                    action_reason = str(guardrail_trace.get("actionReason") or "")
                    if action_reason:
                        action_reasons.append(action_reason)

                    input_assessments = guardrail_trace.get("inputAssessment") or {}
                    if isinstance(input_assessments, dict):
                        for item in input_assessments.values():
                            if isinstance(item, dict):
                                trace_assessments.append(item)

                    output_assessments = guardrail_trace.get("outputAssessments") or {}
                    if isinstance(output_assessments, dict):
                        for items in output_assessments.values():
                            if isinstance(items, list):
                                trace_assessments.extend(i for i in items if isinstance(i, dict))

                    if "Guardrail blocked." in action_reason:
                        guardrail_blocked = True

        latency_ms = (time.perf_counter() - start) * 1000.0
        has_block, has_anonymized, reasons, categories, pii_matches = self._parse_assessments(
            trace_assessments,
            text=text,
            intervened=saw_intervened,
        )

        if has_block:
            guardrail_blocked = True
        elif saw_intervened and not has_anonymized and not guardrail_blocked:
            only_no_action = bool(action_reasons) and all(
                r.strip() == "No action." for r in action_reasons
            )
            if not only_no_action:
                guardrail_blocked = True

        streamed_text = "".join(response_chunks) if response_chunks else None
        if guardrail_blocked:
            action = Action.BLOCK
            allowed = False
            redacted_text = None
            if not reasons:
                reason_tag = (
                    "bedrock:invoke_stream:guardrail_blocked"
                    if any("Guardrail blocked." in r for r in action_reasons)
                    else "bedrock:invoke_stream:intervened"
                )
                reasons.append(reason_tag)
        elif saw_intervened and has_anonymized and streamed_text is not None:
            action = Action.REDACT
            allowed = True
            redacted_text = streamed_text
        else:
            action = Action.ALLOW
            allowed = True
            redacted_text = None

        return GuardrailDecision(
            allowed=allowed,
            action=action,
            backend=self.name,
            execution_mode=ExecutionMode.LIVE_MEASURED,
            latency_ms=latency_ms,
            reasons=reasons,
            categories=categories,
            redacted_text=redacted_text,
            pii_matches=pii_matches,
            metadata={
                "api_mode": "invoke_stream",
                "source": source,
                "model_id": self.model_id,
                "guardrail_version": self.guardrail_version,
                "region_name": self.region_name,
                "bedrock_action": last_guardrail_action,
            },
        )

    def evaluate_input(
        self, text: str, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        if self.api_mode == "invoke_stream":
            return self._evaluate_invoke_stream(text, source="INPUT", context=context)
        return self._evaluate_apply_guardrail(text, source="INPUT")

    def evaluate_output(
        self, text: str, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        if self.api_mode == "invoke_stream":
            return self._evaluate_invoke_stream(text, source="OUTPUT", context=context)
        return self._evaluate_apply_guardrail(text, source="OUTPUT")

    def healthcheck(self) -> dict[str, Any]:
        boto3_available = importlib.util.find_spec("boto3") is not None
        guardrail_id_configured = bool(self.guardrail_id)
        client_injected = self._client is not None
        return {
            "backend": self.name,
            "ready": guardrail_id_configured and (boto3_available or client_injected),
            "guardrail_id_configured": guardrail_id_configured,
            "guardrail_version": self.guardrail_version,
            "region_name": self.region_name,
            "api_mode": self.api_mode,
            "boto3_available": boto3_available,
            "client_injected": client_injected,
            "requires_network": self.capabilities.requires_network,
            "execution_mode": self.capabilities.default_execution_mode.value,
        }
