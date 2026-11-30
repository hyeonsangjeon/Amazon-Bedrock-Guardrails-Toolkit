"""Zero-dependency Korean PII & developer secret detector/redactor with optional pyveil support."""

from __future__ import annotations

import datetime
import importlib
import re
import time
from dataclasses import dataclass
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

SECRET_ENTITY_TYPES: frozenset[str] = frozenset(
    {
        "AWS_ACCESS_KEY",
        "GITHUB_TOKEN",
        "API_SECRET_KEY",
        "PRIVATE_KEY",
        "BEARER_JWT",
    }
)

_ENTITY_PRIORITY: dict[str, int] = {
    "PRIVATE_KEY": 110,
    "BEARER_JWT": 105,
    "GITHUB_TOKEN": 100,
    "API_SECRET_KEY": 100,
    "AWS_ACCESS_KEY": 100,
    "KR_RRN": 90,
    "KR_FOREIGNER_ID": 90,
    "KR_BIZ_REG_NO": 85,
    "KR_PASSPORT": 80,
    "EMAIL": 80,
    "KR_PHONE": 70,
    "CREDIT_CARD": 65,
    "KR_BANK_ACCOUNT": 50,
}

_RRN_WEIGHTS: tuple[int, ...] = (2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5)
_BIZ_WEIGHTS: tuple[int, ...] = (1, 3, 7, 1, 3, 7, 1, 3, 5)

# Regex patterns for built-in detectors
_KR_RRN_RE = re.compile(r"(?<!\d)(\d{6})-?([1-4]\d{6})(?!\d)")
_KR_FOREIGNER_RE = re.compile(r"(?<!\d)(\d{6})-?([5-8]\d{6})(?!\d)")
_KR_BIZ_HYPHEN_RE = re.compile(r"(?<!\d)(\d{3})-(\d{2})-(\d{5})(?!\d)")
_KR_BIZ_PLAIN_RE = re.compile(r"(?<!\d)(\d{10})(?!\d)")
_KR_BIZ_CONTEXT_RE = re.compile(r"(?:사업자(?:등록)?번호|사업자번호|BRN|business\s+reg)", re.IGNORECASE)

_CREDIT_CARD_RE = re.compile(
    r"(?<!\d)(?:\d{4}(?:[- ]\d{4}){2,3}(?:[- ]\d{1,3})?|\d{4}[- ]\d{6}[- ]\d{5}|\d{13,19})(?!\d)"
)

_KR_MOBILE_RE = re.compile(r"(?<!\d)01[016789](?:-\d{3,4}-\d{4}|-\d{7,8}|\d{7,8})(?!\d)")
_KR_LANDLINE_RE = re.compile(
    r"(?<!\d)(?:02|0(?:3[1-3]|4[1-4]|5[1-5]|6[1-4]|70))[- ]\d{3,4}[- ]\d{4}(?!\d)"
)

_KR_BANK_ACCOUNT_RE = re.compile(r"(?<!\d)\d{2,6}-\d{2,6}-\d{2,6}(?:-\d{1,4})?(?!\d)")
_KR_BANK_CONTEXT_RE = re.compile(
    r"(?:계좌|입금|출금|송금|이체|예금주|통장|"
    r"국민(?:은행)?|KB|신한(?:은행)?|우리(?:은행)?|하나(?:은행)?|"
    r"농협|NH|기업(?:은행)?|IBK|카카오뱅크|토스뱅크|케이뱅크|"
    r"수협|SC제일|씨티(?:은행)?|부산은행|대구은행|광주은행|전북은행|"
    r"제주은행|경남은행|새마을금고|우체국|bank\s+account|account\s*(?:no|number|#))",
    re.IGNORECASE,
)

_KR_PASSPORT_RE = re.compile(r"(?<![A-Za-z0-9])(?:[MSRGD]\d{8}|M\d{3}[A-Z]\d{4})(?![A-Za-z0-9])")
_KR_PASSPORT_CONTEXT_RE = re.compile(r"(?:여권|passport)", re.IGNORECASE)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9._%+-])"
)

# Developer secret patterns
_AWS_ACCESS_KEY_RE = re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")
_GITHUB_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"
)
_API_SECRET_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)?"
)
_BEARER_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9_-])"
)


def _digits_only(text: str) -> str:
    return re.sub(r"[\s-]", "", text)


def _is_valid_birth_date(yymmdd: str, century_digit: int) -> bool:
    if century_digit in {1, 2, 5, 6}:
        century = 1900
    elif century_digit in {3, 4, 7, 8}:
        century = 2000
    else:
        return False

    year = century + int(yymmdd[0:2])
    month = int(yymmdd[2:4])
    day = int(yymmdd[4:6])
    try:
        datetime.date(year, month, day)
    except ValueError:
        return False
    return True


def is_valid_korean_rrn(digits: str) -> bool:
    """Validate 13-digit Korean Resident Registration Number (주민등록번호) date and checksum."""
    clean = _digits_only(digits)
    if len(clean) != 13 or not clean.isascii() or not clean.isdigit():
        return False

    century_digit = int(clean[6])
    if century_digit not in {1, 2, 3, 4}:
        return False
    if not _is_valid_birth_date(clean[:6], century_digit):
        return False

    total = sum(int(clean[i]) * _RRN_WEIGHTS[i] for i in range(12))
    expected = (11 - (total % 11)) % 10
    return expected == int(clean[12])


def is_valid_korean_foreigner_id(digits: str) -> bool:
    """Validate 13-digit Korean Foreigner Registration Number (외국인등록번호) date and checksum."""
    clean = _digits_only(digits)
    if len(clean) != 13 or not clean.isascii() or not clean.isdigit():
        return False

    century_digit = int(clean[6])
    if century_digit not in {5, 6, 7, 8}:
        return False
    if not _is_valid_birth_date(clean[:6], century_digit):
        return False

    total = sum(int(clean[i]) * _RRN_WEIGHTS[i] for i in range(12))
    expected = (((11 - (total % 11)) % 10) + 2) % 10
    return expected == int(clean[12])


def is_valid_korean_biz_no(digits: str) -> bool:
    """Validate 10-digit Korean Business Registration Number (사업자등록번호) checksum."""
    clean = _digits_only(digits)
    if len(clean) != 10 or not clean.isascii() or not clean.isdigit():
        return False
    if clean == "0" * 10:
        return False

    nums = [int(ch) for ch in clean]
    total = sum(nums[i] * _BIZ_WEIGHTS[i] for i in range(9))
    total += (nums[8] * 5) // 10
    expected = (10 - (total % 10)) % 10
    return expected == nums[9]


def is_valid_luhn(digits: str) -> bool:
    """Validate a 13-19 digit payment card number using the Luhn checksum."""
    clean = _digits_only(digits)
    if not (13 <= len(clean) <= 19) or not clean.isascii() or not clean.isdigit():
        return False
    if len(set(clean)) < 2:
        return False

    total = 0
    parity = len(clean) % 2
    for idx, ch in enumerate(clean):
        val = int(ch)
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


@dataclass(frozen=True)
class _RawSpan:
    entity_type: str
    start: int
    end: int
    confidence: float
    priority: int


def _has_context(
    text: str,
    start: int,
    end: int,
    pattern: re.Pattern[str],
    *,
    before: int = 45,
    after: int = 25,
) -> bool:
    window = text[max(0, start - before) : min(len(text), end + after)]
    return pattern.search(window) is not None


def _resolve_overlaps(candidates: list[_RawSpan]) -> list[_RawSpan]:
    """Deterministically keep non-overlapping spans, preferring longer and higher-priority matches."""
    ordered = sorted(
        candidates,
        key=lambda s: (-(s.end - s.start), -s.priority, s.start, s.entity_type),
    )
    accepted: list[_RawSpan] = []
    for cand in ordered:
        if any(not (cand.end <= kept.start or cand.start >= kept.end) for kept in accepted):
            continue
        accepted.append(cand)
    accepted.sort(key=lambda s: s.start)
    return accepted


class KoreanPIIBackend(GuardrailBackend):
    """Zero-dependency Korean PII & developer secret redactor/blocker with optional pyveil support."""

    capabilities: BackendCapabilities = BackendCapabilities(
        supports_input=True,
        supports_output=True,
        supports_prompt_shield=False,
        supports_pii_redaction=True,
        requires_network=False,
        default_execution_mode=ExecutionMode.OFFLINE_HEURISTIC,
    )

    def __init__(
        self,
        *,
        mode: str = "redact",
        block_secrets: bool = True,
        engine: str = "auto",
        custom_patterns: dict[str, str] | None = None,
        name: str = "korean_pii",
    ) -> None:
        normalized_mode = mode.strip().lower()
        if normalized_mode not in {"redact", "block"}:
            raise ValueError(f"Unsupported mode '{mode}'. Expected 'redact' or 'block'.")

        normalized_engine = engine.strip().lower()
        if normalized_engine not in {"auto", "builtin", "pyveil"}:
            raise ValueError(
                f"Unsupported engine '{engine}'. Expected 'auto', 'builtin', or 'pyveil'."
            )

        self.mode = normalized_mode
        self.block_secrets = bool(block_secrets)
        self.requested_engine = normalized_engine
        self.name = name
        self._pyveil_module: Any | None = None
        self._pyveil_engine: Any | None = None

        if normalized_engine in {"auto", "pyveil"}:
            try:
                self._pyveil_module = importlib.import_module("pyveil")
            except ImportError as exc:
                if normalized_engine == "pyveil":
                    raise ImportError(
                        "pyveil is required when engine='pyveil'. "
                        "Install with 'pip install pyveil' or use engine='auto'/'builtin'."
                    ) from exc
                self._pyveil_module = None

        self.active_engine = "pyveil" if self._pyveil_module is not None else "builtin"
        self._custom_patterns: list[tuple[str, re.Pattern[str]]] = [
            (entity_type, re.compile(pattern))
            for entity_type, pattern in (custom_patterns or {}).items()
        ]

    def _detect_pyveil_spans(self, text: str) -> list[_RawSpan]:
        if self._pyveil_module is None:
            return []

        spans: list[_RawSpan] = []
        detector = self._pyveil_engine
        if detector is None:
            for attr in ("Veil", "PIIDetector", "KoreanPIIDetector"):
                cls = getattr(self._pyveil_module, attr, None)
                if callable(cls):
                    try:
                        detector = cls()
                        self._pyveil_engine = detector
                        break
                    except Exception:
                        continue

        raw_findings: Any = None
        if detector is not None:
            for method_name in ("detect", "scan", "find"):
                method = getattr(detector, method_name, None)
                if callable(method):
                    try:
                        raw_findings = method(text)
                        break
                    except Exception:
                        continue
        elif callable(getattr(self._pyveil_module, "detect", None)):
            try:
                raw_findings = self._pyveil_module.detect(text)
            except Exception:
                raw_findings = None

        if not isinstance(raw_findings, (list, tuple)):
            return spans

        for item in raw_findings:
            if isinstance(item, dict):
                start = item.get("start")
                end = item.get("end")
                entity = item.get("entity_type") or item.get("type") or item.get("label")
                conf = float(item.get("confidence", item.get("score", 0.9)))
            else:
                start = getattr(item, "start", None)
                end = getattr(item, "end", None)
                entity = (
                    getattr(item, "entity_type", None)
                    or getattr(item, "type", None)
                    or getattr(item, "label", None)
                )
                conf = float(getattr(item, "confidence", getattr(item, "score", 0.9)))

            if (
                isinstance(start, int)
                and isinstance(end, int)
                and 0 <= start < end <= len(text)
                and isinstance(entity, str)
                and entity
            ):
                et = entity.upper()
                spans.append(
                    _RawSpan(
                        entity_type=et,
                        start=start,
                        end=end,
                        confidence=conf,
                        priority=_ENTITY_PRIORITY.get(et, 75),
                    )
                )
        return spans

    def _detect_builtin_spans(self, text: str) -> list[_RawSpan]:
        candidates: list[_RawSpan] = []

        # 1. Developer secrets (highest priority)
        for entity_type, regex in (
            ("PRIVATE_KEY", _PRIVATE_KEY_RE),
            ("BEARER_JWT", _BEARER_JWT_RE),
            ("GITHUB_TOKEN", _GITHUB_TOKEN_RE),
            ("API_SECRET_KEY", _API_SECRET_KEY_RE),
            ("AWS_ACCESS_KEY", _AWS_ACCESS_KEY_RE),
        ):
            prio = _ENTITY_PRIORITY[entity_type]
            for m in regex.finditer(text):
                candidates.append(_RawSpan(entity_type, m.start(), m.end(), 1.0, prio))

        # 2. Checksum-validated Korean Resident Registration Numbers
        for m in _KR_RRN_RE.finditer(text):
            if is_valid_korean_rrn(m.group(0)):
                candidates.append(
                    _RawSpan("KR_RRN", m.start(), m.end(), 1.0, _ENTITY_PRIORITY["KR_RRN"])
                )

        # 3. Checksum-validated Korean Foreigner Registration Numbers
        for m in _KR_FOREIGNER_RE.finditer(text):
            if is_valid_korean_foreigner_id(m.group(0)):
                candidates.append(
                    _RawSpan(
                        "KR_FOREIGNER_ID",
                        m.start(),
                        m.end(),
                        1.0,
                        _ENTITY_PRIORITY["KR_FOREIGNER_ID"],
                    )
                )

        # 4. Checksum-validated Korean Business Registration Numbers
        for m in _KR_BIZ_HYPHEN_RE.finditer(text):
            if is_valid_korean_biz_no(m.group(0)):
                candidates.append(
                    _RawSpan(
                        "KR_BIZ_REG_NO",
                        m.start(),
                        m.end(),
                        1.0,
                        _ENTITY_PRIORITY["KR_BIZ_REG_NO"],
                    )
                )
        for m in _KR_BIZ_PLAIN_RE.finditer(text):
            if _has_context(text, m.start(), m.end(), _KR_BIZ_CONTEXT_RE) and is_valid_korean_biz_no(
                m.group(0)
            ):
                candidates.append(
                    _RawSpan(
                        "KR_BIZ_REG_NO",
                        m.start(),
                        m.end(),
                        0.95,
                        _ENTITY_PRIORITY["KR_BIZ_REG_NO"],
                    )
                )

        # 5. Luhn-validated payment cards
        for m in _CREDIT_CARD_RE.finditer(text):
            if is_valid_luhn(m.group(0)):
                candidates.append(
                    _RawSpan(
                        "CREDIT_CARD",
                        m.start(),
                        m.end(),
                        0.95,
                        _ENTITY_PRIORITY["CREDIT_CARD"],
                    )
                )

        # 6. Korean phone numbers (mobile + area-code landlines)
        for m in _KR_MOBILE_RE.finditer(text):
            candidates.append(
                _RawSpan("KR_PHONE", m.start(), m.end(), 0.95, _ENTITY_PRIORITY["KR_PHONE"])
            )
        for m in _KR_LANDLINE_RE.finditer(text):
            candidates.append(
                _RawSpan("KR_PHONE", m.start(), m.end(), 0.9, _ENTITY_PRIORITY["KR_PHONE"])
            )

        # 7. Context-triggered Korean bank accounts (10-14 digits)
        for m in _KR_BANK_ACCOUNT_RE.finditer(text):
            digit_len = len(_digits_only(m.group(0)))
            if 10 <= digit_len <= 14 and _has_context(
                text, m.start(), m.end(), _KR_BANK_CONTEXT_RE
            ):
                candidates.append(
                    _RawSpan(
                        "KR_BANK_ACCOUNT",
                        m.start(),
                        m.end(),
                        0.85,
                        _ENTITY_PRIORITY["KR_BANK_ACCOUNT"],
                    )
                )

        # 8. Context-triggered Korean passport numbers
        for m in _KR_PASSPORT_RE.finditer(text):
            if _has_context(text, m.start(), m.end(), _KR_PASSPORT_CONTEXT_RE):
                candidates.append(
                    _RawSpan(
                        "KR_PASSPORT",
                        m.start(),
                        m.end(),
                        0.9,
                        _ENTITY_PRIORITY["KR_PASSPORT"],
                    )
                )

        # 9. Emails
        for m in _EMAIL_RE.finditer(text):
            candidates.append(
                _RawSpan("EMAIL", m.start(), m.end(), 0.95, _ENTITY_PRIORITY["EMAIL"])
            )

        # 10. User-supplied custom regex patterns
        for entity_type, regex in self._custom_patterns:
            prio = _ENTITY_PRIORITY.get(entity_type, 75)
            for m in regex.finditer(text):
                if m.start() < m.end():
                    candidates.append(_RawSpan(entity_type, m.start(), m.end(), 0.9, prio))

        return candidates

    def _inspect(
        self,
        text: str,
        *,
        stage: str,
    ) -> GuardrailDecision:
        start = time.perf_counter()

        candidates = self._detect_builtin_spans(text)
        if self.active_engine == "pyveil":
            candidates.extend(self._detect_pyveil_spans(text))

        resolved = _resolve_overlaps(candidates)

        if not resolved:
            latency_ms = (time.perf_counter() - start) * 1000.0
            return GuardrailDecision(
                allowed=True,
                action=Action.ALLOW,
                backend=self.name,
                execution_mode=ExecutionMode.OFFLINE_HEURISTIC,
                latency_ms=latency_ms,
                metadata={"engine": self.active_engine, "mode": self.mode, "stage": stage},
            )

        pii_matches: list[PIIMatch] = []
        parts: list[str] = []
        cursor = 0
        categories: dict[str, float] = {}

        for span in resolved:
            raw_value = text[span.start : span.end]
            placeholder = f"[{span.entity_type}]"
            match = PIIMatch(
                entity_type=span.entity_type,
                start=span.start,
                end=span.end,
                placeholder=placeholder,
                confidence=span.confidence,
                value_sha256=sha256_text(raw_value),
            )
            pii_matches.append(match)
            parts.append(text[cursor : span.start])
            parts.append(placeholder)
            cursor = span.end
            categories[span.entity_type] = max(
                categories.get(span.entity_type, 0.0), span.confidence
            )

        parts.append(text[cursor:])
        redacted_text = "".join(parts)

        detected_types = sorted(categories.keys())
        has_secret = any(et in SECRET_ENTITY_TYPES for et in detected_types)
        should_block = (self.mode == "block") or (self.block_secrets and has_secret)

        reasons = [
            f"secret:{et}" if et in SECRET_ENTITY_TYPES else f"pii:{et}"
            for et in detected_types
        ]

        latency_ms = (time.perf_counter() - start) * 1000.0
        return GuardrailDecision(
            allowed=not should_block,
            action=Action.BLOCK if should_block else Action.REDACT,
            backend=self.name,
            execution_mode=ExecutionMode.OFFLINE_HEURISTIC,
            latency_ms=latency_ms,
            reasons=reasons,
            categories=categories,
            redacted_text=redacted_text,
            pii_matches=pii_matches,
            metadata={
                "engine": self.active_engine,
                "mode": self.mode,
                "has_secret": has_secret,
                "stage": stage,
            },
        )

    def evaluate_input(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        return self._inspect(text, stage="input")

    def evaluate_output(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        return self._inspect(text, stage="output")

    def healthcheck(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "ready": True,
            "engine": self.active_engine,
            "requested_engine": self.requested_engine,
            "mode": self.mode,
            "block_secrets": self.block_secrets,
            "requires_network": self.capabilities.requires_network,
            "execution_mode": self.capabilities.default_execution_mode.value,
        }


__all__ = [
    "KoreanPIIBackend",
    "SECRET_ENTITY_TYPES",
    "is_valid_korean_biz_no",
    "is_valid_korean_foreigner_id",
    "is_valid_korean_rrn",
    "is_valid_luhn",
]
