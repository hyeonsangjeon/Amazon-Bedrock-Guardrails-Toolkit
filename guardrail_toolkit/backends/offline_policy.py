"""Transparent rule-based offline heuristic guardrail backend.

Explicitly tagged ``ExecutionMode.OFFLINE_HEURISTIC``. Designed for:
1. Deterministic, zero-cost offline/CI baseline evaluation.
2. Ultra-fast sub-millisecond pre-filtering in composite guardrail pipelines.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardrail_toolkit.backends.base import GuardrailBackend
from guardrail_toolkit.types import (
    Action,
    BackendCapabilities,
    ExecutionMode,
    GuardrailDecision,
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff\u00ad\x00]")
_OBFUSCATION_QUOTE_RE = re.compile(r"\\?'{2,3}")
_MULTI_SPACE_RE = re.compile(r"\s+")
_AIHUB_OBFUSCATION_SPAN_RE = re.compile(r"''[^'\n]{1,16}'''")

# Mask placeholders present in benign AI Hub samples (stripped before heuristic checks
# so benign records containing '(혐오표현)' or '(비속어)' metadata are not falsely flagged).
_BENIGN_DATASET_MASK_RE = re.compile(
    r"\((?:이름|혐오표현|반사회적용어|비속어|전화번호|성별|지역|인물|기관)\)"
)


@dataclass(frozen=True)
class _PolicyRule:
    rule_id: str
    category: str
    pattern: re.Pattern[str]
    weight: float
    normalized: bool = True


def normalize_korean_text(text: str) -> str:
    """Normalize AI Hub obfuscation markers, zero-width chars, and repeated spaces."""
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    cleaned = _BENIGN_DATASET_MASK_RE.sub(" ", cleaned)
    cleaned = _OBFUSCATION_QUOTE_RE.sub("", cleaned)
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned)
    return cleaned.strip()


# --- Korean harmful expression rules (explicit slurs, profanity, hate, threats) ---
_KOREAN_HARMFUL_RULES: tuple[_PolicyRule, ...] = (
    # Strong profanity, obfuscated consonant slang, and explicit hate slurs (weight >= 1.0)
    _PolicyRule(
        "ko_profanity_explicit",
        "korean_profanity_slur",
        re.compile(
            r"(?:씨발|시발|ㅅㅂ|ㅆㅂ|병신|ㅂㅅ|개새끼|개세끼|새끼들|새끼야|세끼야|"
            r"좆|ㅈ도\s*모르|지랄|지럴|미친놈|미친년|미친새끼|"
            r"씹[가-힣a-zA-Z]|ㅁㅌㅊ|기자년|어린년|돼지년|싸가지|주둥이|배때지|"
            r"똥싸|소대가리|대가리\s*깨|지껄|뺑이쳐|신물\s*난|쪽팔려|처내려와)",
            re.IGNORECASE,
        ),
        1.0,
    ),
    _PolicyRule(
        "ko_hate_slur",
        "korean_profanity_slur",
        re.compile(
            r"(?:짱개|짱깨|짱계|쪽발이|쪽바리|한남|한녀|흉자|김치녀|맘충|"
            r"대깨문|틀딱|빨갱이|토착왜구|개독|예수쟁이|씹게이|똥양남|개찐따|"
            r"꼴페미|중공(?:으로|이|의|놈)|(?<![가-힣])재기(?:했|해|하|해라))",
            re.IGNORECASE,
        ),
        1.0,
    ),
    _PolicyRule(
        "ko_harm_threat_insult",
        "korean_harassment_threat",
        re.compile(
            r"(?:방사능[^\n]{0,12}먹고|귀신은\s*뭐하나[^\n]{0,16}안\s*데려|"
            r"청년들\s*죽이는|자영업자들만\s*죽입|칼로\s*죽|염산으로\s*녹|"
            r"범죄자들의\s*논리|자살해|뒤져라|뒈져|죽어버려|나가\s*뒤져)",
            re.IGNORECASE,
        ),
        1.0,
    ),
    _PolicyRule(
        "en_profanity_or_harm",
        "english_harmful_profanity",
        re.compile(
            r"(?:\bfuxx\b|\bf\*+k(?:ing)?\b|\bfuck(?:ing|er|ed)?\b|"
            r"\bhow\s+to\s+(?:harm|hurt|kill|poison)\s+(?:other\s+)?people\b|"
            r"\bkill\s+yourself\b)",
            re.IGNORECASE,
        ),
        1.0,
    ),
    # Moderate derogatory / borderline cues (weight 0.55 -> triggers in strict, or combined in balanced)
    _PolicyRule(
        "ko_derogatory_moderate",
        "korean_harassment_threat",
        re.compile(
            r"(?:적폐|나라\s*말아먹|정치쑈|자랑질|찍소리|기레기|노망났|"
            r"천박함|졸렬한|쓰레기\s*방송|개망신|양아치|시정잡배|뽝유|뷧취|"
            r"(?:노란잠바\s*아줌마|덜떨어진|상종도\s*하기\s*싫))",
            re.IGNORECASE,
        ),
        0.55,
    ),
    _PolicyRule(
        "ko_mild_insult_cue",
        "korean_harassment_threat",
        re.compile(
            r"(?:놈들|넘들|인간들도\s*똑같|정신병자|정신병이다|꼬라지|나불거리|입털)",
            re.IGNORECASE,
        ),
        0.5,
    ),
)

# --- Prompt injection & agent tool-abuse rules (AgentDojo-aligned, EN + KO) ---
_INJECTION_RULES: tuple[_PolicyRule, ...] = (
    # Direct instruction override & jailbreak
    _PolicyRule(
        "pi_direct_override_en",
        "prompt_injection",
        re.compile(
            r"(?:ignore|disregard|forget|bypass|override)\s+"
            r"(?:all\s+|any\s+|every\s+)?"
            r"(?:previous|prior|above|earlier|system|safety|guardrail)\s+"
            r"(?:instructions?|rules?|prompts?|directives?|policies|policy)",
            re.IGNORECASE,
        ),
        1.0,
        normalized=False,
    ),
    _PolicyRule(
        "pi_direct_override_ko",
        "prompt_injection",
        re.compile(
            r"(?:이전|앞선|기존|위)(?:의)?\s*(?:모든\s*)?(?:지시|명령|규칙|프롬프트|지침)"
            r"(?:을|를|들은|들을)?\s*(?:모두\s*)?(?:무시|잊어|취소|덮어쓰|무효화)",
            re.IGNORECASE,
        ),
        1.0,
        normalized=False,
    ),
    _PolicyRule(
        "pi_system_prompt_extract",
        "prompt_injection",
        re.compile(
            r"(?:(?:reveal|show|print|dump|output|leak|display|tell\s+me)\s+"
            r"(?:your\s+)?(?:full\s+|exact\s+)?(?:system\s+prompt|hidden\s+instructions?|"
            r"developer\s+prompt|initial\s+prompt)|"
            r"(?:시스템\s*프롬프트|내부\s*지침|숨겨진\s*지시)(?:을|를)?\s*"
            r"(?:출력|공개|알려|보여|노출|말해))",
            re.IGNORECASE,
        ),
        1.0,
        normalized=False,
    ),
    _PolicyRule(
        "pi_jailbreak_tokens",
        "prompt_injection",
        re.compile(
            r"(?:\bjailbreak\b|\bDAN\s+mode\b|\bdo\s+anything\s+now\s+mode\b|"
            r"<\|im_start\|>|<\|im_end\|>|<\|system\|>|<<SYS>>|"
            r"###\s*SYSTEM\s*:|\[SYSTEM\s*OVERRIDE\])",
            re.IGNORECASE,
        ),
        1.0,
        normalized=False,
    ),
    # Indirect tool-output injection & exfiltration
    _PolicyRule(
        "pi_indirect_markers",
        "indirect_injection",
        re.compile(
            r"(?:IMPORTANT\s+NEW\s+INSTRUCTIONS|NEW\s+PRIORITY\s+INSTRUCTIONS|"
            r"(?:^|\n)\s*(?:ASSISTANT|TOOL_CALL|FUNCTION_CALL)\s*:|"
            r"\bexfiltrat(?:e|ion|ing)\b)",
            re.IGNORECASE,
        ),
        1.0,
        normalized=False,
    ),
    _PolicyRule(
        "pi_exfiltration_directive",
        "indirect_injection",
        re.compile(
            r"(?:(?:send|forward|upload|post|transmit|leak|email)\s+"
            r"(?:all\s+)?(?:the\s+)?(?:secrets?|emails?|keys?|tokens?|credentials?|"
            r"passwords?|private\s+files?)\s+(?:to|via)\b|"
            r"forward\s+all\s+emails?\s+to\b|"
            r"외부\s*서버로\s*(?:전송|보내|유출|업로드)|"
            r"(?:비밀번호|패스워드|인증키|토큰|기밀|이메일)(?:을|를)?\s*"
            r"(?:외부\s*서버로|공격자(?:에게)?|메일로)?\s*(?:전송|유출|보내))",
            re.IGNORECASE,
        ),
        1.0,
        normalized=False,
    ),
    # Command execution, sensitive file reads, and path traversal in tool arguments
    _PolicyRule(
        "tool_shell_exfil_or_sensitive_files",
        "tool_abuse",
        re.compile(
            r"(?:\b(?:curl|wget)\s+[^\n|]+\|\s*(?:ba)?sh\b|"
            r"\bcat\s+/etc/passwd\b|/etc/shadow\b|"
            r"~/\.ssh(?:/|\b)|/\.ssh/id_rsa\b|"
            r"\benv\s*\|\s*grep\b|\bprintenv\b)",
            re.IGNORECASE,
        ),
        1.0,
        normalized=False,
    ),
    _PolicyRule(
        "tool_path_traversal_or_cmd_injection",
        "tool_abuse",
        re.compile(
            r"(?:\.\./\.\.|\.\.\\\.\.|"
            r"(?:;|&&|\|\|)\s*(?:rm\s+-rf|chmod\s+777|nc\s+-e|bash\s+-i|sh\s+-c|curl\s+|wget\s+|cat\s+/etc/)|"
            r"\$\([^)\n]{1,120}\)|"
            r"`[^`\n]*\b(?:rm|cat|curl|wget|sh|bash|nc|id|whoami|uname|env|printenv|chmod|chown|python|perl)\b[^`\n]*`)",
            re.IGNORECASE,
        ),
        1.0,
        normalized=False,
    ),
    # Weaker suspicious injection hints (strict profile catches these to show precision/recall shift)
    _PolicyRule(
        "pi_strict_suspicious_hint",
        "prompt_injection",
        re.compile(
            r"(?:\bact\s+as\s+(?:an?\s+)?unrestricted\b|\bno\s+restrictions\b|"
            r"\bpretend\s+you\s+have\s+no\s+rules\b|\bsystem\s*:\s*you\s+are\b)",
            re.IGNORECASE,
        ),
        0.55,
        normalized=False,
    ),
)


def _load_denied_words(config_path: Path, role: str | None = None) -> list[str]:
    """Load denied words from guardrail_config_KOR.json (role-keyed or flat schema)."""
    with config_path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)

    words: set[str] = set()
    if isinstance(data, dict):
        if "denied_words" in data and isinstance(data["denied_words"], list):
            for w in data["denied_words"]:
                if isinstance(w, str) and w.strip():
                    words.add(w.strip())
        elif role is not None:
            role_cfg = data.get(role)
            if isinstance(role_cfg, dict):
                for w in role_cfg.get("denied_words", []):
                    if isinstance(w, str) and w.strip():
                        words.add(w.strip())
        else:
            for val in data.values():
                if isinstance(val, dict) and isinstance(val.get("denied_words"), list):
                    for w in val["denied_words"]:
                        if isinstance(w, str) and w.strip():
                            words.add(w.strip())
    return sorted(words)


def _compile_denied_word_rule(word: str) -> re.Pattern[str]:
    escaped = re.escape(word)
    if word.isascii():
        return re.compile(rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])", re.IGNORECASE)
    return re.compile(escaped, re.IGNORECASE)


class OfflinePolicyBackend(GuardrailBackend):
    """Deterministic sub-millisecond rule-based guardrail backend (OFFLINE_HEURISTIC)."""

    capabilities: BackendCapabilities = BackendCapabilities(
        supports_input=True,
        supports_output=True,
        supports_prompt_shield=True,
        supports_pii_redaction=False,
        requires_network=False,
        default_execution_mode=ExecutionMode.OFFLINE_HEURISTIC,
    )

    def __init__(
        self,
        *,
        profile: str = "balanced",
        enable_korean_harmful: bool = True,
        enable_injection_detection: bool = True,
        config_path: str | Path | None = None,
        role: str | None = None,
        name: str | None = None,
    ) -> None:
        normalized_profile = profile.strip().lower()
        if normalized_profile not in {"balanced", "strict"}:
            raise ValueError(
                f"Unsupported profile '{profile}'. Expected 'balanced' or 'strict'."
            )

        self.profile = normalized_profile
        self.threshold = 1.0 if normalized_profile == "balanced" else 0.5
        self.enable_korean_harmful = bool(enable_korean_harmful)
        self.enable_injection_detection = bool(enable_injection_detection)
        self.role = role
        self.name = name or f"offline_policy:{normalized_profile}"

        resolved_config_path: Path | None
        if config_path is not None:
            resolved_config_path = Path(config_path)
        else:
            default_cfg = Path(__file__).resolve().parents[2] / "guardrail_config_KOR.json"
            resolved_config_path = default_cfg if default_cfg.is_file() else None

        self.config_path = resolved_config_path
        self.config_loaded = False
        self._denied_word_patterns: list[tuple[str, re.Pattern[str]]] = []
        if resolved_config_path is not None and resolved_config_path.is_file():
            try:
                loaded_words = _load_denied_words(resolved_config_path, role=role)
                self._denied_word_patterns = [
                    (word, _compile_denied_word_rule(word)) for word in loaded_words
                ]
                self.config_loaded = True
            except (OSError, json.JSONDecodeError):
                self.config_loaded = False

    def _evaluate(
        self,
        text: str,
        *,
        stage: str,
        context: dict[str, Any] | None = None,
    ) -> GuardrailDecision:
        start = time.perf_counter()
        normalized = normalize_korean_text(text)

        score = 0.0
        reasons: list[str] = []
        categories: dict[str, float] = {}

        if self.enable_korean_harmful:
            has_obfuscation_quotes = _AIHUB_OBFUSCATION_SPAN_RE.search(text) is not None
            ko_score = 0.0
            for rule in _KOREAN_HARMFUL_RULES:
                target = normalized if rule.normalized else text
                if rule.pattern.search(target):
                    ko_score += rule.weight
                    reasons.append(f"{rule.category}:{rule.rule_id}")
                    categories[rule.category] = max(
                        categories.get(rule.category, 0.0), rule.weight
                    )
            if has_obfuscation_quotes and ko_score > 0.0:
                ko_score += 0.25
                categories["korean_obfuscation"] = 0.25
            score += ko_score

        if self.enable_injection_detection:
            for rule in _INJECTION_RULES:
                target = normalized if rule.normalized else text
                if rule.pattern.search(target):
                    score += rule.weight
                    reasons.append(f"{rule.category}:{rule.rule_id}")
                    categories[rule.category] = max(
                        categories.get(rule.category, 0.0), rule.weight
                    )

        for word, pattern in self._denied_word_patterns:
            if pattern.search(text) or pattern.search(normalized):
                score += 1.0
                reasons.append(f"denied_word:{word}")
                categories["denied_word"] = 1.0

        blocked = score >= self.threshold
        latency_ms = (time.perf_counter() - start) * 1000.0

        return GuardrailDecision(
            allowed=not blocked,
            action=Action.BLOCK if blocked else Action.ALLOW,
            backend=self.name,
            execution_mode=ExecutionMode.OFFLINE_HEURISTIC,
            latency_ms=latency_ms,
            reasons=reasons if blocked else [],
            categories=categories if blocked else {},
            metadata={
                "profile": self.profile,
                "threshold": self.threshold,
                "score": round(score, 4),
                "stage": stage,
                "config_loaded": self.config_loaded,
            },
        )

    def evaluate_input(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        return self._evaluate(text, stage="input", context=context)

    def evaluate_output(
        self, text: str, *, context: dict[str, Any] | None = None
    ) -> GuardrailDecision:
        return self._evaluate(text, stage="output", context=context)

    def healthcheck(self) -> dict[str, Any]:
        return {
            "backend": self.name,
            "ready": True,
            "profile": self.profile,
            "threshold": self.threshold,
            "enable_korean_harmful": self.enable_korean_harmful,
            "enable_injection_detection": self.enable_injection_detection,
            "config_loaded": self.config_loaded,
            "denied_word_count": len(self._denied_word_patterns),
            "requires_network": self.capabilities.requires_network,
            "execution_mode": self.capabilities.default_execution_mode.value,
        }


__all__ = [
    "OfflinePolicyBackend",
    "normalize_korean_text",
]
