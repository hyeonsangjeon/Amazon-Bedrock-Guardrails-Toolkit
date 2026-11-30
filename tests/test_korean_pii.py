"""Unit tests for Korean PII checksum validators, context gating, secrets, and span overlap."""

from __future__ import annotations

import importlib
import json
from dataclasses import asdict

import pytest

from guardrail_toolkit.backends.korean_pii import (
    KoreanPIIBackend,
    is_valid_korean_biz_no,
    is_valid_korean_foreigner_id,
    is_valid_korean_rrn,
    is_valid_luhn,
)
from guardrail_toolkit.types import Action, ExecutionMode, sha256_text

# Mathematically checksum-valid synthetic identifiers (never real personal data)
VALID_RRN = "900101-1234568"
INVALID_RRN_CHECKSUM = "900101-1234567"
INVALID_RRN_DATE = "900230-1234568"

VALID_FOREIGNER_ID = "900101-5234561"
INVALID_FOREIGNER_ID = "900101-5234562"

VALID_BIZ_NO = "123-45-67891"
INVALID_BIZ_NO = "123-45-67890"

VALID_LUHN_CARD = "4111-1111-1111-1111"
INVALID_LUHN_CARD = "4111-1111-1111-1112"


class TestChecksumValidators:
    def test_korean_rrn_validator_and_backend_detection(self) -> None:
        assert is_valid_korean_rrn(VALID_RRN) is True
        assert is_valid_korean_rrn(VALID_RRN.replace("-", "")) is True
        assert is_valid_korean_rrn(INVALID_RRN_CHECKSUM) is False
        assert is_valid_korean_rrn(INVALID_RRN_DATE) is False
        assert is_valid_korean_rrn("900101-5234561") is False  # foreigner century digit

        backend = KoreanPIIBackend(mode="redact")

        valid_dec = backend.evaluate_input(f"주민번호: {VALID_RRN}")
        assert valid_dec.allowed is True
        assert valid_dec.action == Action.REDACT
        assert valid_dec.redacted_text == "주민번호: [KR_RRN]"
        assert VALID_RRN not in valid_dec.redacted_text
        assert [m.entity_type for m in valid_dec.pii_matches] == ["KR_RRN"]
        assert valid_dec.pii_matches[0].value_sha256 == sha256_text(VALID_RRN)

        # Bad check digit MUST NOT be flagged
        invalid_dec = backend.evaluate_input(f"주문번호: {INVALID_RRN_CHECKSUM}")
        assert invalid_dec.allowed is True
        assert invalid_dec.action == Action.ALLOW
        assert invalid_dec.pii_matches == []
        assert invalid_dec.redacted_text is None

    def test_korean_foreigner_id_validator_and_detection(self) -> None:
        assert is_valid_korean_foreigner_id(VALID_FOREIGNER_ID) is True
        assert is_valid_korean_foreigner_id(INVALID_FOREIGNER_ID) is False
        assert is_valid_korean_foreigner_id(VALID_RRN) is False

        backend = KoreanPIIBackend(mode="redact")

        valid_dec = backend.evaluate_input(f"외국인등록번호 {VALID_FOREIGNER_ID}")
        assert valid_dec.action == Action.REDACT
        assert valid_dec.redacted_text == "외국인등록번호 [KR_FOREIGNER_ID]"

        invalid_dec = backend.evaluate_input(f"코드 {INVALID_FOREIGNER_ID}")
        assert invalid_dec.action == Action.ALLOW
        assert invalid_dec.pii_matches == []

    def test_korean_biz_no_validator_and_detection(self) -> None:
        assert is_valid_korean_biz_no(VALID_BIZ_NO) is True
        assert is_valid_korean_biz_no(INVALID_BIZ_NO) is False
        assert is_valid_korean_biz_no("000-00-00000") is False

        backend = KoreanPIIBackend(mode="redact")

        valid_dec = backend.evaluate_input(f"사업자등록번호: {VALID_BIZ_NO}")
        assert valid_dec.action == Action.REDACT
        assert valid_dec.redacted_text == "사업자등록번호: [KR_BIZ_REG_NO]"

        invalid_dec = backend.evaluate_input(f"참조번호: {INVALID_BIZ_NO}")
        assert invalid_dec.action == Action.ALLOW
        assert invalid_dec.pii_matches == []

        # Plain 10-digit biz no requires context
        plain_digits = VALID_BIZ_NO.replace("-", "")
        assert backend.evaluate_input(f"사업자번호 {plain_digits}").action == Action.REDACT
        assert backend.evaluate_input(f"일련번호 {plain_digits}").action == Action.ALLOW

    def test_credit_card_luhn_validator_and_detection(self) -> None:
        assert is_valid_luhn(VALID_LUHN_CARD) is True
        assert is_valid_luhn(INVALID_LUHN_CARD) is False
        assert is_valid_luhn("1111-1111-1111-1111") is False  # repeated single digit
        assert is_valid_luhn("123456789012") is False  # too short

        backend = KoreanPIIBackend(mode="redact")

        valid_dec = backend.evaluate_input(f"결제 카드: {VALID_LUHN_CARD}")
        assert valid_dec.action == Action.REDACT
        assert valid_dec.redacted_text == "결제 카드: [CREDIT_CARD]"
        assert [m.entity_type for m in valid_dec.pii_matches] == ["CREDIT_CARD"]

        # Random 16-digit non-Luhn number must be ignored
        non_luhn_dec = backend.evaluate_input(f"추적번호: {INVALID_LUHN_CARD}")
        assert non_luhn_dec.action == Action.ALLOW
        assert non_luhn_dec.pii_matches == []


class TestPhonesEmailsAndContextGatedEntities:
    def test_korean_phone_numbers_and_emails(self) -> None:
        backend = KoreanPIIBackend(mode="redact")
        text = "휴대폰 010-1234-5678, 사무실 02-123-4567, 메일 dev.team@example.co.kr"

        dec = backend.evaluate_input(text)
        assert dec.allowed is True
        assert dec.action == Action.REDACT
        assert dec.execution_mode == ExecutionMode.OFFLINE_HEURISTIC
        assert dec.redacted_text == "휴대폰 [KR_PHONE], 사무실 [KR_PHONE], 메일 [EMAIL]"
        assert sorted(m.entity_type for m in dec.pii_matches) == [
            "EMAIL",
            "KR_PHONE",
            "KR_PHONE",
        ]

    def test_context_gated_bank_account(self) -> None:
        backend = KoreanPIIBackend(mode="redact")

        with_context = backend.evaluate_input("국민은행 계좌 123456-01-123456으로 입금해주세요.")
        assert with_context.action == Action.REDACT
        assert "[KR_BANK_ACCOUNT]" in (with_context.redacted_text or "")
        assert "123456-01-123456" not in (with_context.redacted_text or "")

        without_context = backend.evaluate_input("빌드 식별자 123456-01-123456 배포 완료")
        assert without_context.action == Action.ALLOW
        assert without_context.pii_matches == []

    def test_context_gated_passport(self) -> None:
        backend = KoreanPIIBackend(mode="redact")

        with_context_ko = backend.evaluate_input("여권 번호 M12345678 확인 부탁드립니다.")
        assert with_context_ko.action == Action.REDACT
        assert with_context_ko.redacted_text == "여권 번호 [KR_PASSPORT] 확인 부탁드립니다."

        with_context_en = backend.evaluate_input("My passport M123A4567 expires soon.")
        assert with_context_en.action == Action.REDACT
        assert with_context_en.redacted_text == "My passport [KR_PASSPORT] expires soon."

        without_context = backend.evaluate_input("장비 모델명 M12345678 재고가 3개 남았습니다.")
        assert without_context.action == Action.ALLOW
        assert without_context.pii_matches == []


class TestDeveloperSecretsAndZeroRawLeakage:
    @pytest.mark.parametrize(
        ("entity_type", "raw_secret"),
        [
            ("AWS_ACCESS_KEY", "AKIAIOSFODNN7EXAMPLE"),
            ("GITHUB_TOKEN", "ghp_abcdefghijklmnopqrstuvwxyz1234567890"),
            ("API_SECRET_KEY", "sk-testkey1234567890abcdefghij"),
            (
                "PRIVATE_KEY",
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----",
            ),
            (
                "BEARER_JWT",
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ."
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ),
        ],
    )
    def test_secrets_blocked_in_redact_mode_and_never_stored_raw(
        self, entity_type: str, raw_secret: str
    ) -> None:
        backend = KoreanPIIBackend(mode="redact", block_secrets=True)
        dec = backend.evaluate_input(f"credentials: {raw_secret}")

        assert dec.allowed is False
        assert dec.action == Action.BLOCK
        assert f"secret:{entity_type}" in dec.reasons
        assert any(m.entity_type == entity_type for m in dec.pii_matches)

        # Raw secret MUST NEVER be stored in PIIMatch or decision.to_safe_dict()
        for match in dec.pii_matches:
            assert raw_secret not in json.dumps(asdict(match))
            assert raw_secret not in json.dumps(match.to_safe_dict())
            assert raw_secret not in repr(match)
            if match.entity_type == entity_type:
                assert match.value_sha256 == sha256_text(raw_secret)

        safe_json = json.dumps(dec.to_safe_dict(), ensure_ascii=False)
        assert raw_secret not in safe_json
        assert entity_type in dec.to_safe_dict()["pii_types"]

    def test_secrets_redact_when_block_secrets_false(self) -> None:
        backend = KoreanPIIBackend(mode="redact", block_secrets=False)
        dec = backend.evaluate_input("key=AKIAIOSFODNN7EXAMPLE")
        assert dec.allowed is True
        assert dec.action == Action.REDACT
        assert dec.redacted_text == "key=[AWS_ACCESS_KEY]"


class TestEngineFallbackAndOverlapDeterminism:
    def test_engine_auto_falls_back_to_builtin_when_pyveil_absent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_import = importlib.import_module

        def fake_import(name: str, package: str | None = None):  # type: ignore[no-untyped-def]
            if name == "pyveil":
                raise ImportError("No module named 'pyveil'")
            return real_import(name, package)

        monkeypatch.setattr(importlib, "import_module", fake_import)

        backend = KoreanPIIBackend(engine="auto")
        assert backend.active_engine == "builtin"
        assert backend.healthcheck()["engine"] == "builtin"

        with pytest.raises(ImportError, match="pyveil"):
            KoreanPIIBackend(engine="pyveil")

    def test_overlapping_span_determinism(self) -> None:
        # Custom pattern overlaps a built-in EMAIL span; longer/higher-priority match wins deterministically.
        backend = KoreanPIIBackend(
            mode="redact",
            engine="builtin",
            custom_patterns={
                "SHORT_TAG": r"alice",
                "FULL_CONTACT": r"contact:alice@example\.com",
            },
        )
        text = "prefix contact:alice@example.com suffix"

        results = [backend.evaluate_input(text) for _ in range(5)]
        first = results[0]

        # Longer span FULL_CONTACT (len 25) beats EMAIL (len 17) and SHORT_TAG (len 5)
        assert first.redacted_text == "prefix [FULL_CONTACT] suffix"
        assert [m.entity_type for m in first.pii_matches] == ["FULL_CONTACT"]

        # Output and match spans are 100% deterministic across repeated evaluations
        for dec in results[1:]:
            assert dec.redacted_text == first.redacted_text
            assert dec.pii_matches == first.pii_matches
