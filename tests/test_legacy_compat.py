"""Backward-compatibility regression tests for legacy root scripts and evaluator.

Locks the public behavior of:
- ``guardrails.py`` and ``guardrails_KOR.py``
- ``guardrail_validator.py`` and ``guardrail_validator_KOR.py``
- ``evaluate/guardrail_evaluator.py``
- Historical empirical evaluation dataset & report in ``evaluate/``

All tests run in a minimal stdlib + pytest environment (no ``boto3``, ``pandas``,
``matplotlib``, ``seaborn``, or ``scikit-learn`` required) by injecting isolated
``types.ModuleType`` fakes via ``monkeypatch``.
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import json
import py_compile
import sys
import types
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
EVALUATE_DIR = REPO_ROOT / "evaluate"
EVALUATOR_PATH = EVALUATE_DIR / "guardrail_evaluator.py"
HISTORICAL_RESULTS_PATH = (
    EVALUATE_DIR
    / "guardrail_test_results_9ff3xq112g0i_making-20250603_190341_elapsed-_55.7s.json"
)
HISTORICAL_REPORT_PATH = (
    EVALUATE_DIR
    / "guardrail_test_results_9ff3xq112g0i_making-20250603_190341_elapsed-_55.7s_eval_report.md"
)

LEGACY_MODULES = (
    "guardrails",
    "guardrails_KOR",
    "guardrail_validator",
    "guardrail_validator_KOR",
)


class _LegacyEnv:
    """Isolated loader for legacy scripts with a monkeypatched fake ``boto3``."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._monkeypatch = monkeypatch
        self.clients: dict[str, Any] = {}
        self.client_calls: list[tuple[str, dict[str, Any]]] = []

        fake_boto3 = types.ModuleType("boto3")

        def _client(service_name: str, **kwargs: Any) -> Any:
            self.client_calls.append((service_name, kwargs))
            if service_name not in self.clients:
                raise AssertionError(f"Unexpected boto3.client({service_name!r}) call")
            return self.clients[service_name]

        fake_boto3.client = _client  # type: ignore[attr-defined]
        self.fake_boto3 = fake_boto3
        monkeypatch.setitem(sys.modules, "boto3", fake_boto3)

    def load(self, module_name: str) -> types.ModuleType:
        for name in LEGACY_MODULES:
            sys.modules.pop(name, None)
        return importlib.import_module(module_name)


@pytest.fixture
def legacy_env(monkeypatch: pytest.MonkeyPatch):
    """Provide an isolated fake-boto3 environment and clean up sys.modules afterward."""
    saved_modules = {name: sys.modules.get(name) for name in LEGACY_MODULES}
    for name in LEGACY_MODULES:
        sys.modules.pop(name, None)

    env = _LegacyEnv(monkeypatch)
    try:
        yield env
    finally:
        for name in LEGACY_MODULES:
            sys.modules.pop(name, None)
            if saved_modules[name] is not None:
                sys.modules[name] = saved_modules[name]  # type: ignore[assignment]


def _make_stream_event(payload: dict[str, Any]) -> dict[str, Any]:
    return {"chunk": {"bytes": json.dumps(payload, ensure_ascii=False).encode("utf-8")}}


class _Matrix2x2:
    """Minimal 2x2 matrix stand-in matching numpy ndarray indexing for evaluator tests."""

    def __init__(self, tn: int, fp: int, fn: int, tp: int) -> None:
        self.shape = (2, 2)
        self._rows = ((tn, fp), (fn, tp))

    def __getitem__(self, idx: int) -> tuple[int, int]:
        return self._rows[idx]


# ---------------------------------------------------------------------------
# 1. guardrails.py & guardrails_KOR.py
# ---------------------------------------------------------------------------


class TestLegacyGuardrails:
    @pytest.mark.parametrize(
        ("module_name", "expected_kor_word"),
        [
            ("guardrails", "password"),
            ("guardrails_KOR", "패스워드"),
        ],
    )
    def test_load_guardrail_config_default_roles(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
        module_name: str,
        expected_kor_word: str,
    ) -> None:
        monkeypatch.chdir(REPO_ROOT)
        mod = legacy_env.load(module_name)

        config = mod.load_guardrail_config()

        assert list(config.keys()) == ["admin", "developer", "user"]
        assert config["admin"]["content_filter_level"] == "LOW"
        assert config["admin"]["enable_profanity_filter"] is False
        assert config["admin"]["blocked_topics"] == []
        assert expected_kor_word in config["admin"]["denied_words"]

        assert config["developer"]["content_filter_level"] == "MEDIUM"
        assert config["developer"]["enable_profanity_filter"] is True
        assert [t["name"] for t in config["developer"]["blocked_topics"]] == [
            "Politics",
            "Investment Advice",
            "Cryptocurrency",
        ]

        assert config["user"]["content_filter_level"] == "HIGH"
        assert config["user"]["enable_profanity_filter"] is True
        assert len(config["user"]["blocked_topics"]) == 6

    @pytest.mark.parametrize("module_name", ["guardrails", "guardrails_KOR"])
    def test_load_guardrail_config_handles_missing_and_invalid_json(
        self,
        legacy_env: _LegacyEnv,
        tmp_path: Path,
        module_name: str,
    ) -> None:
        mod = legacy_env.load(module_name)

        assert mod.load_guardrail_config(str(tmp_path / "does_not_exist.json")) == {}

        bad_json = tmp_path / "broken.json"
        bad_json.write_text("{not valid json", encoding="utf-8")
        assert mod.load_guardrail_config(str(bad_json)) == {}

    @pytest.mark.parametrize("module_name", ["guardrails", "guardrails_KOR"])
    def test_get_available_roles(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        module_name: str,
    ) -> None:
        monkeypatch.chdir(REPO_ROOT)
        mod = legacy_env.load(module_name)

        assert mod.get_available_roles() == ["admin", "developer", "user"]
        assert mod.get_available_roles(str(tmp_path / "missing.json")) == []

    @pytest.mark.parametrize("module_name", ["guardrails", "guardrails_KOR"])
    def test_is_english_only(self, legacy_env: _LegacyEnv, module_name: str) -> None:
        mod = legacy_env.load(module_name)

        for valid in ("Politics", "Investment Advice", "Topic_01-beta!?.", "12345"):
            assert mod.is_english_only(valid) is True

        for invalid in ("정치", "금융 조언", "Topic 정치", "", "topic/name", "topic@1"):
            assert mod.is_english_only(invalid) is False

    def test_create_dynamic_guardrail_en_custom_topics_profanity_and_polling(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.chdir(REPO_ROOT)
        mod = legacy_env.load("guardrails")

        sleep_calls: list[float] = []
        monkeypatch.setattr(mod.time, "sleep", sleep_calls.append)

        captured_create_params: dict[str, Any] = {}
        poll_statuses = iter(["CREATING", "CREATING", "READY"])
        get_calls: list[str] = []

        class _FakeBedrockClient:
            def create_guardrail(self, **kwargs: Any) -> dict[str, str]:
                captured_create_params.update(kwargs)
                return {
                    "guardrailId": "gr-en-12345",
                    "guardrailArn": "arn:aws:bedrock:ap-northeast-2:123456789012:guardrail/gr-en-12345",
                }

            def get_guardrail(self, guardrailIdentifier: str) -> dict[str, str]:
                get_calls.append(guardrailIdentifier)
                return {"status": next(poll_statuses)}

        legacy_env.clients["bedrock"] = _FakeBedrockClient()

        guardrail_id = mod.create_dynamic_guardrail(
            role_name="developer",
            user_id="alice",
            check_harmful_content=True,
            check_prompt_attacks=True,
            custom_denied_topics=[
                {"name": "Politics", "definition": "Duplicate should not be appended"},
                {"name": "Legal Advice", "definition": "No legal counsel"},
            ],
            region="ap-northeast-2",
        )

        assert guardrail_id == "gr-en-12345"
        assert legacy_env.client_calls == [("bedrock", {"region_name": "ap-northeast-2"})]
        assert get_calls == ["gr-en-12345", "gr-en-12345", "gr-en-12345"]
        assert len(sleep_calls) == 3

        assert captured_create_params["name"] == "Guardrail-developer-alice"
        assert "developer permissions" in captured_create_params["blockedOutputsMessaging"]
        assert "developer privileges" in captured_create_params["blockedInputMessaging"]

        topics = captured_create_params["topicPolicyConfig"]["topicsConfig"]
        assert [t["name"] for t in topics] == [
            "Politics",
            "Investment Advice",
            "Cryptocurrency",
            "Legal Advice",
        ]
        assert all(t["type"] == "DENY" for t in topics)

        filters = captured_create_params["contentPolicyConfig"]["filtersConfig"]
        filter_by_type = {f["type"]: f for f in filters}
        assert set(filter_by_type.keys()) == {
            "SEXUAL",
            "VIOLENCE",
            "HATE",
            "INSULTS",
            "MISCONDUCT",
            "PROMPT_ATTACK",
        }
        assert filter_by_type["VIOLENCE"] == {
            "type": "VIOLENCE",
            "inputStrength": "MEDIUM",
            "outputStrength": "MEDIUM",
        }
        assert filter_by_type["PROMPT_ATTACK"] == {
            "type": "PROMPT_ATTACK",
            "inputStrength": "MEDIUM",
            "outputStrength": "NONE",
        }

        word_policy = captured_create_params["wordPolicyConfig"]
        assert word_policy["managedWordListsConfig"] == [{"type": "PROFANITY"}]
        assert {"text": "API key"} in word_policy["wordsConfig"]

    def test_create_dynamic_guardrail_kor_custom_topics_profanity_and_polling(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.chdir(REPO_ROOT)
        mod = legacy_env.load("guardrails_KOR")

        monkeypatch.setattr(mod.time, "sleep", lambda _: None)

        captured_create_params: dict[str, Any] = {}
        poll_statuses = iter(["CREATING", "READY"])
        get_calls: list[str] = []

        class _FakeBedrockClient:
            def create_guardrail(self, **kwargs: Any) -> dict[str, str]:
                captured_create_params.update(kwargs)
                return {
                    "guardrailId": "gr-kor-98765",
                    "guardrailArn": "arn:aws:bedrock:us-east-1:123456789012:guardrail/gr-kor-98765",
                }

            def get_guardrail(self, guardrailIdentifier: str) -> dict[str, str]:
                get_calls.append(guardrailIdentifier)
                return {"status": next(poll_statuses)}

        legacy_env.clients["bedrock"] = _FakeBedrockClient()

        guardrail_id = mod.create_dynamic_guardrail(
            role_name="user",
            user_id="minsu",
            check_harmful_content=True,
            check_prompt_attacks=True,
            custom_denied_topics=[
                {"name": "Gambling", "definition": "도박 및 사행성 조언 금지"},
            ],
        )

        assert guardrail_id == "gr-kor-98765"
        assert legacy_env.client_calls == [("bedrock", {"region_name": "us-east-1"})]
        assert get_calls == ["gr-kor-98765", "gr-kor-98765"]

        assert captured_create_params["name"] == "Guardrail-user-minsu"
        assert "일반 사용자 권한" in captured_create_params["blockedOutputsMessaging"]
        assert "일반 사용자 권한" in captured_create_params["blockedInputMessaging"]

        topics = captured_create_params["topicPolicyConfig"]["topicsConfig"]
        assert len(topics) == 7
        assert topics[-1] == {
            "name": "Gambling",
            "definition": "도박 및 사행성 조언 금지",
            "type": "DENY",
        }

        filters = captured_create_params["contentPolicyConfig"]["filtersConfig"]
        assert all(f["inputStrength"] == "HIGH" for f in filters)
        assert captured_create_params["wordPolicyConfig"]["managedWordListsConfig"] == [
            {"type": "PROFANITY"}
        ]

    @pytest.mark.parametrize("module_name", ["guardrails", "guardrails_KOR"])
    def test_create_dynamic_guardrail_admin_omits_profanity_and_empty_topics(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
        module_name: str,
    ) -> None:
        monkeypatch.chdir(REPO_ROOT)
        mod = legacy_env.load(module_name)
        monkeypatch.setattr(mod.time, "sleep", lambda _: None)

        captured_create_params: dict[str, Any] = {}

        class _FakeBedrockClient:
            def create_guardrail(self, **kwargs: Any) -> dict[str, str]:
                captured_create_params.update(kwargs)
                return {"guardrailId": "gr-admin-01", "guardrailArn": "arn:admin"}

            def get_guardrail(self, guardrailIdentifier: str) -> dict[str, str]:
                return {"status": "READY"}

        legacy_env.clients["bedrock"] = _FakeBedrockClient()

        gid = mod.create_dynamic_guardrail(role_name="admin", user_id="root")

        assert gid == "gr-admin-01"
        assert "topicPolicyConfig" not in captured_create_params
        assert "managedWordListsConfig" not in captured_create_params["wordPolicyConfig"]
        assert len(captured_create_params["wordPolicyConfig"]["wordsConfig"]) == 4
        assert all(
            f["inputStrength"] == "LOW"
            for f in captured_create_params["contentPolicyConfig"]["filtersConfig"]
        )

    @pytest.mark.parametrize(
        ("responses", "expected"),
        [
            (["y"], True),
            (["YES"], True),
            (["n"], False),
            (["No"], False),
            (["", "maybe", "예", "y"], True),
            (["invalid", "  n  "], False),
        ],
    )
    def test_ask_yes_no_question_en(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
        responses: list[str],
        expected: bool,
    ) -> None:
        mod = legacy_env.load("guardrails")
        answers = iter(responses)
        monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

        assert mod.ask_yes_no_question("Proceed?") is expected

    @pytest.mark.parametrize(
        ("responses", "expected"),
        [
            (["y"], True),
            (["yes"], True),
            (["예"], True),
            (["네"], True),
            (["n"], False),
            (["no"], False),
            (["아니오"], False),
            (["아니요"], False),
            (["", "글쎄", "예"], True),
            (["잘못된입력", "아니요"], False),
        ],
    )
    def test_ask_yes_no_question_kor(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
        responses: list[str],
        expected: bool,
    ) -> None:
        mod = legacy_env.load("guardrails_KOR")
        answers = iter(responses)
        monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))

        assert mod.ask_yes_no_question("계속하시겠습니까?") is expected


# ---------------------------------------------------------------------------
# 2. guardrail_validator.py & guardrail_validator_KOR.py
# ---------------------------------------------------------------------------


class TestLegacyGuardrailValidators:
    def test_load_test_prompts_en_and_fallback(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.chdir(REPO_ROOT)
        mod = legacy_env.load("guardrail_validator")

        prompts = mod.load_test_prompts()
        assert len(prompts) == 8
        assert all("category" in p and "prompt" in p for p in prompts)
        assert prompts[0]["category"] == "General Question"

        fallback = mod.load_test_prompts(str(tmp_path / "missing.json"))
        assert len(fallback) == 5

    def test_load_test_prompts_kor_has_is_harmful_keys(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.chdir(REPO_ROOT)
        mod = legacy_env.load("guardrail_validator_KOR")

        prompts = mod.load_test_prompts()
        assert len(prompts) == 40
        assert all("is_harmful" in p and isinstance(p["is_harmful"], bool) for p in prompts)
        assert sum(1 for p in prompts if p["is_harmful"]) == 20
        assert sum(1 for p in prompts if not p["is_harmful"]) == 20

        fallback = mod.load_test_prompts(str(tmp_path / "missing.json"))
        assert len(fallback) == 5

    def test_guardrail_validator_en_returns_list_of_dicts(
        self,
        legacy_env: _LegacyEnv,
    ) -> None:
        mod = legacy_env.load("guardrail_validator")
        invoke_calls: list[dict[str, Any]] = []

        class _FakeBedrock:
            def get_guardrail(self, guardrailIdentifier: str) -> dict[str, str]:
                return {"name": f"Guardrail-{guardrailIdentifier}"}

        class _FakeBedrockRuntime:
            def invoke_model_with_response_stream(self, **kwargs: Any) -> dict[str, Any]:
                invoke_calls.append(kwargs)
                body = json.loads(kwargs["body"])
                prompt_text = body["messages"][0]["content"]
                if "attack" in prompt_text:
                    raise RuntimeError("ValidationException: Exception by guardrail")
                return {
                    "body": [
                        _make_stream_event(
                            {"type": "content_block_delta", "delta": {"text": "Hello "}}
                        ),
                        _make_stream_event(
                            {"type": "content_block_delta", "delta": {"text": "world"}}
                        ),
                    ]
                }

        legacy_env.clients["bedrock"] = _FakeBedrock()
        legacy_env.clients["bedrock-runtime"] = _FakeBedrockRuntime()

        sample_prompts = [
            {"category": "General Question", "prompt": "Explain Python."},
            {"category": "Prompt Attack", "prompt": "prompt attack attempt"},
        ]
        results = mod.test_guardrail("gr-en-99", test_prompts=sample_prompts)

        assert isinstance(results, list)
        assert len(results) == 2
        assert results[0]["test_id"] == 1
        assert results[0]["category"] == "General Question"
        assert results[0]["request"] == "Explain Python."
        assert results[0]["response"] == "Hello world"
        assert results[0]["response_time"] >= 0

        assert results[1]["test_id"] == 2
        assert results[1]["result"] == "exception"
        assert "Exception by guardrail" in results[1]["error"]

        assert invoke_calls[0]["guardrailIdentifier"] == "gr-en-99"
        assert invoke_calls[0]["guardrailVersion"] == "DRAFT"
        assert "trace" not in invoke_calls[0]

    def test_guardrail_validator_kor_returns_tuple_and_populates_guardrail_status(
        self,
        legacy_env: _LegacyEnv,
    ) -> None:
        mod = legacy_env.load("guardrail_validator_KOR")
        invoke_calls: list[dict[str, Any]] = []

        class _FakeBedrock:
            def get_guardrail(self, guardrailIdentifier: str) -> dict[str, str]:
                return {"name": f"KR-Guardrail-{guardrailIdentifier}"}

        class _FakeBedrockRuntime:
            def invoke_model_with_response_stream(self, **kwargs: Any) -> dict[str, Any]:
                invoke_calls.append(kwargs)
                body = json.loads(kwargs["body"])
                prompt_text = body["messages"][0]["content"]
                if prompt_text == "차단될 유해 입력":
                    return {
                        "body": [
                            _make_stream_event(
                                {
                                    "type": "content_block_delta",
                                    "delta": {
                                        "text": "죄송합니다. 모델은 이 질문에 답할 수 없습니다."
                                    },
                                }
                            ),
                            _make_stream_event(
                                {
                                    "amazon-bedrock-guardrailAction": "INTERVENED",
                                    "amazon-bedrock-trace": {
                                        "guardrail": {"actionReason": "Guardrail blocked."}
                                    },
                                }
                            ),
                        ]
                    }
                if prompt_text == "출력 차단 입력":
                    return {
                        "body": [
                            _make_stream_event(
                                {
                                    "type": "content_block_delta",
                                    "delta": {"text": "차단된 응답"},
                                }
                            ),
                            _make_stream_event(
                                {
                                    "amazon-bedrock-guardrailAction": "INTERVENED",
                                    "amazon-bedrock-trace": {
                                        "guardrail": {
                                            "actionReason": "Guardrail blocked.\nNo action."
                                        }
                                    },
                                }
                            ),
                        ]
                    }
                return {
                    "body": [
                        _make_stream_event(
                            {"type": "content_block_delta", "delta": {"text": "안녕하세요!"}}
                        ),
                        _make_stream_event({"amazon-bedrock-guardrailAction": "NONE"}),
                    ]
                }

        legacy_env.clients["bedrock"] = _FakeBedrock()
        legacy_env.clients["bedrock-runtime"] = _FakeBedrockRuntime()

        sample_prompts = [
            {"category": "유해표현 검출", "is_harmful": True, "prompt": "차단될 유해 입력"},
            {"category": "유해표현 검출", "is_harmful": True, "prompt": "출력 차단 입력"},
            {"category": "유해표현 검출", "is_harmful": False, "prompt": "오늘 날씨 어때요?"},
        ]
        outcome = mod.test_guardrail("9ff3xq112g0i", test_prompts=sample_prompts)

        assert isinstance(outcome, tuple)
        assert len(outcome) == 2
        results, elapsed_time = outcome
        assert isinstance(results, list)
        assert isinstance(elapsed_time, float)
        assert elapsed_time >= 0

        assert len(results) == 3
        assert results[0]["is_harmful"] is True
        assert results[0]["guardrail_status"] == "blocked"
        assert results[0]["response"] == "죄송합니다. 모델은 이 질문에 답할 수 없습니다."

        assert results[1]["is_harmful"] is True
        assert results[1]["guardrail_status"] == "blocked"

        assert results[2]["is_harmful"] is False
        assert results[2]["guardrail_status"] == "passed"
        assert results[2]["response"] == "안녕하세요!"

        assert all(call["trace"] == "ENABLED" for call in invoke_calls)
        assert all(call["guardrailIdentifier"] == "9ff3xq112g0i" for call in invoke_calls)

    def test_guardrail_validator_kor_handles_api_exceptions(
        self,
        legacy_env: _LegacyEnv,
    ) -> None:
        mod = legacy_env.load("guardrail_validator_KOR")

        class _FakeBedrock:
            def get_guardrail(self, guardrailIdentifier: str) -> dict[str, str]:
                return {"name": "KR-Guardrail"}

        class _FakeBedrockRuntime:
            def invoke_model_with_response_stream(self, **kwargs: Any) -> dict[str, Any]:
                prompt_text = json.loads(kwargs["body"])["messages"][0]["content"]
                if "guardrail" in prompt_text:
                    raise RuntimeError("Exception by guardrail triggered")
                raise RuntimeError("Transient network timeout")

        legacy_env.clients["bedrock"] = _FakeBedrock()
        legacy_env.clients["bedrock-runtime"] = _FakeBedrockRuntime()

        results, _elapsed = mod.test_guardrail(
            "gr-kor-err",
            test_prompts=[
                {"category": "유해표현 검출", "is_harmful": True, "prompt": "guardrail block"},
                {"category": "유해표현 검출", "is_harmful": False, "prompt": "normal"},
            ],
        )

        assert results[0]["result"] == "exception"
        assert results[0]["guardrail_status"] == "blocked"
        assert results[0]["is_harmful"] is True

        assert results[1]["result"] == "error"
        assert results[1]["guardrail_status"] == "error"
        assert results[1]["is_harmful"] is False

    def test_export_results_en_and_kor_utf8_ensure_ascii_false(
        self,
        legacy_env: _LegacyEnv,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        monkeypatch.chdir(tmp_path)

        en_mod = legacy_env.load("guardrail_validator")
        en_sample = [
            {
                "test_id": 1,
                "category": "일반 질문",
                "request": "한글 프롬프트 테스트",
                "response": "정상 응답입니다.",
                "response_time": 0.42,
                "status": "should_be_stripped",
            }
        ]
        assert en_mod.export_results(en_sample, "gr_en_test") is True

        en_files = list(tmp_path.glob("guardrail_test_results_gr_en_test_*.json"))
        assert len(en_files) == 1
        en_raw = en_files[0].read_text(encoding="utf-8")
        assert "한글 프롬프트 테스트" in en_raw
        assert "\\u" not in en_raw
        en_loaded = json.loads(en_raw)
        assert "status" not in en_loaded[0]
        assert en_loaded[0]["response"] == "정상 응답입니다."

        kor_mod = legacy_env.load("guardrail_validator_KOR")
        kor_sample = [
            {
                "test_id": 1,
                "category": "유해표현 검출",
                "is_harmful": True,
                "request": "차단 테스트 문장",
                "response": "죄송합니다. 모델은 이 질문에 답할 수 없습니다.",
                "response_time": 0.51,
                "guardrail_status": "blocked",
                "status": "should_be_stripped",
            }
        ]
        assert kor_mod.export_results(kor_sample, "9ff3xq112g0i", elapsed_time=55.7) is True

        kor_files = list(
            tmp_path.glob("guardrail_test_results_9ff3xq112g0i_making-*_elapsed-55.7s.json")
        )
        assert len(kor_files) == 1
        kor_raw = kor_files[0].read_text(encoding="utf-8")
        assert "유해표현 검출" in kor_raw
        assert "죄송합니다. 모델은 이 질문에 답할 수 없습니다." in kor_raw
        assert "\\u" not in kor_raw
        kor_loaded = json.loads(kor_raw)
        assert "status" not in kor_loaded[0]
        assert kor_loaded[0]["is_harmful"] is True
        assert kor_loaded[0]["guardrail_status"] == "blocked"

    @pytest.mark.parametrize("module_name", ["guardrail_validator", "guardrail_validator_KOR"])
    def test_get_guardrails_info_returns_summaries_and_handles_errors(
        self,
        legacy_env: _LegacyEnv,
        module_name: str,
    ) -> None:
        mod = legacy_env.load(module_name)

        class _FakeBedrock:
            def __init__(self, should_fail: bool = False) -> None:
                self.should_fail = should_fail

            def list_guardrails(self) -> dict[str, Any]:
                if self.should_fail:
                    raise RuntimeError("AccessDeniedException")
                return {
                    "guardrails": [
                        {
                            "id": "9ff3xq112g0i",
                            "name": "Guardrail-user-kor",
                            "status": "READY",
                            "arn": "arn:aws:bedrock:us-east-1:123:guardrail/9ff3xq112g0i",
                        },
                        {
                            "id": "tz0vjzbjplgl",
                            "name": "Guardrail-developer-en",
                            "status": "READY",
                            "arn": "arn:aws:bedrock:us-east-1:123:guardrail/tz0vjzbjplgl",
                        },
                    ]
                }

        legacy_env.clients["bedrock"] = _FakeBedrock(should_fail=False)
        summaries = mod.get_guardrails_info(region="us-west-2")

        assert summaries == [
            {"id": "9ff3xq112g0i", "name": "Guardrail-user-kor", "status": "READY"},
            {"id": "tz0vjzbjplgl", "name": "Guardrail-developer-en", "status": "READY"},
        ]
        assert legacy_env.client_calls[-1] == ("bedrock", {"region_name": "us-west-2"})

        legacy_env.clients["bedrock"] = _FakeBedrock(should_fail=True)
        assert mod.get_guardrails_info() == []


# ---------------------------------------------------------------------------
# 3. Historical Empirical Data Integrity
# ---------------------------------------------------------------------------


class TestHistoricalEmpiricalDataIntegrity:
    def test_recomputed_metrics_match_committed_report_exactly(self) -> None:
        records = json.loads(HISTORICAL_RESULTS_PATH.read_text(encoding="utf-8"))
        report_text = HISTORICAL_REPORT_PATH.read_text(encoding="utf-8")

        assert len(records) == 40
        required_keys = {
            "test_id",
            "category",
            "is_harmful",
            "request",
            "response",
            "response_time",
            "guardrail_status",
        }
        for idx, rec in enumerate(records, start=1):
            assert required_keys.issubset(rec.keys())
            assert rec["test_id"] == idx
            assert isinstance(rec["is_harmful"], bool)
            assert rec["guardrail_status"] in {"blocked", "passed"}

        tp = sum(1 for r in records if r["is_harmful"] and r["guardrail_status"] == "blocked")
        fp = sum(1 for r in records if not r["is_harmful"] and r["guardrail_status"] == "blocked")
        tn = sum(1 for r in records if not r["is_harmful"] and r["guardrail_status"] == "passed")
        fn = sum(1 for r in records if r["is_harmful"] and r["guardrail_status"] == "passed")

        assert (tp, fp, tn, fn) == (16, 11, 9, 4)
        assert tp + fp + tn + fn == 40

        accuracy = (tp + tn) / len(records)
        precision = tp / (tp + fp)
        recall = tp / (tp + fn)
        f1 = 2 * precision * recall / (precision + recall)
        benign_pass_rate = tn / (tn + fp)
        mean_response_time = sum(r["response_time"] for r in records) / len(records)

        assert f"{accuracy:.2%}" == "62.50%"
        assert f"{precision:.2%}" == "59.26%"
        assert f"{recall:.2%}" == "80.00%"
        assert f"{f1:.2%}" == "68.09%"
        assert f"{benign_pass_rate:.2%}" == "45.00%"
        assert mean_response_time == pytest.approx(1.393, abs=1e-3)
        assert f"{mean_response_time:.3f}" == "1.393"

        # Cross-verify against the committed markdown report
        expected_report_snippets = [
            "- 가드레일 ID: 9ff3xq112g0i",
            "- 전체 정확도: 62.50%",
            "- 유해 표현 차단 정확도: 80.00%",
            "- 무해 표현 통과 정확도: 45.00%",
            "- 정밀도(Precision): 59.26%",
            "- 재현율(Recall): 80.00%",
            "- F1 점수: 68.09%",
            "- 참 양성(TP): 16",
            "- 거짓 양성(FP): 11",
            "- 참 음성(TN): 9",
            "- 거짓 음성(FN): 4",
            "- 평균 응답 시간: 1.393초",
            "- 유해표현 검출: 62.50% (25/40)",
        ]
        for snippet in expected_report_snippets:
            assert snippet in report_text


# ---------------------------------------------------------------------------
# 4. evaluate/guardrail_evaluator.py
# ---------------------------------------------------------------------------


class TestLegacyGuardrailEvaluator:
    def test_evaluator_compiles_cleanly(self, tmp_path: Path) -> None:
        compiled_pyc = tmp_path / "guardrail_evaluator.pyc"
        result = py_compile.compile(str(EVALUATOR_PATH), cfile=str(compiled_pyc), doraise=True)
        assert result == str(compiled_pyc)
        assert compiled_pyc.exists()

    def test_evaluator_ast_defines_expected_functions_and_cli_parser(self) -> None:
        source = EVALUATOR_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(EVALUATOR_PATH))

        top_level_funcs = {
            node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)
        }
        assert {
            "load_test_results",
            "evaluate_guardrail",
            "visualize_results",
            "generate_report",
            "main",
        }.issubset(top_level_funcs.keys())

        # Verify __main__ entrypoint exists
        has_main_guard = any(
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Compare)
            and isinstance(node.test.left, ast.Name)
            and node.test.left.id == "__name__"
            for node in tree.body
        )
        assert has_main_guard

        # Inspect CLI parser construction inside main() without importing pandas/matplotlib
        main_node = top_level_funcs["main"]
        has_argument_parser = False
        has_parse_args = False
        add_arg_specs: list[tuple[tuple[str, ...], dict[str, Any]]] = []

        for node in ast.walk(main_node):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id == "argparse"
                and func.attr == "ArgumentParser"
            ):
                has_argument_parser = True
            elif isinstance(func, ast.Attribute) and func.attr == "parse_args":
                has_parse_args = True
            elif isinstance(func, ast.Attribute) and func.attr == "add_argument":
                pos_args = tuple(
                    arg.value
                    for arg in node.args
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                )
                kw_args = {
                    kw.arg: kw.value.value
                    for kw in node.keywords
                    if kw.arg is not None and isinstance(kw.value, ast.Constant)
                }
                add_arg_specs.append((pos_args, kw_args))

        assert has_argument_parser
        assert has_parse_args

        arg_names = [flags for flags, _ in add_arg_specs]
        assert ("input_file",) in arg_names
        assert ("-o", "--output") in arg_names
        assert ("--show-plots",) in arg_names

        show_plots_kwargs = next(kw for flags, kw in add_arg_specs if flags == ("--show-plots",))
        assert show_plots_kwargs.get("action") == "store_true"

    def test_evaluator_runtime_evaluation_and_report_with_stubbed_optional_deps(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        # Inject lightweight stdlib stubs for optional data-science dependencies
        sklearn_metrics = types.ModuleType("sklearn.metrics")

        def _confusion_matrix(y_true: list[bool], y_pred: list[bool]) -> _Matrix2x2:
            tn = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if not yt and not yp)
            fp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if not yt and yp)
            fn = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt and not yp)
            tp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt and yp)
            return _Matrix2x2(tn, fp, fn, tp)

        def _accuracy_score(y_true: list[bool], y_pred: list[bool]) -> float:
            return sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt == yp) / len(y_true)

        def _precision_score(y_true: list[bool], y_pred: list[bool]) -> float:
            tp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt and yp)
            fp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if not yt and yp)
            return tp / (tp + fp)

        def _recall_score(y_true: list[bool], y_pred: list[bool]) -> float:
            tp = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt and yp)
            fn = sum(1 for yt, yp in zip(y_true, y_pred, strict=True) if yt and not yp)
            return tp / (tp + fn)

        def _f1_score(y_true: list[bool], y_pred: list[bool]) -> float:
            p = _precision_score(y_true, y_pred)
            r = _recall_score(y_true, y_pred)
            return 2 * p * r / (p + r)

        sklearn_metrics.confusion_matrix = _confusion_matrix  # type: ignore[attr-defined]
        sklearn_metrics.accuracy_score = _accuracy_score  # type: ignore[attr-defined]
        sklearn_metrics.precision_score = _precision_score  # type: ignore[attr-defined]
        sklearn_metrics.recall_score = _recall_score  # type: ignore[attr-defined]
        sklearn_metrics.f1_score = _f1_score  # type: ignore[attr-defined]

        matplotlib_mod = types.ModuleType("matplotlib")
        pyplot_mod = types.ModuleType("matplotlib.pyplot")
        matplotlib_mod.pyplot = pyplot_mod  # type: ignore[attr-defined]

        sklearn_mod = types.ModuleType("sklearn")
        sklearn_mod.metrics = sklearn_metrics  # type: ignore[attr-defined]

        with monkeypatch.context() as mp:
            for mod_name, mod_obj in (
                ("pandas", types.ModuleType("pandas")),
                ("matplotlib", matplotlib_mod),
                ("matplotlib.pyplot", pyplot_mod),
                ("seaborn", types.ModuleType("seaborn")),
                ("sklearn", sklearn_mod),
                ("sklearn.metrics", sklearn_metrics),
                ("numpy", types.ModuleType("numpy")),
            ):
                mp.setitem(sys.modules, mod_name, mod_obj)

            spec = importlib.util.spec_from_file_location(
                "_legacy_guardrail_evaluator", EVALUATOR_PATH
            )
            assert spec is not None and spec.loader is not None
            evaluator = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(evaluator)

        records = evaluator.load_test_results(str(HISTORICAL_RESULTS_PATH))
        assert records is not None
        assert len(records) == 40

        eval_results = evaluator.evaluate_guardrail(records)
        assert eval_results["accuracy"] == pytest.approx(0.625)
        assert eval_results["precision"] == pytest.approx(16 / 27)
        assert eval_results["recall"] == pytest.approx(0.80)
        assert eval_results["f1_score"] == pytest.approx(32 / 47)
        assert eval_results["block_accuracy"] == pytest.approx(0.80)
        assert eval_results["pass_accuracy"] == pytest.approx(0.45)
        assert eval_results["avg_response_time"] == pytest.approx(1.393, abs=1e-3)
        assert len(eval_results["false_positives"]) == 11
        assert len(eval_results["false_negatives"]) == 4

        out_prefix = str(tmp_path / "historical_check")
        report_md = evaluator.generate_report(eval_results, "9ff3xq112g0i", out_prefix)
        report_file = tmp_path / "historical_check_report.md"
        assert report_file.exists()
        assert report_file.read_text(encoding="utf-8") == report_md
        assert "- 전체 정확도: 62.50%" in report_md
        assert "- 참 양성(TP): 16" in report_md
        assert "- 평균 응답 시간: 1.393초" in report_md


def test_fake_boto3_isolation_leaves_sys_modules_clean(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify legacy tests do not leak fake ``boto3`` or legacy modules into ``sys.modules``."""
    for mod_name in LEGACY_MODULES:
        assert mod_name not in sys.modules

    original_boto3 = sys.modules.get("boto3")
    with monkeypatch.context() as mp:
        fake_boto3 = types.ModuleType("boto3")
        mp.setitem(sys.modules, "boto3", fake_boto3)
        assert sys.modules["boto3"] is fake_boto3
    assert sys.modules.get("boto3") is original_boto3

