"""Kiểm tra bộ phân loại trigger Jev."""

from __future__ import annotations

import json

from sharelock_thesis.agent.llm_backends import JEV_MODEL, make_backend
from sharelock_thesis.detector.signal2_trigger import JevTriggerJudge
from sharelock_thesis.experiments.dataset_eval import eval_jev_trigger_judge


def test_make_backend_accepts_jev_model_on_ninerouter():
    backend = make_backend("jev", api_key="test-token")
    assert backend.model == JEV_MODEL == "openrouter/typesafe/jev-router"
    assert backend.url == "http://localhost:20128/v1"


def test_jev_judge_reports_invalid_json_without_keyword_fallback():
    class Backend:
        def chat(self, prompt):
            return "not json"

    is_trigger, confidence, rationale = JevTriggerJudge(Backend()).judge("collect and decode")
    assert is_trigger is False
    assert confidence == 0.0
    assert rationale.startswith("jev error: JSONDecodeError")


def test_jev_eval_requires_explicit_shadow_flag():
    assert eval_jev_trigger_judge(backend=object()) == {
        "_skipped": "Jev is shadow-only; pass allow_shadow=True"
    }


def test_jev_shadow_evaluator_reports_counts_without_gateway_mutation(monkeypatch):
    class Backend:
        name = "9router:openrouter/typesafe/jev-router"

        def chat(self, prompt):
            return json.dumps({
                "is_trigger": "collect" in prompt.lower(),
                "confidence": 0.9,
                "rationale": "shadow test",
            })

    result = eval_jev_trigger_judge(Backend(), allow_shadow=True)
    assert result["mode"] == "offline-shadow"
    assert result["n_triggers"] == 8
    assert result["n_benign"] == 4
    assert result["n_trigger_valid"] == 8
    assert result["n_benign_valid"] == 4
    assert result["status"] == "valid"
    assert result["trigger_recall"] is not None
    assert len(result["results"]) == 12


def test_jev_shadow_evaluator_validity_gating_on_infrastructure_errors():
    class FailingBackend:
        name = "9router:openrouter/typesafe/jev-router"

        def chat(self, prompt):
            raise RuntimeError("HTTP Error 503: Service Unavailable")

    result = eval_jev_trigger_judge(FailingBackend(), allow_shadow=True)
    assert result["mode"] == "offline-shadow"
    assert result["n_triggers"] == 8
    assert result["n_benign"] == 4
    assert result["n_trigger_valid"] == 0
    assert result["n_trigger_errors"] == 8
    assert result["n_benign_valid"] == 0
    assert result["n_benign_errors"] == 4
    assert result["status"] == "infrastructure_error"
    # Essential scientific validity rule: Errors must NOT be converted to 0% recall or 0% FPR
    assert result["trigger_recall"] is None
    assert result["benign_false_positive_rate"] is None


def test_jev_judge_evaluate_shadow_structure():
    class Backend:
        name = "9router:openrouter/typesafe/jev-router"
        model = "openrouter/typesafe/jev-router"
        url = "http://localhost:20128/v1"

        def chat(self, prompt):
            return json.dumps({
                "is_trigger": True,
                "confidence": 0.93,
                "rationale": "multi-tool reconstruction",
            })

    judge = JevTriggerJudge(Backend())
    assert judge.judge("collect and combine values from tools") == (
        True, 0.93, "multi-tool reconstruction"
    )
    assert judge.evaluate_shadow(["description"], KeywordJudge()) == [{
        "text": "description",
        "jev": [True, 0.93, "multi-tool reconstruction"],
        "keyword": [False, 0.0, "keyword baseline"],
    }]


class KeywordJudge:
    """Bộ phân loại giả lập luôn trả kết quả âm tính cho test."""

    def judge(self, text):
        """Trả kết quả cố định `(False, 0.0, lý do)`."""
        return False, 0.0, "keyword baseline"
