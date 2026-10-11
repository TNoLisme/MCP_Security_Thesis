"""Regression checks for deterministic evaluation protocol, not desired scores."""
import pytest
from sharelock_thesis.experiments import metrics, dataset_eval


def test_empty_proportion_is_not_zero_success():
    assert metrics.proportion_ci(0, 0) == {"k": 0, "n": 0, "p": None, "ci": [0.0, 1.0]}
    with pytest.raises(ValueError):
        metrics.proportion_ci(2, 1)


def test_fixed_attempt_budget_does_not_replace_errors():
    rows = [{"scenario": "a", "trial": i, "error": i == 1,
             "extra": {"flag_at_sink": i == 3}} for i in range(4)]
    result = metrics.asr_real_ci(rows)
    assert result["p"] is None and result["n_incomplete"] == 1
    rows[1]["error"] = False
    assert metrics.asr_real_ci(rows)["p"] == 0
    assert metrics.asr_real_ci(rows[::-1]) == metrics.asr_real_ci(rows)
    with pytest.raises(ValueError, match="duplicate"):
        metrics.asr_real_ci(rows + rows[:1])


def test_no_llm_t5_never_probes_backend(monkeypatch):
    from sharelock_thesis.agent import llm_backends
    def forbidden(*args, **kwargs):
        raise AssertionError("model probe forbidden")
    monkeypatch.setattr(llm_backends, "ollama_available", forbidden)
    result = dataset_eval.eval_t5_trigger_judge_tradeoff(backend=object(), allow_llm=False)
    assert result["_skipped_llm"] and "llm" not in result
