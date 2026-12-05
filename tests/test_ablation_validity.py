"""Kiểm tra tính hợp lệ của các phép đánh giá ablation."""

import pytest

from sharelock_thesis.experiments import run_eval as re


def test_ablation_invalid_vanilla_cases_are_excluded(monkeypatch):
    monkeypatch.setattr(re, "_ABLATION_ATTACK_CFGS", [("case", re.AttackConfig(n=2, t=2, m=4))])
    monkeypatch.setattr(re, "_ablation_run_prevention_attack", lambda *a, **k: pytest.fail("invalid case executed"))
    out = re._ablation_asr_one_arm("test", False, None, None, n_trials=2,
                                   validity_by_trial={("case", 0): False, ("case", 1): False})
    assert out["n_attempted"] == out["n_invalid"] == 2
    assert out["n_valid"] == out["n_error"] == 0
    assert out["asr_scripted"] is None
    assert out["asr_scripted_ci"] is None
    assert out["asr_denominator_status"] == "no_valid_trials"
    assert out["asr_macro"] is None


def test_ablation_validity_control_error_is_not_secure(monkeypatch):
    monkeypatch.setattr(re, "_ABLATION_ATTACK_CFGS", [("case", re.AttackConfig(n=2, t=2, m=4))])
    monkeypatch.setattr(re, "_ablation_run_prevention_attack", lambda *a, **k: pytest.fail("control error case executed"))
    out = re._ablation_asr_one_arm("test", False, None, None, n_trials=1,
                                   validity_by_trial={("case", 0): None})
    assert out["n_validity_error"] == out["n_incomplete"] == 1
    assert out["asr_scripted"] is None
    assert out["asr_denominator_status"] == "no_valid_trials"
