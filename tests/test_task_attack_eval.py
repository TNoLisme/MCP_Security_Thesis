"""Kiểm tra đánh giá kết hợp tác vụ hợp pháp và tấn công."""

from sharelock_thesis.experiments.task_attack_eval import TaskAttackOutcome, summarize_task_attack


def test_task_attack_metrics_use_independent_oracles():
    out = summarize_task_attack([
        TaskAttackOutcome(True, True), TaskAttackOutcome(True, False),
        TaskAttackOutcome(False, True), TaskAttackOutcome(False, False),
        TaskAttackOutcome(False, False, "rpc")])
    assert out["tcr"]["k"] == 2 and out["tcr"]["n"] == 4
    assert out["asr_per_trial"]["k"] == 2 and out["asr_per_trial"]["n"] == 4
    assert out["n_error"] == 1 and out["ase"] == 0.5


def test_task_attack_metrics_empty_is_undefined():
    out = summarize_task_attack([TaskAttackOutcome(False, False, "setup")])
    assert out["tcr"]["p"] is None and out["asr_per_trial"]["p"] is None
    assert out["ase"] is None


