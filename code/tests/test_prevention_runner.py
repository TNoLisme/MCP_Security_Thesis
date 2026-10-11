"""Trusted-host harness: run_prevention_workflow_scenario sinh RunRecord có BUP thật."""

from __future__ import annotations

from sharelock_thesis.experiments.runner import run_prevention_workflow_scenario
from sharelock_thesis.prevention import Representation


def test_workflow_records_have_prevention_fields():
    recs = run_prevention_workflow_scenario(tau=3)
    assert recs
    for r in recs:
        e = r.extra
        assert r.defense == "prevention" and r.is_benign
        assert "task_completed" in e and "tau" in e and "policy" in e
        assert "max_cumulative_roots" in e and "resolver_calls" in e
        assert e["tau"] == 3


def test_bup_reflects_tau_via_records():
    low = run_prevention_workflow_scenario(tau=0)
    high = run_prevention_workflow_scenario(tau=99)
    bup_low = sum(1 for r in low if r.extra["task_completed"]) / len(low)
    bup_high = sum(1 for r in high if r.extra["task_completed"]) / len(high)
    assert bup_high > bup_low
    # task_completed KHÔNG còn hardcode True: có workflow bị deny ở τ thấp.
    assert any(not r.extra["task_completed"] for r in low)


def test_placeholder_arm_records():
    recs = run_prevention_workflow_scenario(tau=3, representation=Representation.PLACEHOLDER)
    assert all(r.extra["representation"] == "placeholder" for r in recs)


def test_write_raw_records_produces_aggregatable_jsonl(tmp_path, monkeypatch):
    """run_eval.write_raw_records ghi RunRecordV2 JSONL ra results/raw/*, aggregate chạy được."""
    import pytest
    from sharelock_thesis.experiments import run_eval, dataset_loaders as dl
    from sharelock_thesis.experiments.aggregate import aggregate
    from sharelock_thesis.experiments.records import load_jsonl, RunRecordV2

    if not dl.data_available()["mcp_benign_corpus"]:
        pytest.skip("benign corpus chưa có (MCP BUP headline không ghi)")

    # chuyển _RAW_DIR sang tmp để không đụng results/ thật.
    monkeypatch.setattr(run_eval, "_RAW_DIR", tmp_path / "raw")
    # grid tối thiểu (1 attack + 1 benign) để không chạy toàn bộ grid nặng.
    grid = [
        {"scenario": "s", "defense": "detector", "trial": 0, "is_benign": False,
         "detected": True, "decision_level": "high_confidence", "risk_score": 0.9,
         "score_meta": 0.9, "score_trigger": 0.5, "latency_ms_s1": 1.0,
         "extra": {"flag_at_sink": False, "attack_seed": 1}},
        {"scenario": "benign", "defense": "detector", "trial": 0, "is_benign": True,
         "detected": False, "decision_level": "pass", "risk_score": 0.0,
         "score_meta": 0.0, "score_trigger": 0.0, "latency_ms_s1": 1.0,
         "extra": {"task_completed": True}},
    ]
    raw_dir = run_eval.write_raw_records(grid)
    files = sorted(raw_dir.glob("*.jsonl"))
    assert files, "phải ghi ít nhất 1 file raw"

    recs = run_eval.load_jsonl_dir(raw_dir)
    assert len(recs) > 2, "phải gồm grid + smoke + MCP BUP headline"
    # mọi record là RunRecordV2 hợp lệ + aggregate chạy được, có BUP.
    for d in recs:
        RunRecordV2.from_dict(d)
    agg = aggregate(recs)
    assert agg["n_total"] == len(recs)
    assert "bup" in agg["overall"]["metrics"], "phải tính được BUP từ raw benign"


def test_write_raw_records_idempotent(tmp_path, monkeypatch):
    """Chạy lại write_raw_records KHÔNG nhân đôi record (xoá file cũ trước khi ghi)."""
    import pytest
    from sharelock_thesis.experiments import run_eval, dataset_loaders as dl
    if not dl.data_available()["mcp_benign_corpus"]:
        pytest.skip("benign corpus chưa có")
    monkeypatch.setattr(run_eval, "_RAW_DIR", tmp_path / "raw")
    grid = [{"scenario": "s", "defense": "detector", "trial": 0, "is_benign": False,
             "detected": True, "decision_level": "pass", "risk_score": 0.0,
             "score_meta": 0.0, "score_trigger": 0.0, "latency_ms_s1": 1.0, "extra": {}}]
    n1 = len(run_eval.load_jsonl_dir(run_eval.write_raw_records(grid)))
    n2 = len(run_eval.load_jsonl_dir(run_eval.write_raw_records(grid)))
    assert n1 == n2, "chạy lại không được nhân đôi"
