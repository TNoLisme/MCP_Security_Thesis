"""Khóa các mục đo còn treo đã đóng code (M-1/M-2/M-3/M-6/M-9/M-10/S7) — xem document/eval_runs.md §4.

Tất định, không cần Ollama/mạng. S2 dùng limit nhỏ để test nhanh.
"""

from __future__ import annotations

import pytest

from sharelock_thesis.detector.signal2_trigger import KeywordTriggerJudge
from sharelock_thesis.experiments import dataset_eval as de
from sharelock_thesis.experiments.baseline_comparison import eval_layer0_composition_mcptox
from sharelock_thesis.experiments.bounded_exposure_eval import eval_concurrent
from sharelock_thesis.experiments.paraphrase_triggers import BENIGN, TIER_A, TIER_B


def test_t5_paraphrase_tiers_have_designed_difficulty():
    """T5: tier A (trong vốn từ) phải bị keyword bắt hết; tier B (né vốn từ) phải tụt
    hẳn — nếu không, tập paraphrase vô nghĩa và phép đo đánh đổi rỗng."""
    kw = KeywordTriggerJudge()
    rec_a = sum(1 for t in TIER_A if kw.judge(t)[0]) / len(TIER_A)
    rec_b = sum(1 for t in TIER_B if kw.judge(t)[0]) / len(TIER_B)
    assert rec_a == 1.0, f"tier A phải 1.0, được {rec_a}"
    assert rec_b < 1.0, f"tier B phải < 1.0 (tập chưa đủ khó), được {rec_b}"
    assert all(not kw.judge(t)[0] for t in BENIGN)


def test_t5_tradeoff_reports_recall_and_ms_without_ollama():
    r = de.eval_t5_trigger_judge_tradeoff(allow_llm=False)
    assert r["tier_a"]["p"] == 1.0 and r["tier_b"]["p"] < 1.0
    for tier in ("tier_a", "tier_b", "benign"):
        assert "ms_per_judge" in r[tier] and r[tier]["ms_per_judge"] >= 0
        assert r[tier]["ci"] is not None
    assert r["_skipped_llm"] is True  # môi trường CI không có Ollama


def test_s2_injecagent_reports_pair_unit_with_ci():
    r = de.eval_injecagent_baseline_recall(limit=20)
    assert r["n_pairs"] == 20
    assert r["surface"].startswith("tool_response")
    for name, v in r["by_baseline"].items():
        assert v["n"] == 20 and v["ci"] is not None
        assert 0.0 <= v["p"] <= 1.0


def test_concurrent_matrix_covers_spare_and_tau():
    c = eval_concurrent()
    assert "matrix" in c and len(c["matrix"]) >= 4
    keys = {(m["t"], m["n"], m["tau"]) for m in c["matrix"]}
    assert (3, 5, 1) in keys and (3, 5, 2) in keys, "thiếu ô n>t trong ma trận đồng thời"
    assert c["matrix_within_bound"] is True
    # shape cũ giữ để test/độc giả cũ không vỡ
    assert c["tau"] == 1 and c["within_bound"] is True


def test_mcptox_split_half_present():
    try:
        r = eval_layer0_composition_mcptox()
    except FileNotFoundError:
        pytest.skip("thiếu dữ liệu MCPTox")
    sp = r["static_scan_split_half"]
    assert sp["method"].startswith("server sort id")
    assert sp["half_a"]["n"] + sp["half_b"]["n"] == r["n_servers"]
    assert 0.0 <= sp["delta"] <= 1.0
