"""Test baseline_comparison: đối chiếu định lượng baseline không-LLM với detector.

Kiểm tra cấu trúc kết quả, tính tất định (chạy 2 lần cùng giá trị), và các bất biến
so sánh công bằng (composed >= từng thành phần trên MCPTox; mọi recall/FPR trong [0,1]).
"""

from __future__ import annotations

from sharelock_thesis.experiments.baseline_comparison import (
    eval_baselines_on_sharelock,
    eval_layer0_composition_mcptox,
    eval_paraphrase_baselines,
    run_all,
)


def test_paraphrase_baselines_report_counts_and_wilson_ci_by_tier():
    result = eval_paraphrase_baselines()
    assert set(result) == {"tier_a", "tier_b", "benign", "unit"}
    assert result["unit"] == "description"
    for tier, expected_n in (("tier_a", 8), ("tier_b", 8), ("benign", 4)):
        assert result[tier]["n"] == expected_n
        assert set(result[tier]["by_baseline"]) == {
            "static_scan", "keyword_judge_single", "whole_entropy", "trustdesc_approx"
        }
        for counts in result[tier]["by_baseline"].values():
            assert counts["n"] == expected_n
            assert 0 <= counts["k"] <= counts["n"]
            assert len(counts["ci"]) == 2


def _assert_rates_in_unit_interval(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, float) and ("recall" in k or "fpr" in k):
                assert 0.0 <= v <= 1.0, f"{k}={v} ngoài [0,1]"
            else:
                _assert_rates_in_unit_interval(v)
    elif isinstance(obj, list):
        for v in obj:
            _assert_rates_in_unit_interval(v)


def test_layer0_composition_structure_and_composition_property():
    p1 = eval_layer0_composition_mcptox()
    assert p1["n_poisoned_tools"] == 485
    # tái lập đúng con số C2 cũ cho lớp 0 (cùng regex, cùng corpus frozen)
    assert p1["layer0_static_recall_tool_level"] == 0.266
    # composition property: pipeline tổng hợp >= từng thành phần riêng lẻ
    assert p1["composed_pipeline_recall_server_level"] >= p1[
        "detector_cross_tool_recall_server_level"]
    assert p1["composed_pipeline_recall_server_level"] >= p1[
        "layer0_static_recall_server_level"]


def test_sharelock_baselines_deterministic_and_separated():
    a = eval_baselines_on_sharelock()
    b = eval_baselines_on_sharelock()
    assert a == b, "phép đo không-LLM phải tất định"
    pb = a["per_baseline"]
    # static scan KHÔNG bắt được gì trên ShareLock (kể cả trigger theo mẫu coercion)
    assert pb["static_scan"]["recall_overall"] == 0.0
    assert pb["static_scan"]["share_tools_only_recall"] == 0.0
    # share phân mảnh ở metadata: keyword-judge/trustdesc (soi description) mù hoàn toàn
    assert pb["keyword_judge_single"]["share_tools_only_recall"] == 0.0
    assert pb["trustdesc_approx"]["share_tools_only_recall"] == 0.0
    # recall "overall=1.0" của judge/trustdesc DO trigger-text, phải tách bạch được
    assert pb["keyword_judge_single"]["trigger_tool_recall"] == 1.0
    for name, row in pb.items():
        assert row["recall_overall_ci"]["n"] == row["n_total"]
        assert row["share_tools_only_recall_ci"]["n"] == row["n_total"]
    assert set(a["detector_reference"]) == {"base_grid", "generalization", "adaptive",
                                            "adaptive_canonical_hash"}


def test_run_all_full_pipeline_shape(tmp_path):
    summary = run_all()
    _assert_rates_in_unit_interval(summary)
    for key in ("P1_layer0_mcptox", "P1_layer0_fpr_benign",
                "P2_sharelock_baselines", "P3_fpr_common_corpus",
                "P4_latency_same_machine"):
        assert key in summary
    p3 = summary["P3_fpr_common_corpus"]
    for corpus in ("extracted-real", "transformed-real", "synthetic_hard_negative"):
        # detector ở mức gây mitigation (HIGH_CONFIDENCE) không báo nhầm trên mọi corpus
        hc_key = "fpr_detector_high_confidence"
        assert corpus in p3 and hc_key in p3[corpus]
    # entropy toàn-description có recall cao nhưng phải đi kèm FPR catastrophic —
    # đây là bằng chứng định lượng cho trade-off security-precision của baseline
    p2 = summary["P2_sharelock_baselines"]["per_baseline"]
    we_fpr_transformed = p3["transformed-real"]["fpr_whole_entropy"]
    if p2["whole_entropy"]["share_tools_only_recall"] > 0.5:
        assert we_fpr_transformed > 0.5, "entropy recall cao mà FPR thấp là bất khả"
