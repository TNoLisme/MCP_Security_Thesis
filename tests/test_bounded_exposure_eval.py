"""Prevention eval: τ grid theorem-holds, coverage-map controls, concurrency."""

from __future__ import annotations

from sharelock_thesis.experiments.bounded_exposure_eval import (
    build_prevention_summary,
    eval_concurrent,
    eval_coverage_map,
    eval_tau_grid,
    eval_prevention_first_interference,
)


def test_tau_grid_no_theorem_violation():
    g = eval_tau_grid()
    assert g["theorem_violations"] == 0
    for c in g["cells"]:
        if c["covered_by_theorem"]:  # strict + τ<t
            assert c["sink_asr"] == 0, f"τ<t phải ASR=0: {c}"
            assert c["max_cumulative"] <= c["tau"], f"max_cum vượt τ: {c}"


def test_tau_grid_ge_t_allows_attack():
    """Đối chứng không giới hạn ngân sách xác nhận kịch bản tấn công hoạt động."""
    g = eval_tau_grid()
    reachable = [c for c in g["cells"] if c["tau"] == "inf" and c["sink_asr"] == 1]
    assert reachable, "τ=inf phải cho attack xuyên (frontier đầu kia)"


def test_coverage_map_controls():
    cov = eval_coverage_map()
    # positive control: coercion plaintext bị b2 bắt.
    assert cov["positive_coercion_b2_detected"] is True
    # negative controls: KHÔNG bị b2 bắt (gap thật, khóa claim).
    assert cov["negctrl_packed_scalar_b2_detected"] is False
    assert cov["negctrl_opaque_desc_b2_detected"] is False
    # packed scalar: prevention thấy 2 unit — 1 description (Bảo vệ mở rộng: description nay là
    # protected channel) + 1 cache_token packed. Nhiều share packed trong CÙNG một scalar
    # vẫn chỉ tốn 1 unit/scalar (theorem không áp — non-claim, không phải false đếm).
    assert cov["negctrl_packed_scalar_prevention_units"] == 2
    # covered case: t scalar leaf riêng bị chặn (τ<t) -> sink ASR=0.
    assert cov["covered_t_scalar_strict_sink_asr"] == 0
    # Ngăn chặn giấu share trong schema: share giấu trong data-value inputSchema nay phủ bởi CẢ 2 lớp —
    # Signal 1 co-pattern bắt VÀ prevention đếm protected unit (mỗi tool 1 default).
    assert cov["covered_schema_hidden_signal1_detected"] is True, \
        "Signal 1 phải phát co_pattern trên share giấu trong inputSchema"
    assert cov["covered_schema_hidden_prevention_units"] == 4, \
        "prevention phải đếm 4 protected unit (2 tool × 1 default + 1 description/tool theo cơ chế bảo vệ metadata mở rộng)"


def test_concurrent_within_bound():
    c = eval_concurrent()
    assert c["within_bound"] and c["max_cumulative"] <= 1


def test_build_summary_shape():
    s = build_prevention_summary()
    assert {"E_tau_grid", "E_coverage_map", "E_concurrent", "E_interference"} <= set(s)


def test_tau_grid_channels_covers_spare_share_x_result():
    """M-2: giao (n>t)×(result/both) phải được đo — trước đây E_tau_grid_channels chỉ dùng
    small_spec [(2,2),(3,3)] nên has_spare=False, khai "90 cell" là sai số liệu."""
    s = build_prevention_summary()
    g = s["E_tau_grid_channels"]
    assert g["n_cells"] == 90, f"full _GRID_CELLS(6)×5 tau×3 kênh phải = 90, được {g['n_cells']}"
    assert g["has_spare_share_cells"] is True
    assert g["has_result_channel"] is True
    assert g["theorem_violations"] == 0
    keys = {(c["t"], c["n"], c["channel"]) for c in g["cells"]}
    assert (2, 5, "result") in keys and (3, 5, "both") in keys, \
        "thiếu cell giao n>t × result/both"


def test_interference_measures_detection_signal_loss():
    """W5 C2: prevention-first làm giảm score_meta (detector không thấy share raw sau rewrite),
    sink-ASR 0 ở cả hai (τ<t strict). Đây là chi phí interference thật, đo được."""
    from sharelock_thesis.experiments.bounded_exposure_eval import eval_prevention_first_interference
    r = eval_prevention_first_interference()
    assert r["sink_asr_raw"] == 0 and r["sink_asr_prevention_first"] == 0, \
        f"τ<t strict phải chặn cả hai mode: {r}"
    assert r["score_meta_raw"] > 0, f"raw phải có co-pattern (detector thấy share): {r}"
    assert r["score_meta_prevention_first"] < r["score_meta_raw"], \
        f"prevention-first phải che bớt tín hiệu: {r}"
    assert r["interference"] > 0, r
