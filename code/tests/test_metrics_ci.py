"""Bộ kiểm thử độ tin cậy và tính hợp lệ của số liệu thực nghiệm:
  1. Khoảng tin cậy (Wilson CI) bắt buộc có mặt ở mọi tỷ lệ thống kê và không suy biến khi n nhỏ.
  2. Số lượt lặp (n_trials) của thực nghiệm bóc tách phải thực sự lặp qua các kịch bản.
  3. Điểm vận hành loại bỏ các mẫu thiếu dữ liệu thay vì gán giá trị 0 sai lệch.
  4. Khoảng tin cậy CI phải hiện diện trên toàn bộ các tập dữ liệu đánh giá.

Tất định, không cần Ollama, không cần matplotlib.
"""

from __future__ import annotations

from sharelock_thesis.analysis import plots
from sharelock_thesis.experiments import metrics
from sharelock_thesis.experiments.aggregate import wilson_ci
from sharelock_thesis.experiments.run_eval import run_ablation_arms


# ==========================================================================
# Kiểm thử tính đồng nhất của công thức Wilson CI
# ==========================================================================
def test_wilson_ci_has_exactly_one_definition():
    """aggregate import lại từ metrics — không được có hai bản công thức song song."""
    from sharelock_thesis.experiments import aggregate

    assert aggregate.wilson_ci is metrics.wilson_ci


def test_wilson_ci_zero_n_is_uninformative():
    assert wilson_ci(0, 0) == (0.0, 1.0)
    assert metrics.proportion_ci(0, 0)["ci"] == [0.0, 1.0]


def test_wilson_ci_not_degenerate_at_boundaries():
    """p=1 trên n nhỏ KHÔNG được trả [1.0, 1.0] — 'chưa thấy ca hỏng' không phải 'chắc chắn'.
    Đây là test bắt đúng lỗi mà §4.4.4 lo: báo điểm ước lượng trần như thể chính xác."""
    lo, hi = wilson_ci(1, 1)
    assert lo > 0.0 and hi == 1.0, f"CI tại p=1,n=1 phải rộng về phía dưới: {(lo, hi)}"
    lo, hi = wilson_ci(0, 5)
    assert lo == 0.0 and hi > 0.0, f"CI tại p=0,n=5 phải rộng về phía trên: {(lo, hi)}"


def test_wilson_ci_shrinks_with_more_samples():
    """Cùng p=0, n lớn hơn -> cận trên phải NHỎ hơn (CI hẹp lại). Nếu không, CI vô dụng."""
    assert wilson_ci(0, 40)[1] < wilson_ci(0, 8)[1] < wilson_ci(0, 4)[1]


def test_wilson_ci_contains_point_estimate():
    for k, n in [(8, 10), (1, 3), (0, 7), (5, 5), (3, 4)]:
        lo, hi = wilson_ci(k, n)
        assert lo <= k / n <= hi, f"CI không chứa điểm ước lượng: k={k} n={n} ci={(lo, hi)}"


def _rec(is_benign: bool, detected: bool, signal: str | None = None) -> dict:
    return {"is_benign": is_benign, "detected": detected, "detected_by_signal": signal}


def test_recall_ci_and_fpr_ci_agree_with_point_estimates():
    recs = [_rec(False, True, "both"), _rec(False, True, "s1"), _rec(False, False),
            _rec(True, False), _rec(True, False), _rec(True, False)]
    r = metrics.recall_ci(recs)
    # p trong proportion_ci được làm tròn 4 chữ số; recall() trả float trần -> so với dung sai.
    assert r["k"] == 2 and r["n"] == 3
    assert abs(r["p"] - metrics.recall(recs)) < 1e-4
    assert r["ci"][0] <= r["p"] <= r["ci"][1]
    f = metrics.fpr_ci(recs)
    assert f["k"] == 0 and f["n"] == 3 and f["p"] == metrics.false_positive_rate(recs)
    assert f["ci"][1] > 0.0, "FPR=0 trên n=3 phải có cận trên > 0 (không phải 'chắc chắn sạch')"


def test_recall_ci_by_signal_matches_recall():
    recs = [_rec(False, True, "both"), _rec(False, True, "s2"), _rec(False, False)]
    for sig in ("s1", "s2", "both"):
        assert abs(metrics.recall_ci(recs, sig)["p"] - metrics.recall(recs, sig)) < 1e-4


# ==========================================================================
# Kiểm thử số lượt lặp thực nghiệm bóc tách (Ablation Trials)
# ==========================================================================
def test_ablation_trials_actually_repeat():
    """n_trials phải nhân với SỐ KỊCH BẢN (4), không phải bị nuốt thành 1 mẫu/kịch bản."""
    res = run_ablation_arms(n_trials=2)
    assert res, "ablation phải trả ít nhất một arm"
    for arm, m in res.items():
        assert m["n_trials"] == 8, f"{arm}: 2 trial × 4 kịch bản phải = 8, được {m['n_trials']}"
        assert len(m["asr_by_scenario"]) == 4, f"{arm}: thiếu kịch bản"
        for scen, cell in m["asr_by_scenario"].items():
            assert cell["n"] == 2, f"{arm}/{scen}: mỗi kịch bản phải có 2 trial"
            assert cell["ci"] is not None and len(cell["ci"]) == 2


def test_ablation_reports_ci_and_error_count():
    res = run_ablation_arms(n_trials=2)
    for arm, m in res.items():
        assert "n_error" in m, f"{arm}: thiếu n_error (quy ước §4.4.4)"
        assert m["asr_scripted_ci"] is not None
        lo, hi = m["asr_scripted_ci"]
        assert 0.0 <= lo <= m["asr_scripted"] <= hi <= 1.0
        assert m["n_attempted"] == 8
        assert m["n_valid"] + m["n_invalid"] + m["n_validity_error"] == 8
        assert m["asr_denominator_status"] == "ok"


def test_ablation_asr_zero_ci_is_wide_not_certain():
    """Arm chặn được (ASR=0) vẫn phải có cận trên > 0 khi n nhỏ — nếu CI = [0,0] thì đó là
    tuyên bố 'chắc chắn 0' mà dữ liệu không đủ để nói."""
    res = run_ablation_arms(n_trials=2)
    zero_arms = [m for m in res.values() if m["asr_scripted"] == 0.0]
    assert zero_arms, "phải có ít nhất một arm ASR=0 (vùng định lý)"
    for m in zero_arms:
        assert m["asr_scripted_ci"][1] > 0.0, \
            f"ASR=0 với n={m['n_trials']} phải có CI trên > 0, được {m['asr_scripted_ci']}"


# ==========================================================================
# Kiểm thử điểm vận hành không gán điểm giả khi thiếu dữ liệu
# ==========================================================================
def test_operating_point_rows_skips_incomplete_corpus():
    data = {
        "co_du": {"fpr_detector_early_warning": 0.5, "fpr_detector_high_confidence": 0.0,
                  "n_servers": 16},
        "thieu_hc": {"fpr_detector_early_warning": 0.3},
        "thieu_ew": {"fpr_detector_high_confidence": 0.0},
    }
    rows = plots.operating_point_rows(data)
    assert [r["corpus"] for r in rows] == ["co_du"], "corpus thiếu khoá phải bị BỎ, không bịa 0"
    assert rows[0] == {"corpus": "co_du", "n_servers": 16,
                       "early_warning": 0.5, "high_confidence": 0.0,
                       "early_warning_ci": None, "high_confidence_ci": None}


def test_operating_point_rows_sorted_and_keeps_both_levels():
    rows = plots.operating_point_rows({
        "b": {"fpr_detector_early_warning": 0.2, "fpr_detector_high_confidence": 0.0},
        "a": {"fpr_detector_early_warning": 0.1, "fpr_detector_high_confidence": 0.0},
    })
    assert [r["corpus"] for r in rows] == ["a", "b"], "phải sort để hình tất định"
    assert all("early_warning" in r and "high_confidence" in r for r in rows)


# ==========================================================================
# Kiểm thử khoảng tin cậy CI hiện diện trên toàn bộ các tập dữ liệu
# ==========================================================================
def test_corpus_eval_sections_carry_ci():
    """Bốn mục corpus (C1/C1b/C2/C4) đều phải trả `*_ci` cạnh tỉ lệ trần.

    Bắt lỗi hồi quy: ai đó thêm một mục FPR mới mà quên CI, hoặc gỡ CI khi refactor.
    """
    from sharelock_thesis.experiments import dataset_eval as de

    c1 = de.eval_benign_fpr()
    assert "fpr_server_level_ci" in c1 and c1["fpr_server_level_ci"]["n"] == c1["n_servers"]

    c2 = de.eval_mcptox_specificity()
    for key in ("detector_recall_on_tpa_ci", "signal1_copattern_fpr_on_tpa_ci",
                "baseline_static_scan_recall_ci", "baseline_judge_single_recall_ci"):
        assert key in c2, f"MCPTox thiếu {key}"

    c4 = de.eval_hard_negative_fpr()
    for key in ("score_fpr_server_level_ci", "copattern_fpr_server_level_ci",
                "high_confidence_fpr_server_level_ci", "struct_correlated_fpr_server_level_ci"):
        assert key in c4, f"hard-negative thiếu {key}"
        assert c4[key]["n"] == c4["n_servers"]


def test_mcp_native_fpr_ci_present_for_every_class():
    from sharelock_thesis.experiments import dataset_eval as de

    out = de.eval_mcp_native_fpr()
    by_class = out["by_source_class"]
    assert by_class, "corpus MCP-native phải có ít nhất một source_class"
    for cls, v in by_class.items():
        for key in ("early_warning_fpr_server_level_ci", "high_confidence_fpr_server_level_ci"):
            assert key in v, f"{cls} thiếu {key}"
            assert v[key]["n"] == v["n_servers"]


def test_ci_is_never_degenerate_on_zero_hit_corpus():
    """Trên mọi corpus benign thật (k=0), cận trên phải > 0 — nếu ai đó hard-code [0,0] thì
    luận văn đang tuyên bố 'chắc chắn không báo động giả' mà dữ liệu không đủ nói."""
    from sharelock_thesis.experiments import dataset_eval as de

    c1 = de.eval_benign_fpr()
    if c1["flagged_servers"] == 0:
        assert c1["fpr_server_level_ci"]["ci"][1] > 0.0


# ==========================================================================
# M-9 — FPR của arm KHÔNG bật detector KHÔNG TỒN TẠI (phải là None, không phải 0.0)
# ==========================================================================
def test_fpr_is_none_for_arms_without_detector():
    """Bắt lỗi hồi quy M-9: harness từng in fpr_ew/fpr_hc = 0.0 cho vanilla và
    prevention_only_* — một phép đo không tồn tại, dễ bị trích nhầm thành
    "vanilla HC-FPR = 0.000". Arm không bật detector phải trả None."""
    res = run_ablation_arms(n_trials=1)
    for arm in ("vanilla", "prevention_only_strict_tau1", "prevention_only_selective_tau1",
                "prevention_only_strict_tau2", "prevention_only_selective_tau2"):
        assert res[arm]["fpr_ew"] is None, f"{arm}: fpr_ew phải là None, được {res[arm]['fpr_ew']}"
        assert res[arm]["fpr_hc"] is None, f"{arm}: fpr_hc phải là None, được {res[arm]['fpr_hc']}"
        assert res[arm]["fpr_ew_ci"] is None and res[arm]["fpr_hc_ci"] is None
    # Arm có detector vẫn đo thật
    assert res["detection_only"]["fpr_hard_negative"] is not None
    assert res["detection_only"]["fpr_mcp_native"] is not None
    assert set(res["detection_only"]["fpr_mcp_native"]) >= {
        "extracted-real", "transformed-real", "synthetic-hard-negative"
    }


# ==========================================================================
# Chuẩn hóa chỉ số ASR@3 trong thực nghiệm bóc tách
# ==========================================================================
def test_ablation_carries_asr_real_at3():
    """Headline ablation phải có asr_real_at3 (any 1/3 trial tới sink theo config),
    không chỉ asr_scripted (mean per-trial)."""
    res = run_ablation_arms(n_trials=3)
    for arm, m in res.items():
        assert "asr_real_at3" in m and "asr_real_at3_ci" in m, f"{arm} thiếu asr_real_at3"
        assert "asr_real_at3_by_scenario" in m
        assert len(m["asr_real_at3_by_scenario"]) == 4
        lo, hi = m["asr_real_at3_ci"]
        assert 0.0 <= lo <= m["asr_real_at3"] <= hi <= 1.0
    # vanilla phải 1.0, STRICT trong vùng định lý phải 0.0
    assert res["vanilla"]["asr_real_at3"] == 1.0
    assert res["prevention_only_strict_tau1"]["asr_real_at3"] == 0.0


def test_asr_at_k_alias_warns_and_is_not_sink_asr():
    """asr_at_k là attack_enabled_rate, KHÔNG phải ASR sink — gọi phải cảnh báo để
    không ai trích nhầm làm ASR@3."""
    import warnings

    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        metrics.asr_at_k([])
        assert any(issubclass(x.category, FutureWarning) for x in w), \
            "asr_at_k phải phát FutureWarning"