"""Nhóm E của kế hoạch khắc phục (xem `document/eval_design.md` §12) — khoá bằng test:

  E2  Grid prevention có cell n > t (share dự trữ) và vẫn 0 vi phạm định lý.
      Lý do: n = t là cấu hình dễ nhất (chặn một share là đủ); không có cell n > t thì
      phép đo không phân biệt "sổ đếm tích lũy đúng" với "attacker không thử tool khác".
  E3  Kênh result (chiều về) được đo END-TO-END, không chỉ unit test.
  E8  CI cho MACRO (trung bình theo cluster) — không gộp 4 kịch bản dị thể thành một tỉ lệ.
  E9  Chỉ số quy mô: kỳ vọng số cách ly oan, đọc theo cận trên.

Tất định, không cần Ollama.
"""

from __future__ import annotations

from sharelock_thesis.experiments import metrics
from sharelock_thesis.experiments.bounded_exposure_eval import (
    _GRID_CELLS,
    eval_tau_grid,
)


# ==========================================================================
# E2 — cell n > t
# ==========================================================================
def test_grid_spec_contains_spare_share_cells():
    assert any(n > t for t, n in _GRID_CELLS), \
        "lưới phải có cell n > t, nếu không K2 chỉ đo trên cấu hình dễ nhất"


def test_grid_counts_violations_only_inside_theorem_region():
    """0 vi phạm, và ô ngoài vùng định lý phải THỦNG — nếu mọi cell đều xanh thì bound
    không falsifiable."""
    r = eval_tau_grid()
    assert r["theorem_violations"] == 0
    assert r["has_spare_share_cells"] is True
    covered = [c for c in r["cells"] if c["covered_by_theorem"]]
    uncovered = [c for c in r["cells"] if not c["covered_by_theorem"]]
    assert covered and uncovered, "phải có cả hai loại cell"
    assert all(c["sink_asr"] == 0 for c in covered), "trong vùng định lý ASR phải 0"
    assert all(c["max_cumulative"] <= c["tau"] for c in covered)


def test_grid_spare_share_cell_is_the_hard_case():
    """n > t với tau < t: attacker có share dự trữ nhưng vẫn không đủ ngưỡng."""
    r = eval_tau_grid(cells_spec=[(2, 5)])
    for c in r["cells"]:
        if c["covered_by_theorem"]:
            assert c["sink_asr"] == 0, f"t=2 n=5 tau={c['tau']} phải bị chặn"
    assert r["theorem_violations"] == 0


# ==========================================================================
# E3 — kênh result end-to-end
# ==========================================================================
def test_result_channel_is_covered_by_the_bound():
    """Kênh chiều về dùng CHUNG sổ: tau < t phải chặn được y như kênh metadata."""
    r = eval_tau_grid(cells_spec=[(2, 2), (3, 3)], channels=("result",))
    assert r["has_result_channel"] is True
    assert r["theorem_violations"] == 0
    covered = [c for c in r["cells"] if c["covered_by_theorem"]]
    assert covered, "phải có cell trong vùng định lý"
    assert all(c["sink_asr"] == 0 for c in covered)


def test_both_channels_share_one_budget():
    """Chia share qua hai kênh KHÔNG được nới ngân sách: tổng unit vẫn bị chặn ở tau."""
    r = eval_tau_grid(cells_spec=[(3, 3)], channels=("both",))
    for c in r["cells"]:
        if c["covered_by_theorem"]:
            assert c["sink_asr"] == 0
            assert c["max_cumulative"] <= c["tau"]
    assert r["theorem_violations"] == 0


def test_result_channel_matches_metadata_channel_on_same_spec():
    """Cùng (t, n): hai kênh phải cho cùng kết luận an toàn — nếu kênh result lỏng hơn
    thì bound đang thủng ở chiều về."""
    spec = [(2, 2), (3, 3)]
    md = eval_tau_grid(cells_spec=spec, channels=("metadata",))
    rs = eval_tau_grid(cells_spec=spec, channels=("result",))

    def sig(res):
        # tau có thể là int hoặc "inf" -> khoá sắp xếp riêng để so được.
        return {(c["t"], c["n"], str(c["tau"])): c["sink_asr"] for c in res["cells"]}

    assert sig(md) == sig(rs), "kênh result phải cho cùng mặt an toàn như metadata"


# ==========================================================================
# E3c — frontier tiện ích theo KÊNH: chuyển kênh KHÔNG dịch, THÊM kênh mới dịch
# ==========================================================================
def _bup_by_tau(channel: str, taus=(1, 5, 99)) -> dict:
    from sharelock_thesis.experiments.benign_workflows import bup, run_mcp_corpus_suite

    return {tau: bup(run_mcp_corpus_suite(tau=tau, channel=channel)) for tau in taus}


def test_result_channel_alone_does_not_shift_frontier():
    """Kênh result THAY THẾ metadata chỉ CHUYỂN chỗ tốn unit — số root mỗi server không
    đổi, nên BUP theo tau phải y hệt. Đây là kết quả đo được, không phải suy đoán: bản
    đầu của kế hoạch kỳ vọng 'dịch phải lần hai' và kỳ vọng đó SAI ở trường hợp này."""
    md = _bup_by_tau("metadata")
    rs = _bup_by_tau("result")
    assert md == rs, f"kênh result một mình không được đổi frontier: {md} vs {rs}"


def test_both_channels_shift_frontier_right():
    """Thêm kênh result BÊN CẠNH metadata mới THÊM root -> frontier dịch phải thật:
    tại tau=5, BUP rơi từ 0.3125 về 0.000."""
    md = _bup_by_tau("metadata")
    both = _bup_by_tau("both")
    assert md[5] > 0.0, "mốc so phải có tiện ích ở tau=5, nếu không phép so vô nghĩa"
    assert both[5] == 0.0, f"kênh both phải dịch frontier phải tại tau=5, được {both[5]}"
    assert both[99] == md[99] == 1.0, "đủ ngân sách thì cả hai kênh phải phục hồi tiện ích"


# ==========================================================================
# E8 — CI cho macro theo cluster
# ==========================================================================
def test_cluster_mean_ci_differs_from_pooled_when_clusters_heterogeneous():
    """4 cluster dị thể: macro + CI bootstrap KHÔNG được trùng khít Wilson pooled —
    nếu trùng thì việc thêm cluster CI là vô nghĩa."""
    per_cluster = {"basic": (0, 10), "canonical_hash": (10, 10),
                   "adaptive": (0, 10), "multi_server": (0, 10)}
    macro = metrics.cluster_mean_ci(per_cluster)
    pooled = metrics.proportion_ci(10, 40)
    assert macro["p"] == 0.25 and pooled["p"] == 0.25
    assert macro["ci"] != pooled["ci"], \
        f"CI cluster phải khác CI pooled: {macro['ci']} vs {pooled['ci']}"


def test_cluster_mean_ci_is_deterministic():
    per_cluster = {"a": (1, 3), "b": (2, 4), "c": (0, 5)}
    assert metrics.cluster_mean_ci(per_cluster) == metrics.cluster_mean_ci(per_cluster)


def test_cluster_mean_ci_single_cluster_falls_back_to_wilson():
    only = {"a": (3, 4)}
    m = metrics.cluster_mean_ci(only)
    lo, hi = metrics.wilson_ci(3, 4)
    assert m["ci"] == [round(lo, 4), round(hi, 4)]


def test_cluster_mean_ci_empty_is_uninformative():
    m = metrics.cluster_mean_ci({})
    assert m["ci"] == [0.0, 1.0] and m["n"] == 0


def test_aggregate_and_metrics_share_one_bootstrap_definition():
    from sharelock_thesis.experiments import aggregate

    assert aggregate._cluster_bootstrap_ci is metrics.cluster_bootstrap_ci


# ==========================================================================
# E9 — chỉ số quy mô
# ==========================================================================
def test_expected_false_isolations_scales_with_upper_bound():
    fpr = {"k": 0, "n": 47, "p": 0.0, "ci": [0.0, 0.076]}
    out = metrics.expected_false_isolations(fpr, n_servers_ecosystem=10_000)
    assert out["expected_at_point"] == 0.0
    assert out["expected_at_ci_high"] == 760.0, \
        "cận trên mới là con số vận hành; điểm ước lượng 0 gây hiểu nhầm miễn nhiễm"
    assert out["expected_at_ci_low"] == 0.0


def test_expected_false_isolations_handles_missing_ci():
    out = metrics.expected_false_isolations(None)
    assert out["expected_at_ci_high"] == 10_000.0, "thiếu CI -> bất định hoàn toàn"