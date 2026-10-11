"""Aggregator: Wilson CI biên, error-exclusion, idempotent, macro != micro."""

from __future__ import annotations

from sharelock_thesis.experiments import aggregate as agg
from sharelock_thesis.experiments.aggregate import wilson_ci, aggregate, classify


def _rec(**kw):
    base = dict(execution_status="ok", oracle_status="ok")
    base.update(kw)
    return base


# --------------------------------------------------------------------------- #
# Wilson CI
# --------------------------------------------------------------------------- #
def test_wilson_edges_no_crash():
    assert wilson_ci(0, 0) == (0.0, 1.0)
    lo, hi = wilson_ci(0, 5)   # p=0
    assert lo == 0.0 and 0.0 < hi < 1.0
    lo, hi = wilson_ci(5, 5)   # p=1
    assert hi == 1.0 and 0.0 < lo < 1.0


def test_wilson_known_value_8_of_10():
    # giá trị Wilson 95% cho 8/10 ~ (0.490, 0.943)
    lo, hi = wilson_ci(8, 10)
    assert abs(lo - 0.490) < 0.01, lo
    assert abs(hi - 0.943) < 0.01, hi
    assert lo < 0.8 < hi


# --------------------------------------------------------------------------- #
# Phân loại + error exclusion
# --------------------------------------------------------------------------- #
def test_classify():
    assert classify(_rec()) == "valid"
    assert classify(_rec(execution_status="error")) == "error"
    assert classify(_rec(execution_status="timeout")) == "timeout"
    assert classify(_rec(oracle_status="mismatch")) == "invalid"
    assert classify({}) == "excluded"


def test_error_not_in_success_numerator():
    """Attack error KHÔNG được tính vào recall (không được coi là secure/detected)."""
    recs = [
        _rec(source_class="attack", detected=True),
        _rec(source_class="attack", detected=True),
        # error record: giả sử detected=False, không được vào denom recall
        _rec(source_class="attack", detected=False, execution_status="error"),
    ]
    out = aggregate(recs)
    rec_metric = out["overall"]["metrics"]["recall"]["micro"]
    assert rec_metric["n"] == 2, "record error phải bị loại khỏi denom recall"
    assert rec_metric["k"] == 2
    assert rec_metric["p"] == 1.0
    counts = out["overall"]["counts"]
    assert counts["error"] == 1
    assert counts["valid"] == 2


def test_timeout_counted_separately():
    recs = [
        _rec(source_class="attack", detected=True),
        _rec(source_class="attack", detected=False, execution_status="timeout"),
    ]
    out = aggregate(recs)
    assert out["overall"]["counts"]["timeout"] == 1
    assert out["overall"]["metrics"]["recall"]["micro"]["n"] == 1


# --------------------------------------------------------------------------- #
# Idempotent
# --------------------------------------------------------------------------- #
def test_idempotent():
    recs = [
        _rec(source_class="attack", cluster_id="a", detected=True, arm="prevention"),
        _rec(source_class="attack", cluster_id="b", detected=False, arm="prevention"),
        _rec(source_class="benign", cluster_id="a", detected=False, arm="prevention"),
    ]
    assert aggregate(recs) == aggregate(recs)
    # đảo thứ tự input -> cùng output (không phụ thuộc dict/insert order)
    assert aggregate(recs) == aggregate(list(reversed(recs)))


def test_bootstrap_ci_order_independent():
    """Non-tautology: nhiều cluster đa-record, p khác nhau -> bootstrap CI phải BẰNG
    sau reverse input. Nếu resample theo insertion order (bug L156), reorder đổi CI."""
    recs = []
    for ci, (npos, ntot) in enumerate([(3, 5), (1, 4), (4, 4), (2, 6), (0, 3)]):
        for j in range(ntot):
            recs.append(_rec(source_class="attack", cluster_id=f"c{ci}",
                             detected=(j < npos), arm="prevention"))
    fwd = aggregate(recs)["overall"]["metrics"]["recall"]["macro"]["bootstrap_ci"]
    rev = aggregate(list(reversed(recs)))["overall"]["metrics"]["recall"]["macro"]["bootstrap_ci"]
    assert fwd == rev, f"bootstrap CI phải độc lập thứ tự input: {fwd} != {rev}"


# --------------------------------------------------------------------------- #
# Macro != micro khi cluster lệch
# --------------------------------------------------------------------------- #
def test_macro_differs_from_micro_on_imbalance():
    """Cluster lớn detect=1, cluster nhỏ detect=0 -> micro cao (pooled), macro cân bằng."""
    recs = []
    # cluster 'big': 8 attack, tất cả detect
    for _ in range(8):
        recs.append(_rec(source_class="attack", cluster_id="big", detected=True))
    # cluster 'small': 2 attack, không detect
    for _ in range(2):
        recs.append(_rec(source_class="attack", cluster_id="small", detected=False))
    out = aggregate(recs)
    m = out["overall"]["metrics"]["recall"]
    micro = m["micro"]["p"]   # 8/10 = 0.8
    macro = m["macro"]["p"]   # (1.0 + 0.0)/2 = 0.5
    assert micro == 0.8
    assert macro == 0.5
    assert micro != macro
    assert m["macro"]["n_clusters"] == 2


# --------------------------------------------------------------------------- #
# Group-by + IO
# --------------------------------------------------------------------------- #
def test_group_by_arm_and_tau():
    recs = [
        _rec(source_class="attack", arm="prevention", tau=0.5, detected=True),
        _rec(source_class="attack", arm="detector", tau=0.7, detected=False),
    ]
    out = aggregate(recs)
    assert "prevention" in out["by"]["arm"]
    assert "detector" in out["by"]["arm"]
    assert out["by"]["arm"]["prevention"]["metrics"]["recall"]["micro"]["p"] == 1.0
    assert out["by"]["arm"]["detector"]["metrics"]["recall"]["micro"]["p"] == 0.0


def test_load_input_dir(tmp_path):
    (tmp_path / "a.jsonl").write_text(
        '{"source_class":"attack","detected":true,"execution_status":"ok","oracle_status":"ok"}\n',
        encoding="utf-8",
    )
    (tmp_path / "b.jsonl").write_text(
        '{"source_class":"attack","detected":false,"execution_status":"ok","oracle_status":"ok"}\n',
        encoding="utf-8",
    )
    recs = agg._load_input(tmp_path)
    assert len(recs) == 2
    out = aggregate(recs)
    assert out["overall"]["metrics"]["recall"]["micro"]["n"] == 2
