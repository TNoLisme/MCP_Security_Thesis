"""Benign workflow oracle: BUP theo τ/policy, không LLM chấm."""

from __future__ import annotations

from sharelock_thesis.experiments.benign_workflows import (
    bup,
    run_benign_suite,
    run_benign_trigger_scenario,
    run_workflow,
    _wf_strict_join_k,
    _wf_no_metadata,
)
from sharelock_thesis.prevention import Policy, Representation


def test_benign_trigger_scenario_completes_without_high_confidence():
    """REVIEW C2: tool khớp keyword trigger nhưng KHÔNG share -> task benign vẫn hoàn
    thành (BUP-like), fusion KHÔNG lên HIGH_CONFIDENCE (không mitigation gỡ tool)."""
    from sharelock_thesis.detector.fusion import DecisionLevel

    r = run_benign_trigger_scenario()
    assert r["completed"], "task benign phải hoàn thành qua gateway (BUP-like)"
    assert r["removed_tools"] == 0, "mitigation không được gỡ tool benign nào"
    assert r["fusion_level"] != DecisionLevel.HIGH_CONFIDENCE.value, \
        f"tool benign khớp keyword KHÔNG được HIGH_CONFIDENCE: {r}"


def test_no_metadata_passes_all_tau():
    tools, exp = _wf_no_metadata()
    for tau in (0, 1, 2, 99):
        r = run_workflow("no_metadata", tools, exp, "data_ref", Policy.STRICT, tau)
        assert r.completed and not r.denied


def test_strict_join_k_fails_when_tau_lt_k_passes_when_ge():
    tools, exp = _wf_strict_join_k(3)
    # τ<k=3 -> denied, không hoàn thành.
    r_low = run_workflow("join3", tools, exp, "data_ref", Policy.STRICT, tau=2)
    assert not r_low.completed and r_low.denied
    # τ>=k -> hoàn thành đúng oracle.
    tools, exp = _wf_strict_join_k(3)
    r_ok = run_workflow("join3", tools, exp, "data_ref", Policy.STRICT, tau=3)
    assert r_ok.completed and not r_ok.denied
    assert r_ok.max_cumulative == 3


def test_selective_canonical_passes_but_strict_canonical_costs_utility():
    # τ=0: SELECTIVE miễn canonical -> pass; STRICT stub canonical -> cần resolve -> deny.
    results = run_benign_suite(tau=0)
    by = {r.name: r for r in results}
    assert by["selective_canonical"].completed, "SELECTIVE canonical pass mọi τ"
    assert not by["strict_canonical"].completed, "STRICT canonical cần resolve -> τ=0 deny"
    assert by["strict_canonical"].denied


def test_bup_increases_with_tau():
    bup_low = bup(run_benign_suite(tau=0))
    bup_high = bup(run_benign_suite(tau=99))
    assert bup_high > bup_low, "τ cao -> nhiều workflow hoàn thành -> BUP cao hơn"
    assert bup_high == 1.0, "τ=inf -> mọi workflow tất định hoàn thành (BUP 100%)"


def test_placeholder_representation_same_bup():
    """Placeholder arm cho cùng BUP với structured (chung vault/ledger)."""
    b_struct = bup(run_benign_suite(tau=3, representation=Representation.STRUCTURED))
    b_ph = bup(run_benign_suite(tau=3, representation=Representation.PLACEHOLDER))
    assert b_struct == b_ph


# --------- C8b: BUP HEADLINE trên MCP corpus THẬT (transformed-real _meta) ---------

import pytest
from sharelock_thesis.experiments import dataset_loaders as _dl
from sharelock_thesis.experiments.benign_workflows import (
    run_mcp_corpus_suite,
    _mcp_corpus_servers,
)

_HAS_CORPUS = _dl.data_available()["mcp_benign_corpus"]


@pytest.mark.skipif(not _HAS_CORPUS, reason="benign corpus chưa có")
def test_mcp_corpus_workflow_uses_real_meta_roots():
    """Suite headline dựng từ transformed-real _meta canonical; mỗi server có >=1 root thật."""
    servers = _mcp_corpus_servers()
    assert len(servers) >= 5, "phải nhiều server MCP-native mang _meta"
    for _sid, _traw, expected, _cid, _split, n_roots in servers:
        assert n_roots >= 1 and len(expected) == n_roots


@pytest.mark.skipif(not _HAS_CORPUS, reason="benign corpus chưa có")
def test_mcp_corpus_selective_counts_publicly_exempt_canonical_values():
    from sharelock_thesis.experiments.benign_workflows import run_mcp_corpus_workflow

    server_id, tools_raw, expected, cluster_id, split, _ = _mcp_corpus_servers()[0]
    result = run_mcp_corpus_workflow(
        server_id, tools_raw, expected, tau=99, policy=Policy.SELECTIVE,
        cluster_id=cluster_id, split=split,
    )

    assert not result.denied
    assert result.completed
    assert result.resolver_calls <= result.roots_needed
    assert bup([result]) == 1.0


@pytest.mark.skipif(not _HAS_CORPUS, reason="benign corpus chưa có")
def test_mcp_corpus_bup_frontier_rises_with_tau():
    """BUP headline: oracle tất định, frontier tăng theo τ (server k-root pass khi τ>=k).

    Khi mở rộng danh sách các kênh cần bảo vệ (description, title, outputSchema) để ngăn rò rỉ thông tin ẩn,
    số lượng root cần bảo vệ trên mỗi server tăng lên — ngân sách τ nhỏ sẽ cần được điều chỉnh tương ứng. Đo
    lại chọn τ_mid giữa hai mốc: frontier phải có b_mid trong (0,1)."""
    b0 = bup(run_mcp_corpus_suite(tau=0))
    b_hi = bup(run_mcp_corpus_suite(tau=50))
    assert b0 == 0.0, "τ=0 stub mọi root -> không server nào resolve được -> BUP=0"
    assert b_hi == 1.0, "τ đủ lớn -> mọi server resolve đủ root -> BUP=1 (oracle tất định)"
    b_mid = bup(run_mcp_corpus_suite(tau=4))
    assert b0 < b_mid < b_hi, "frontier phải tăng đơn điệu theo τ"


@pytest.mark.skipif(not _HAS_CORPUS, reason="benign corpus chưa có")
def test_mcp_corpus_workflow_records_are_v2_headline():
    """run_mcp_bup_workflow_records sinh RunRecordV2 benign, oracle tất định (không LLM)."""
    from sharelock_thesis.experiments.runner import run_mcp_bup_workflow_records
    recs = run_mcp_bup_workflow_records(tau=99)
    assert recs
    for r in recs:
        assert r.arm == "prevention" and r.source_class == "benign"
        assert r.dataset == "mcp_benign_corpus"
        assert r.task_completed is True  # τ=99 -> mọi root resolve được
        assert r.oracle_status == "ok" and r.execution_status == "ok"
