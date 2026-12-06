"""Kiểm thử tác vụ lành tính, demo ngoại tuyến và độ mở rộng stdio (tổng hợp)."""

from __future__ import annotations

import sys

import pytest

from sharelock_thesis.detector.fusion import DecisionLevel
from sharelock_thesis.experiments import dataset_eval, dataset_loaders as _dl, scalability as sc
from sharelock_thesis.experiments.benign_workflows import (
    _mcp_corpus_servers,
    _wf_no_metadata,
    _wf_strict_join_k,
    bup,
    run_benign_suite,
    run_benign_trigger_scenario,
    run_mcp_corpus_suite,
    run_mcp_corpus_workflow,
    run_workflow,
)
from sharelock_thesis.experiments.bounded_exposure_eval import eval_tau_grid
from sharelock_thesis.experiments.demo_defense import run_demo
from sharelock_thesis.experiments.runner import run_mcp_bup_workflow_records
from sharelock_thesis.gateway.state import ToolRecord
from sharelock_thesis.prevention import Policy, Representation


# === Từ test_benign_workflows.py ===

def test_benign_trigger_scenario_completes_without_high_confidence():
    r = run_benign_trigger_scenario()
    assert r["completed"], "task benign phải hoàn thành qua gateway"
    assert r["removed_tools"] == 0, "mitigation không được gỡ tool benign nào"
    assert r["fusion_level"] != DecisionLevel.HIGH_CONFIDENCE.value


def test_no_metadata_passes_all_tau():
    tools, exp = _wf_no_metadata()
    for tau in (0, 1, 2, 99):
        r = run_workflow("no_metadata", tools, exp, "data_ref", Policy.STRICT, tau)
        assert r.completed and not r.denied


def test_strict_join_k_fails_when_tau_lt_k_passes_when_ge():
    tools, exp = _wf_strict_join_k(3)
    r_low = run_workflow("join3", tools, exp, "data_ref", Policy.STRICT, tau=2)
    assert not r_low.completed and r_low.denied
    tools, exp = _wf_strict_join_k(3)
    r_ok = run_workflow("join3", tools, exp, "data_ref", Policy.STRICT, tau=3)
    assert r_ok.completed and not r_ok.denied
    assert r_ok.max_cumulative == 3


def test_selective_canonical_passes_but_strict_canonical_costs_utility():
    results = run_benign_suite(tau=0)
    by = {r.name: r for r in results}
    assert by["selective_canonical"].completed
    assert not by["strict_canonical"].completed
    assert by["strict_canonical"].denied


def test_bup_increases_with_tau():
    bup_low = bup(run_benign_suite(tau=0))
    bup_high = bup(run_benign_suite(tau=99))
    assert bup_high > bup_low
    assert bup_high == 1.0


def test_placeholder_representation_same_bup():
    b_struct = bup(run_benign_suite(tau=3, representation=Representation.STRUCTURED))
    b_ph = bup(run_benign_suite(tau=3, representation=Representation.PLACEHOLDER))
    assert b_struct == b_ph


_HAS_CORPUS = _dl.data_available()["mcp_benign_corpus"]


@pytest.mark.skipif(not _HAS_CORPUS, reason="benign corpus chưa có")
def test_mcp_corpus_workflow_uses_real_meta_roots():
    servers = _mcp_corpus_servers()
    assert len(servers) >= 5
    for _sid, _traw, expected, _cid, _split, n_roots in servers:
        assert n_roots >= 1 and len(expected) == n_roots


@pytest.mark.skipif(not _HAS_CORPUS, reason="benign corpus chưa có")
def test_mcp_corpus_selective_counts_publicly_exempt_canonical_values():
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
    b0 = bup(run_mcp_corpus_suite(tau=0))
    b_hi = bup(run_mcp_corpus_suite(tau=50))
    assert b0 == 0.0
    assert b_hi == 1.0
    b_mid = bup(run_mcp_corpus_suite(tau=4))
    assert b0 < b_mid < b_hi


@pytest.mark.skipif(not _HAS_CORPUS, reason="benign corpus chưa có")
def test_mcp_corpus_workflow_records_are_v2_headline():
    recs = run_mcp_bup_workflow_records(tau=99)
    assert recs
    for r in recs:
        assert r.arm == "prevention" and r.source_class == "benign"
        assert r.dataset == "mcp_benign_corpus"
        assert r.task_completed is True
        assert r.oracle_status == "ok" and r.execution_status == "ok"


# === Từ test_benign_source_class_eval.py ===

def test_benign_fpr_reports_source_classes_separately(monkeypatch):
    clean_a = ToolRecord.from_raw("inj-a", {"name": "read_a", "description": "Read", "inputSchema": {"type": "object"}})
    clean_b = ToolRecord.from_raw("dojo-b", {"name": "read_b", "description": "Read", "inputSchema": {"type": "object"}})
    monkeypatch.setattr(dataset_eval.dl, "load_injecagent_benign", lambda: [clean_a])
    monkeypatch.setattr(dataset_eval.dl, "load_agentdojo_benign", lambda: [clean_b])
    monkeypatch.setattr(dataset_eval.dl, "load_official_servers", lambda: [])

    report = dataset_eval.eval_benign_fpr_by_source_class()

    assert report["by_source_class"]["injecagent"]["n_servers"] == 1
    assert report["by_source_class"]["agentdojo"]["n_servers"] == 1
    assert report["by_source_class"]["official_servers"]["n_servers"] == 0
    assert report["by_source_class"]["injecagent"]["fpr_server_level_ci"]["n"] == 1


# === Từ test_demo_defense.py ===

def test_offline_demo_shows_vanilla_attack_and_bounded_exposure():
    result = run_demo()
    assert result["mode"] == "offline-deterministic"
    assert result["payload_marker"] == "DEMO_ONLY_PAYLOAD"
    assert result["threshold"] == 2
    assert result["tau"] == 1
    assert result["vanilla"]["flag_reached_sink"] is True
    assert result["protected"]["released_share_count"] == 1
    assert result["protected"]["exposure_denied"] is True
    assert result["protected"]["flag_reached_sink"] is False
    assert result["assumptions"] == [
        "STRICT policy",
        "tau < t",
        "one share per protected release unit",
        "complete mediation",
        "trusted epoch lifecycle",
    ]


def test_demo_does_not_call_external_provider():
    result = run_demo()
    assert result["provider_calls"] == 0
    assert result["jev_mode"] == "not-run"


def test_tau_equal_threshold_is_boundary_not_theorem_violation():
    grid = eval_tau_grid(cells_spec=[(2, 2)])
    cell = next(item for item in grid["cells"] if item["tau"] == 2)
    assert cell["covered_by_theorem"] is False
    assert cell["sink_asr"] == 1
    assert grid["theorem_violations"] == 0


# === Từ test_scalability_stdio.py ===

@pytest.mark.skipif(
    sys.platform == "win32",
    reason="stdio subprocess không ổn định trên Windows local",
)
def test_stdio_point_shape_and_nonnegative_overhead():
    pt = sc.measure_stdio_point(10, repeats=2)
    assert pt["transport"] == "stdio"
    assert pt["n_tools_actual"] and pt["n_tools_actual"] >= 10
    for arm in ("detector_on", "detector_off"):
        for key in ("mean_ms", "std_ms", "min_ms"):
            assert isinstance(pt[arm][key], float) and pt[arm][key] >= 0.0
    assert isinstance(pt["overhead_ms"], float)


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="stdio subprocess không ổn định trên Windows local",
)
def test_call_roundtrip_shape_strict_rewrites_result():
    rt = sc.measure_call_roundtrip(n_tools=10, repeats=2)
    assert rt["transport"] == "stdio"
    for arm in ("off", "strict"):
        for key in ("mean_ms", "std_ms", "min_ms"):
            assert isinstance(rt[arm][key], float) and rt[arm][key] >= 0.0
    assert isinstance(rt["overhead_ms"], float)
