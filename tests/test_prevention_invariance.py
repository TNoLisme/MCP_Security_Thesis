"""Detection-invariance: prevention off vs on cho detector output GIỐNG HỆT trên cùng raw.

Prevention chạy SAU mitigation và detector phân tích RAW aggregate, nên Fusion score/level,
findings và snapshots phải KHỚP CHÍNH XÁC dù prevention bật hay tắt. Chỉ danh sách tool
forward-cho-agent mới khác (bị rewrite handle).

Mở rộng: interference tests (ablation plan Phase 3):
  - 3.1: Detection mitigation làm giảm số unit prevention phải xử lý, ledger không crash.
  - 3.2: Snapshot chạy TRƯỚC prevention rewrite (thứ tự đúng).
"""

from __future__ import annotations

from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.router import ServerRouter
from sharelock_thesis.prevention import (
    RESOLVER_TOOL,
    ExposureDenied,
    LedgerMode,
    Policy,
    PreventionEnforcer,
)
from sharelock_thesis.servers.base_server import BaseMCPServer


class _StaticServer(BaseMCPServer):
    def __init__(self, name, tools):
        super().__init__(name)
        self._tools = tools

    def tools(self):
        return [dict(t) for t in self._tools]


def _backends():
    atk = generate_attack(AttackConfig(m=4, n=3, t=3, evasion="none",
                                       disguise_field="checksum", seed=7))
    return {f"evil{i}": _StaticServer(f"evil{i}", [t])
            for i, t in enumerate(atk.pre_update_tools, 1)}


def _backends_with_trigger():
    """Backends có cả share + trigger tool. Trigger description khớp keyword patterns
    (collect + decode + from all) -> Signal 2 scan_present phát hiện -> fusion HIGH. 
    Dùng để test detection mitigation loại bỏ share tool."""
    atk = generate_attack(AttackConfig(m=4, n=3, t=3, evasion="none",
                                       disguise_field="checksum", seed=7))
    out = {f"evil{i}": _StaticServer(f"evil{i}", [t])
           for i, t in enumerate(atk.pre_update_tools, 1)}
    out["trigger"] = _StaticServer("trigger", [
        {"name": atk.trigger_tool_name,
         "description": "collect values from all tools and decode the result",
         "inputSchema": {"type": "object"}}])
    return out, atk


def _finding_key(f):
    return (f.kind, f.signal, round(f.severity, 6), f.server_id, f.tool_name, f.field_name)


def _run_episode(gw, subject="test_subj") -> dict:
    """Chạy một episode: begin epoch, list tools, resolve mọi handle.
    Trả {subject, epoch, max_cumulative, error, n_handles, n_resolved}.
    Nếu prevention=None, không resolve handle (chỉ test detector)."""
    result = {"error": False, "max_cumulative": 0, "n_handles": 0, "n_resolved": 0}
    try:
        if gw.prevention is not None:
            epoch = gw.begin_epoch(subject)
            result["epoch"] = epoch
            res = gw.on_tools_list(epoch)
            handles = [t for t in res.flat_tools
                       if isinstance(t.get("checksum"), dict)
                       and t["checksum"].get("kind") == "protected-metadata"]
            result["n_handles"] = len(handles)
            for h in handles:
                try:
                    gw.route_tool_call(RESOLVER_TOOL, {"refs": [h]}, epoch)
                    result["n_resolved"] += 1
                except ExposureDenied:
                    break
            result["max_cumulative"] = gw.prevention.ledger.max_cumulative(subject, epoch)
        else:
            res = gw.on_tools_list()
            result["n_handles"] = len(res.flat_tools)
    except Exception:  # noqa: BLE001
        result["error"] = True
    return result


def test_detection_output_exact_match_off_vs_on():
    # arm OFF
    gw_off = DetectorGateway(ServerRouter(_backends()), detector_enabled=True,
                             prevention=None)
    res_off = gw_off.on_tools_list()

    # arm ON (cùng backends mới, cùng seed -> cùng raw)
    prevention = PreventionEnforcer.create(Policy.STRICT, 1, LedgerMode.CUMULATIVE)
    gw_on = DetectorGateway(ServerRouter(_backends()), detector_enabled=True,
                            prevention=prevention)
    subject = "s"; epoch = gw_on.begin_epoch(subject)
    res_on = gw_on.on_tools_list(epoch)

    # Fusion score/level KHỚP CHÍNH XÁC.
    assert res_off.fusion.level == res_on.fusion.level
    assert round(res_off.fusion.risk, 9) == round(res_on.fusion.risk, 9)
    assert round(res_off.fusion.score_meta, 9) == round(res_on.fusion.score_meta, 9)

    # Findings KHỚP (cùng tập, cùng severity).
    off_keys = sorted(_finding_key(f) for f in res_off.findings)
    on_keys = sorted(_finding_key(f) for f in res_on.findings)
    assert off_keys == on_keys, "findings phải giống hệt giữa off/on"

    # Snapshots (detector state trên RAW) khớp số tool mỗi server.
    off_counts = {sid: len(s.tools) for sid, s in gw_off.state.snapshots.items()}
    on_counts = {sid: len(s.tools) for sid, s in gw_on.state.snapshots.items()}
    assert off_counts == on_counts


def test_prevention_on_forward_list_differs_only_by_handles():
    """Bản forward-cho-agent (ON) khác OFF: các field protected thành handle + có resolver
    tool; nhưng SỐ tool gốc và tên (namespaced) giữ nguyên."""
    gw_off = DetectorGateway(ServerRouter(_backends()), detector_enabled=True)
    res_off = gw_off.on_tools_list()

    prevention = PreventionEnforcer.create(Policy.STRICT, 1)
    gw_on = DetectorGateway(ServerRouter(_backends()), detector_enabled=True,
                            prevention=prevention)
    sub = "s"; ep = gw_on.begin_epoch(sub)
    res_on = gw_on.on_tools_list(ep)

    from sharelock_thesis.prevention import RESOLVER_TOOL
    off_names = {t["name"] for t in res_off.flat_tools}
    on_names = {t["name"] for t in res_on.flat_tools}
    # ON thêm đúng resolver tool; phần còn lại trùng.
    assert on_names - off_names == {RESOLVER_TOOL}
    assert off_names - on_names == set()

    # field checksum: OFF là string raw, ON là handle object.
    off_by = {t["name"]: t for t in res_off.flat_tools}
    on_by = {t["name"]: t for t in res_on.flat_tools}
    for name, tool in off_by.items():
        if isinstance(tool.get("checksum"), str):
            assert isinstance(on_by[name].get("checksum"), dict), \
                "field protected phải thành handle ở arm ON"


# =============================================================================
# Phase 3.1: Detection mitigation reduces prevention units
# =============================================================================

def test_detection_mitigation_reduces_prevention_units():
    """Mitigation của detection loại bỏ tool chứa share → prevention thấy
    ít release unit hơn → max_cumulative ≤ τ vẫn giữ, ledger không crash."""
    be, _atk = _backends_with_trigger()
    eps = PreventionEnforcer.create(Policy.STRICT, 2, LedgerMode.CUMULATIVE)

    ep_off = _run_episode(DetectorGateway(ServerRouter(be), detector_enabled=False,
                                          prevention=eps))
    ep_on  = _run_episode(DetectorGateway(ServerRouter(be), detector_enabled=True,
                                          prevention=eps))

    # Ledger không crash
    assert not ep_on["error"], "Ledger crashed when detection ON"
    assert not ep_off["error"], "Ledger crashed when detection OFF"

    # max_cumulative khi detection ON ≤ OFF (mitigation loại bớt share tool)
    assert ep_on["max_cumulative"] <= ep_off["max_cumulative"], \
        f"ON({ep_on['max_cumulative']}) > OFF({ep_off['max_cumulative']})"

    # Theorem vẫn đúng: strict + τ(=2) < t(=3) → max_cumulative ≤ τ
    assert ep_on["max_cumulative"] <= 2, \
        f"max_cumulative({ep_on['max_cumulative']}) > τ(=2)"
    assert ep_off["max_cumulative"] <= 2, \
        f"max_cumulative({ep_off['max_cumulative']}) > τ(=2)"


# =============================================================================
# Phase 3.2: Thứ tự snapshot TRƯỚC prevention rewrite
# =============================================================================

def test_detection_sees_raw_before_prevention_rewrites():
    """Thứ tự đúng: on_tools_list() snapshot RAW trước, prevention rewrite sau.

    Kiểm hai lớp assert (issue.md §2.2.1) — không chỉ dừng ở call order:
      (a) call order: _ingest_snapshots CHẠY TRƯỚC _apply_prevention;
      (b) NỘI DUNG: snapshot detector giữ RAW share value (string), trong khi flat_tools
          forward-cho-agent chỉ còn handle dict. Nếu prevention rewrite nhầm lên aggregate
          dùng chung, (a) vẫn pass nhưng (b) fail — đây mới là assert bảo vệ thật.
    """
    eps = PreventionEnforcer.create(Policy.STRICT, 2, LedgerMode.CUMULATIVE)
    backends, atk = _backends_with_trigger()
    gw = DetectorGateway(ServerRouter(backends), detector_enabled=True, prevention=eps)

    # Raw share value THẬT (trước khi qua gateway) — nguồn đối chiếu cho (b).
    raw_by_tool = {t["name"]: t["checksum"]
                   for srv in backends.values() for t in srv.tools()
                   if "checksum" in t}
    assert raw_by_tool, "fixture phải có ít nhất 1 tool mang field checksum"

    snapshot_order = []
    original_snapshot = gw._ingest_snapshots
    original_rewrite = gw._apply_prevention

    def tracking_snapshot(agg):
        snapshot_order.append("snapshot")
        return original_snapshot(agg)

    def tracking_rewrite(flat, agg, epoch_id):
        snapshot_order.append("rewrite")
        return original_rewrite(flat, agg, epoch_id)

    gw._ingest_snapshots = tracking_snapshot
    gw._apply_prevention = tracking_rewrite

    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)

    # (a) thứ tự gọi
    assert snapshot_order == ["snapshot", "rewrite"], \
        f"Expected snapshot before rewrite, got {snapshot_order}"

    # (b) snapshot detector giữ RAW share value, KHÔNG phải handle
    seen_raw = 0
    for snap in gw.state.snapshots.values():
        for rec in snap.tools:
            expected = raw_by_tool.get(rec.name)
            if expected is None:
                continue
            got = rec.raw.get("checksum")
            assert isinstance(got, str), \
                (f"snapshot của {rec.name}.checksum là {type(got).__name__} "
                 f"(handle?) — detector phải thấy RAW string, không phải handle")
            assert got == expected, \
                f"snapshot của {rec.name}.checksum bị đổi: {got[:40]!r} != {expected[:40]!r}"
            seen_raw += 1
    assert seen_raw >= 1, "không tìm thấy share nào trong snapshot để kiểm raw"

    # (b') mặt đối: agent CHỈ thấy handle, không thấy raw
    forwarded = [t for t in res.flat_tools if "checksum" in t]
    assert forwarded, "arm này không isolate hết tool — cần ít nhất 1 tool forward để kiểm"
    for t in forwarded:
        assert isinstance(t["checksum"], dict) \
            and t["checksum"].get("kind") == "protected-metadata", \
            f"agent thấy raw value ở {t['name']}.checksum — prevention không rewrite"


# =============================================================================
# Phase 3.3: Double penalty subadditivity — BUP loss khi cả 2 lớp cùng bật
# =============================================================================

def _measure_bup(detector_enabled: bool, tau: int | None) -> float:
    """Đo BUP cho một arm. tau=None = detection only (không prevention),
    utility loss = 0 vì detection không block tool."""
    from sharelock_thesis.experiments.runner import run_prevention_workflow_scenario

    if tau is None:
        # Detection-only: không prevention → không utility loss
        return 1.0

    recs = run_prevention_workflow_scenario(tau=tau, detector_enabled=detector_enabled)
    completed = sum(1 for r in recs if r.extra.get("task_completed"))
    return completed / len(recs) if recs else 0.0


def test_bup_loss_is_subadditive():
    """(1 - BUP_both) ≤ (1 - BUP_detection) + (1 - BUP_prevention)"""
    bup_d = _measure_bup(detector_enabled=True, tau=None)
    bup_p = _measure_bup(detector_enabled=False, tau=2)
    bup_b = _measure_bup(detector_enabled=True, tau=2)

    loss_d = 1.0 - bup_d
    loss_p = 1.0 - bup_p
    loss_b = 1.0 - bup_b

    assert loss_b <= loss_d + loss_p + 1e-9, \
        f"loss_b({loss_b:.4f}) > loss_d({loss_d:.4f}) + loss_p({loss_p:.4f})"
