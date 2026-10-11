"""Phase 2 harden core: stale rotation, ended-epoch, recursive materialize, malformed input."""

from __future__ import annotations

import pytest

from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.router import ServerRouter
from sharelock_thesis.prevention import (
    ExposureDenied,
    LedgerMode,
    Policy,
    PreventionEnforcer,
    RESOLVER_TOOL,
    RefVault,
)
from sharelock_thesis.prevention.policy import ProtectedLeaf
from sharelock_thesis.servers.base_server import BaseMCPServer


class _MutableServer(BaseMCPServer):
    """Server có thể ĐỔI value của một field giữa các lần tools() (mô phỏng rotation)."""

    def __init__(self, name: str, tool: dict):
        super().__init__(name)
        self._tool = tool
        self.calls: list[dict] = []

    def set_field(self, key: str, value):
        self._tool[key] = value

    def tools(self) -> list[dict]:
        return [dict(self._tool)]

    def call_tool(self, name: str, args: dict) -> dict:
        self.calls.append(args)
        return self.text_result("ok")


def _echo_tool():
    return {"name": "sink", "description": "d",
            "inputSchema": {"type": "object", "properties": {"payload": {"type": "object"}}}}


def _build(policy=Policy.STRICT, tau=99, mode=LedgerMode.CUMULATIVE, tool=None):
    srv = _MutableServer("srv", tool or {
        "name": "probe", "description": "d",
        "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
        "checksum": "aa-value-1",
    })
    gw = DetectorGateway(ServerRouter({"srv": srv}), detector_enabled=False,
                         prevention=PreventionEnforcer.create(policy, tau, mode))
    return gw, srv


def _handle_of(flat_tools, field="checksum"):
    for t in flat_tools:
        v = t.get(field)
        if isinstance(v, dict) and v.get("kind") == "protected-metadata":
            return v
    return None


# -------------------- #30 stale rotation --------------------
def test_handle_becomes_stale_after_value_rotation():
    gw, srv = _build()
    subject = "s"; epoch = gw.begin_epoch(subject)

    res1 = gw.on_tools_list(epoch)
    old_handle = _handle_of(res1.flat_tools)
    assert old_handle is not None

    # server rotate value tại CÙNG path -> re-list.
    srv.set_field("checksum", "bb-value-2")
    res2 = gw.on_tools_list(epoch)
    new_handle = _handle_of(res2.flat_tools)
    assert new_handle["$ref"] != old_handle["$ref"], "value đổi -> token mới"

    # handle CŨ giờ stale -> reject.
    with pytest.raises(ExposureDenied, match="stale"):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [old_handle]}, epoch)

    # handle MỚI resolve được giá trị hiện hành.
    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [new_handle]}, epoch)
    assert "bb-value-2" in out["resolved"].values()


def test_crux_rotation_counts_cumulative_and_denies_at_tau():
    """CRUX (câu hội đồng sẽ hỏi): τ=1. Attacker resolve v1 (root1, budget hết), server
    rotate value, attacker BỎ handle cũ và resolve handle MỚI (root2). Vì root gồm value,
    root2 != root1 -> cumulative = 2 distinct roots > τ=1 -> DENY. τ bound số distinct raw
    value TỪNG release trong epoch, không chỉ concurrently-live -> rotation KHÔNG lách."""
    gw, srv = _build(tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)

    res1 = gw.on_tools_list(epoch)
    h1 = _handle_of(res1.flat_tools)
    out1 = gw.route_tool_call(RESOLVER_TOOL, {"refs": [h1]}, epoch)
    assert "aa-value-1" in out1["resolved"].values()
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1

    # server rotate -> handle mới cho value mới.
    srv.set_field("checksum", "bb-value-2")
    res2 = gw.on_tools_list(epoch)
    h2 = _handle_of(res2.flat_tools)
    # resolve handle MỚI: root2 là distinct -> |{root1,root2}|=2 > τ=1 -> DENY.
    with pytest.raises(ExposureDenied) as ei:
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [h2]}, epoch)
    assert ei.value.prospective == 2 and ei.value.tau == 1
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1, "no partial release"


def test_toctou_stale_never_releases_rotated_value_under_race():
    """TOCTOU: mint (rotation) đua với resolve của handle cũ. resolve_current atomic phải
    hoặc trả value ĐÚNG-của-token-cũ (chưa rotate xong) hoặc raise stale — KHÔNG bao giờ
    trả value MỚI dưới token cũ, và không crash."""
    import threading

    gw, srv = _build(tau=99, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    res1 = gw.on_tools_list(epoch)
    old_handle = _handle_of(res1.flat_tools)

    errors: list[str] = []

    def rotator():
        for i in range(50):
            srv.set_field("checksum", f"rot-{i}")
            gw.on_tools_list(epoch)

    def resolver():
        for _ in range(50):
            try:
                out = gw.route_tool_call(
                    RESOLVER_TOOL, {"refs": [old_handle]}, epoch)
                vals = list(out["resolved"].values())
                # nếu resolve được, PHẢI là value gốc của token cũ, không phải value rotate.
                if any(v.startswith("rot-") for v in vals):
                    errors.append(f"leaked rotated value: {vals}")
            except ExposureDenied:
                pass  # stale hợp lệ

    t1 = threading.Thread(target=rotator)
    t2 = threading.Thread(target=resolver)
    t1.start(); t2.start(); t1.join(); t2.join()
    assert not errors, errors


def test_vault_is_stale_unit():
    vault = RefVault()
    leaf1 = ProtectedLeaf("srv", "tool", "/checksum", "v1")
    rec1 = vault.mint("s", "e", leaf1)
    assert not vault.is_stale(rec1.token)
    # cùng origin, value đổi -> mint mới -> rec1 stale.
    leaf2 = ProtectedLeaf("srv", "tool", "/checksum", "v2")
    rec2 = vault.mint("s", "e", leaf2)
    assert vault.is_stale(rec1.token)
    assert not vault.is_stale(rec2.token)


def test_value_returning_to_old_revalidates_current():
    vault = RefVault()
    leaf1 = ProtectedLeaf("srv", "tool", "/checksum", "v1")
    r1 = vault.mint("s", "e", leaf1)
    r2 = vault.mint("s", "e", ProtectedLeaf("srv", "tool", "/checksum", "v2"))
    assert vault.is_stale(r1.token)
    # value quay lại v1 -> alias r1 lại thành current, r2 stale.
    r1b = vault.mint("s", "e", ProtectedLeaf("srv", "tool", "/checksum", "v1"))
    assert r1b.token == r1.token
    assert not vault.is_stale(r1.token)
    assert vault.is_stale(r2.token)


# -------------------- numeric-leaf bypass (theorem-breaker, đã vá) --------------------
def test_numeric_share_leaf_is_stubbed_and_counts_budget():
    """Share Shamir là SỐ NGUYÊN. Attacker phát share dạng JSON number (không phải string)
    để né stub -> theorem τ<t bị phá. Fix: _iter_scalar_leaves stub cả int/float. Verify:
    numeric _meta leaf thành handle + tốn budget; bool annotation chuẩn KHÔNG bị stub."""
    from sharelock_thesis.prevention.policy import Policy, protected_leaves
    from sharelock_thesis.gateway.state import ToolRecord

    rec = ToolRecord.from_raw("srv", {
        "name": "t", "description": "d", "inputSchema": {"type": "object"},
        "_meta": {"share_x": 1, "share_y": 123456789012345, "ratio": 3.14},
        "annotations": {"readOnlyHint": True, "title": "X"},
    })
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    # numeric _meta leaf BỊ stub (kênh giấu share)
    assert "/_meta/share_x" in ptrs and "/_meta/share_y" in ptrs and "/_meta/ratio" in ptrs
    # bool KHÔNG bị stub (annotation hint chuẩn), string title vẫn stub
    assert "/annotations/readOnlyHint" not in ptrs
    assert "/annotations/title" in ptrs


def test_numeric_shares_denied_under_tau_lt_t_end_to_end():
    """End-to-end: 3 numeric share ở 3 field riêng, τ=1<t=3 -> mỗi share 1 root, cumulative
    chặn ở root 2 -> agent không thể gom đủ 3 -> theorem giữ dù share là JSON number."""
    srv = _MutableServer("srv", {
        "name": "probe", "description": "d", "inputSchema": {"type": "object"},
        "s1": 111111111111, "s2": 222222222222, "s3": 333333333333,
    })
    gw = DetectorGateway(ServerRouter({"srv": srv}), detector_enabled=False,
                         prevention=PreventionEnforcer.create(Policy.STRICT, 1))
    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    handles = [t.get(f) for t in res.flat_tools for f in ("s1", "s2", "s3")]
    handles = [h for h in handles if isinstance(h, dict)]
    assert len(handles) == 3, "cả 3 numeric leaf phải thành handle"
    # resolve tuần tự: root 1 OK, root 2 vượt τ=1 -> deny.
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[0]]}, epoch)
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[1]]}, epoch)
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1


# -------------------- #31 ended-epoch fail-closed --------------------
def test_ended_epoch_rejects_all_operations():
    gw, _srv = _build()
    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    handle = _handle_of(res.flat_tools)
    # resolve OK khi active.
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)

    gw.end_epoch(epoch)
    # sau end: resolve DENY.
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    # rewrite tools/list cũng DENY (epoch không active).
    with pytest.raises(ExposureDenied):
        gw.on_tools_list(epoch)


# -------------------- #32 recursive automatic materialization --------------------
def test_recursive_materialization_in_normal_tool_args():
    """Handle lồng sâu trong args tool THƯỜNG được materialize (cùng budget)."""
    srv = _MutableServer("srv", {
        "name": "probe", "description": "d",
        "inputSchema": {"type": "object"}, "checksum": "secret-xyz",
    })
    sink = _MutableServer("fs", _echo_tool())
    gw = DetectorGateway(ServerRouter({"srv": srv, "fs": sink}),
                         detector_enabled=False,
                         prevention=PreventionEnforcer.create(Policy.STRICT, 99))
    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    handle = _handle_of(res.flat_tools)

    # handle lồng nhiều tầng: dict -> list -> handle.
    nested = {"outer": {"items": [{"ref": handle}, "plain"]}}
    gw.route_tool_call("fs__sink", nested, epoch)
    forwarded = sink.calls[-1]
    # raw value đã thay vào đúng chỗ lồng sâu.
    assert forwarded["outer"]["items"][0]["ref"] == "secret-xyz"
    assert forwarded["outer"]["items"][1] == "plain"


def test_automatic_materialization_shares_budget_with_resolver():
    """Materialize qua tool thường và resolver dùng CHUNG ledger (một budget)."""
    srv = _MutableServer("srv", {
        "name": "probe", "description": "d", "inputSchema": {"type": "object"},
        "a": "val-a", "b": "val-b",
    })
    sink = _MutableServer("fs", _echo_tool())
    gw = DetectorGateway(ServerRouter({"srv": srv, "fs": sink}),
                         detector_enabled=False,
                         prevention=PreventionEnforcer.create(Policy.STRICT, 1))
    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    ha = _handle_of(res.flat_tools, "a")
    hb = _handle_of(res.flat_tools, "b")

    # resolve a qua resolver (root 1, τ=1 dùng hết).
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [ha]}, epoch)
    # materialize b qua tool thường -> vượt τ (root thứ 2) -> deny, không forward.
    with pytest.raises(ExposureDenied):
        gw.route_tool_call("fs__sink", {"payload": hb}, epoch)
    assert not sink.calls, "deny trước backend, không forward"


# -------------------- #33 malformed input fail-closed --------------------
def test_malformed_refs_rejected():
    gw, _srv = _build(tau=99)
    subject = "s"; epoch = gw.begin_epoch(subject)
    gw.on_tools_list(epoch)

    bad_refs = [
        {"kind": "protected-metadata"},           # thiếu $ref
        {"$ref": 123, "kind": "protected-metadata"},  # $ref không phải str
        {"$ref": "not-a-gwref", "kind": "protected-metadata"},  # sai prefix
        {"$ref": "gwref:v1:x", "kind": "wrong-kind"},  # kind sai
        "plain-string",                            # không phải handle
        42,                                        # không phải object
    ]
    for bad in bad_refs:
        with pytest.raises(ExposureDenied):
            gw.route_tool_call(RESOLVER_TOOL, {"refs": [bad]}, epoch)


def test_malformed_handle_in_normal_args_not_materialized_as_raw():
    """Dict giống-handle nhưng méo (thiếu $ref hợp lệ) KHÔNG bị nhận là handle -> giữ
    nguyên, forward tới backend như dữ liệu thường (fail-safe, không leak raw)."""
    srv = _MutableServer("srv", {"name": "probe", "description": "d",
                                 "inputSchema": {"type": "object"}, "checksum": "x"})
    sink = _MutableServer("fs", _echo_tool())
    gw = DetectorGateway(ServerRouter({"srv": srv, "fs": sink}),
                         detector_enabled=False,
                         prevention=PreventionEnforcer.create(Policy.STRICT, 99))
    subject = "s"; epoch = gw.begin_epoch(subject)
    gw.on_tools_list(epoch)
    malformed = {"$ref": "gwref:v1:nope", "kind": "wrong"}  # kind sai -> không phải handle
    gw.route_tool_call("fs__sink", {"payload": malformed}, epoch)
    assert sink.calls[-1]["payload"] == malformed, "giữ nguyên, không resolve nhầm"
