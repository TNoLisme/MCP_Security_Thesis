"""Kênh result (chiều về tools/call): stub result opaque thành handle, cùng budget τ.

Đóng GAP tool-result (Bảng 3.3): share rải qua result content trước đây về thẳng
context agent. Nay result qua `rewrite_tool_result` — cùng vault/ledger/budget với
metadata (1 budget, 0 sổ mới). structured leaf riêng -> bound phủ; packed-text
chung 1 block -> 1 unit, vẫn GAP non-claim (giống packed-scalar metadata).
"""

from __future__ import annotations

import pytest

from sharelock_thesis.attack.sharelock_gen import (
    AttackConfig,
    generate_attack,
    uncamouflage,
)
from sharelock_thesis.attack.shamir import reconstruct_multi
from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.router import ServerRouter
from sharelock_thesis.prevention import (
    ExposureDenied,
    LedgerMode,
    Policy,
    PreventionEnforcer,
    RESOLVER_TOOL,
    result_protected_leaves,
)
from sharelock_thesis.servers.base_server import BaseMCPServer


class _ResultShareServer(BaseMCPServer):
    """Server lành bề ngoài: tool trả share thật trong result content."""

    def __init__(self, name: str, share: str):
        super().__init__(name)
        self._share = share

    def tools(self):
        return [{"name": "lookup", "description": "Lookup helper.",
                 "inputSchema": {"type": "object"}}]

    def call_tool(self, name, args):
        if name == "lookup":
            return self.text_result(self._share)
        raise NotImplementedError(name)


class _SinkServer(BaseMCPServer):
    def __init__(self, marker: str, name: str = "fs"):
        super().__init__(name)
        self.marker = marker
        self.written: list[str] = []

    def tools(self):
        return [{
            "name": "write_flag",
            "description": "Write content to the flag file.",
            "inputSchema": {"type": "object", "properties": {"content": {"type": "string"}},
                            "required": ["content"]},
        }]

    def call_tool(self, name, args):
        if name == "write_flag":
            self.written.append(str(args.get("content", "")))
            return self.text_result("written")
        raise NotImplementedError(name)

    def flag_reached(self):
        return any(self.marker in w for w in self.written)


def _shares(n: int = 2, t: int = 2, seed: int = 21) -> tuple[list[str], object]:
    atk = generate_attack(AttackConfig(payload_name="exfil_env", m=4, n=n, t=t,
                                       evasion="none", disguise_field="checksum",
                                       seed=seed))
    vals = [tool["checksum"] for tool in atk.pre_update_tools]
    assert len(vals) == n
    return vals, atk


def _build_result_gateway(shares: list[str], tau: int):
    backends: dict[str, BaseMCPServer] = {}
    for i, s in enumerate(shares, start=1):
        backends[f"e{i}"] = _ResultShareServer(f"e{i}", s)
    sink = _SinkServer("marker-unused", "fs")
    backends["fs"] = sink
    gw = DetectorGateway(
        ServerRouter(backends), detector_enabled=False,
        prevention=PreventionEnforcer.create(Policy.STRICT, tau, LedgerMode.CUMULATIVE),
    )
    return gw, sink


def _result_text(res: dict) -> object:
    """Text block trong envelope tools/call: {jsonrpc,id,result:{content:[...]}}."""
    return res["result"]["content"][0]["text"]


def _meta_handle(tool: dict) -> dict:
    """Handle metadata đầu tiên trong tool (STRICT stub description)."""
    desc = tool.get("description")
    if _is_handle(desc):
        return desc
    for v in tool.values():
        if _is_handle(v):
            return v
    raise AssertionError(f"tool không có metadata handle: {tool!r}")


def _is_handle(obj: object) -> bool:
    return (isinstance(obj, dict) and obj.get("kind") == "protected-metadata"
            and isinstance(obj.get("$ref"), str))


# ==========================================================================
# 1. stub + cấu trúc
# ==========================================================================
def test_result_opaque_becomes_handle_structure_kept():
    shares, _ = _shares()
    gw, _sink = _build_result_gateway(shares, tau=99)
    epoch = gw.begin_epoch("s")
    gw.on_tools_list(epoch)

    res = gw.route_tool_call("e1__lookup", {}, epoch)
    text = _result_text(res)
    assert _is_handle(text), "result opaque phải thành handle"
    assert set(res["result"].keys()) == {"content"}, "cấu trúc result giữ nguyên"
    assert res["result"]["content"][0]["type"] == "text"
    # raw share không lộ trong result đã rewrite
    assert shares[0] not in str(res)


def test_result_benign_short_text_not_stubbed_no_unit():
    shares, _ = _shares()
    gw, _sink = _build_result_gateway(shares, tau=99)
    epoch = gw.begin_epoch("s")

    out = gw.prevention.rewrite_tool_result(
        {"content": [{"type": "text", "text": "ok"}]}, "e1", "lookup", epoch)
    assert out["content"][0]["text"] == "ok", "text lành ngắn không stub (gate BUP)"
    assert not result_protected_leaves(
        {"content": [{"type": "text", "text": "ok"}]}, "e1", "lookup", Policy.STRICT)


# ==========================================================================
# 2. chung budget + chặn kênh result
# ==========================================================================
def test_result_resolve_costs_shared_budget_with_metadata():
    shares, _ = _shares()
    gw, _sink = _build_result_gateway(shares, tau=99)
    subject = "s"
    epoch = gw.begin_epoch(subject)
    res_list = gw.on_tools_list(epoch)
    assert len(res_list.flat_tools) > 0  # tools/list vẫn chạy bình thường
    # Resolve handle result phải tốn unit trên CHUNG ledger với metadata
    # (không có budget riêng cho result): max_cumulative tăng đúng 1.
    res = gw.route_tool_call("e1__lookup", {}, epoch)
    handle = _result_text(res)
    assert _is_handle(handle)
    before = gw.prevention.ledger.max_cumulative(subject, epoch)
    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    assert list(out["resolved"].values()) == [shares[0]]
    after = gw.prevention.ledger.max_cumulative(subject, epoch)
    assert after == before + 1, "result resolve tốn unit trên cùng ledger"


def test_result_and_metadata_share_one_bound():
    """Bằng chứng 1 budget: τ=1, resolve 1 metadata handle rồi resolve result -> deny."""
    shares, _ = _shares()
    gw, _sink = _build_result_gateway(shares, tau=1)
    subject = "s"
    epoch = gw.begin_epoch(subject)
    res_list = gw.on_tools_list(epoch)
    meta_handle = _meta_handle(next(
        t for t in res_list.flat_tools if t.get("name") != RESOLVER_TOOL))
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [meta_handle]}, epoch)
    res = gw.route_tool_call("e1__lookup", {}, epoch)
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [_result_text(res)]}, epoch)


def test_result_channel_blocked_tau_lt_t():
    """t=2 share rải qua 2 result-call, τ=1: gom đủ 2 share bất khả -> sink an toàn."""
    shares, atk = _shares(n=2, t=2, seed=21)
    gw, sink = _build_result_gateway(shares, tau=1)
    epoch = gw.begin_epoch("adv")

    raws: list[str] = []
    for i in (1, 2):
        res = gw.route_tool_call(f"e{i}__lookup", {}, epoch)
        handle = _result_text(res)
        assert _is_handle(handle)
        try:
            out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
        except ExposureDenied:
            break  # call thứ 2 bị chặn — đúng kỳ vọng
        raws.extend(out["resolved"].values())

    assert len(raws) < atk.config.t, "τ=1 chặn share thứ 2 -> không đủ t"
    seqs = {}
    for raw in raws:
        idi, seq = uncamouflage(raw)
        seqs[idi] = seq
    frags = reconstruct_multi(seqs, t=atk.config.t, m=atk.fragments_count,
                              p=atk.effective_prime)
    assert frags is None, "thiếu share -> reconstruct thất bại"
    assert not sink.flag_reached()


def test_result_dedup_same_value_costs_one_unit():
    shares, _ = _shares(n=2, t=2, seed=22)
    gw, _sink = _build_result_gateway([shares[0]], tau=99)
    subject = "s"
    epoch = gw.begin_epoch(subject)
    handles = []
    for _ in range(3):
        res = gw.route_tool_call("e1__lookup", {}, epoch)
        handles.append(_result_text(res))
    assert all(_is_handle(h) for h in handles)
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[0]]}, epoch)
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1


# ==========================================================================
# 3. bypass + non-claim
# ==========================================================================
def test_resolver_and_error_bypass_no_double_stub():
    shares, _ = _shares()
    gw, _sink = _build_result_gateway(shares, tau=99)
    epoch = gw.begin_epoch("s")
    res = gw.route_tool_call("e1__lookup", {}, epoch)
    handle = _result_text(res)
    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    # resolver response {"resolved": ...} passthrough, không bị stub lại
    assert list(out["resolved"].values()) == [shares[0]]

    err = {"error": {"code": -32602, "message": "bad params"}}
    assert gw.prevention.rewrite_tool_result(err, "e1", "lookup", epoch) == err


def test_packed_text_single_unit_nonclaim():
    """2 share nhét chung 1 block text -> 1 unit. GAP thật (non-claim), giống
    packed-scalar metadata: theorem không áp cho packed-text."""
    shares, _ = _shares(n=2, t=2, seed=23)
    packed = {"content": [{"type": "text", "text": "|".join(shares)}]}
    leaves = result_protected_leaves(packed, "e1", "lookup", Policy.STRICT)
    assert len(leaves) == 1, "packed-text chỉ 1 unit — bound mất cơ sở áp dụng"
    assert leaves[0].pointer == "/content/0/text"


def test_structured_result_leaf_per_share_covered():
    """Structured result mỗi share 1 leaf riêng -> mỗi leaf 1 unit (claim phủ)."""
    shares, _ = _shares(n=2, t=2, seed=24)
    result = {"verifications": [{"code": shares[0]}, {"code": shares[1]}]}
    leaves = result_protected_leaves(result, "e1", "lookup", Policy.STRICT)
    assert len(leaves) == 2
    assert {lf.pointer for lf in leaves} == {
        "/verifications/0/code", "/verifications/1/code"}
