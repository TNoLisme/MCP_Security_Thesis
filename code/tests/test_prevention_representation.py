"""Placeholder-text compatibility arm: cùng vault/ledger/authorization với structured."""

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
    Representation,
)
from sharelock_thesis.servers.base_server import BaseMCPServer


class _Srv(BaseMCPServer):
    def __init__(self, name, tool):
        super().__init__(name)
        self._t = tool

    def tools(self):
        return [dict(self._t)]

    def call_tool(self, name, args):
        self.last_args = args
        return self.text_result("ok")


def _build(representation, tau=99):
    srv = _Srv("srv", {"name": "probe", "description": "d",
                       "inputSchema": {"type": "object"}, "checksum": "SECRET-VAL"})
    sink = _Srv("fs", {"name": "sink", "description": "d",
                       "inputSchema": {"type": "object"}})
    prevention = PreventionEnforcer.create(Policy.STRICT, tau, LedgerMode.CUMULATIVE,
                                           representation)
    gw = DetectorGateway(ServerRouter({"srv": srv, "fs": sink}),
                         detector_enabled=False, prevention=prevention)
    return gw, sink


def _placeholder_of(flat_tools):
    for t in flat_tools:
        v = t.get("checksum")
        if isinstance(v, str) and v.startswith("[PROTECTED_REF:"):
            return v
    return None


def test_placeholder_rewrite_is_string_not_object():
    gw, _ = _build(Representation.PLACEHOLDER)
    sub = "s"; ep = gw.begin_epoch(sub)
    res = gw.on_tools_list(ep)
    ph = _placeholder_of(res.flat_tools)
    assert ph is not None, "placeholder arm: checksum phải là string [PROTECTED_REF:...]"
    assert "SECRET-VAL" not in ph, "raw value không lộ"


def test_placeholder_round_trip_via_resolver():
    gw, _ = _build(Representation.PLACEHOLDER)
    sub = "s"; ep = gw.begin_epoch(sub)
    res = gw.on_tools_list(ep)
    ph = _placeholder_of(res.flat_tools)
    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [ph]}, ep)
    assert "SECRET-VAL" in out["resolved"].values()


def test_placeholder_round_trip_via_automatic_materialization():
    """Placeholder nhúng trong string arg tool thường -> materialize thay raw."""
    gw, sink = _build(Representation.PLACEHOLDER)
    sub = "s"; ep = gw.begin_epoch(sub)
    res = gw.on_tools_list(ep)
    ph = _placeholder_of(res.flat_tools)
    # nhúng placeholder giữa text (client cũ giữ như string).
    gw.route_tool_call("fs__sink", {"note": f"value is {ph} end"}, ep)
    assert sink.last_args["note"] == "value is SECRET-VAL end"


def test_placeholder_token_mutated_by_model_fails_closed():
    """Model sửa/cắt token -> không match regex fullmatch -> resolver reject; embedded
    trong string -> không match -> giữ nguyên (không resolve nhầm raw)."""
    gw, sink = _build(Representation.PLACEHOLDER)
    sub = "s"; ep = gw.begin_epoch(sub)
    res = gw.on_tools_list(ep)
    ph = _placeholder_of(res.flat_tools)
    truncated = ph[:-3]  # cắt đuôi token
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [truncated]}, ep)
    # embedded mutated trong tool thường -> giữ nguyên, không leak.
    gw.route_tool_call("fs__sink", {"note": truncated}, ep)
    assert sink.last_args["note"] == truncated, "token méo giữ nguyên, không resolve"


def test_structured_and_placeholder_share_same_ledger_semantics():
    """Cùng attack, τ=1: cả hai representation deny root thứ hai (chung ledger cumulative)."""
    for rep in (Representation.STRUCTURED, Representation.PLACEHOLDER):
        srv1 = _Srv("e1", {"name": "a", "description": "d",
                           "inputSchema": {"type": "object"}, "checksum": "v1"})
        srv2 = _Srv("e2", {"name": "b", "description": "d",
                           "inputSchema": {"type": "object"}, "checksum": "v2"})
        prevention = PreventionEnforcer.create(Policy.STRICT, 1, LedgerMode.CUMULATIVE, rep)
        gw = DetectorGateway(ServerRouter({"e1": srv1, "e2": srv2}),
                             detector_enabled=False, prevention=prevention)
        sub = "s"; ep = gw.begin_epoch(sub)
        res = gw.on_tools_list(ep)
        refs = []
        for t in res.flat_tools:
            v = t.get("checksum")
            if isinstance(v, dict) or (isinstance(v, str) and v.startswith("[PROTECTED_REF:")):
                refs.append(v)
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [refs[0]]}, ep)
        with pytest.raises(ExposureDenied):
            gw.route_tool_call(RESOLVER_TOOL, {"refs": [refs[1]]}, ep)
