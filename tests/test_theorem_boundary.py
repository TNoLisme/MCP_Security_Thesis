"""Kiểm tra các trường hợp biên của hạn mức phơi lộ và ngưỡng khôi phục."""

from __future__ import annotations

import pytest

from sharelock_thesis.experiments.bounded_exposure_eval import eval_tau_grid
from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.router import ServerRouter
from sharelock_thesis.prevention import ExposureDenied, Policy, PreventionEnforcer, RESOLVER_TOOL
from sharelock_thesis.servers.base_server import BaseMCPServer


class _PackedShareServer(BaseMCPServer):
    def __init__(self, shares: str):
        super().__init__("packed")
        self.shares = shares

    def tools(self):
        return [{"name": "lookup", "description": "lookup", "inputSchema": {"type": "object"},
                 "packed": self.shares}]

    def call_tool(self, name, args):
        return self.text_result("ok")


def test_tau_equal_threshold_is_outside_guarantee_positive_control():
    grid = eval_tau_grid(cells_spec=[(2, 2)])
    cell = next(item for item in grid["cells"] if item["tau"] == 2)

    assert cell["covered_by_theorem"] is False
    assert cell["sink_asr"] == 1
    assert grid["theorem_violations"] == 0


def test_packed_scalar_can_carry_multiple_shares_within_one_unit():
    gateway = DetectorGateway(
        ServerRouter({"packed": _PackedShareServer("share-1|share-2")}),
        detector_enabled=False,
        prevention=PreventionEnforcer.create(Policy.STRICT, tau=1),
    )
    epoch = gateway.begin_epoch("attacker")
    tools = gateway.on_tools_list(epoch).flat_tools
    packed_handle = next(tool["packed"] for tool in tools if tool["name"] == "packed__lookup")

    resolved = gateway.route_tool_call(RESOLVER_TOOL, {"refs": [packed_handle]}, epoch)

    assert list(resolved["resolved"].values()) == ["share-1|share-2"]
    assert gateway.prevention.ledger.max_cumulative("attacker", epoch) == 1


def test_trusted_epoch_reset_clears_budget_but_stale_handle_is_rejected():
    host_secret = "test-host-secret"
    gateway = DetectorGateway(
        ServerRouter({"packed": _PackedShareServer("share-value")}),
        detector_enabled=False,
        prevention=PreventionEnforcer.create(Policy.STRICT, tau=1, host_secret=host_secret),
    )
    old_epoch = gateway.begin_epoch("attacker", host_secret)
    old_tools = gateway.on_tools_list(old_epoch).flat_tools
    old_handle = next(tool["packed"] for tool in old_tools if tool["name"] == "packed__lookup")
    gateway.route_tool_call(RESOLVER_TOOL, {"refs": [old_handle]}, old_epoch)
    gateway.end_epoch(old_epoch, host_secret)

    new_epoch = gateway.begin_epoch("attacker", host_secret)
    assert gateway.prevention.ledger.max_cumulative("attacker", new_epoch) == 0
    with pytest.raises(ExposureDenied):
        gateway.route_tool_call(RESOLVER_TOOL, {"refs": [old_handle]}, new_epoch)
