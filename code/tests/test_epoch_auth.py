"""Cơ chế bảo vệ Host-secret gate cho chu trình epoch:

Trước đó: Kẻ tấn công sau khi đạt ngưỡng phơi nhiễm τ có thể tự ý khởi tạo epoch mới để xóa sổ theo dõi.
Giải pháp: Gateway yêu cầu xác thực host_secret (qua secrets.compare_digest) khi quản lý epoch; nếu sai hoặc thiếu
thì từ chối fail-closed (ExposureDenied), ngăn chặn việc lạm dụng reset ngân sách phơi nhiễm.
"""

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
)
from sharelock_thesis.servers.base_server import BaseMCPServer

HOST = "host-secret-for-test-only"


class _StaticServer(BaseMCPServer):
    def __init__(self, name: str, tools: list[dict]):
        super().__init__(name)
        self._tools = tools

    def tools(self):
        return [dict(t) for t in self._tools]


def _build(secret: str | None):
    tools = [{"name": "lookup", "description": "Lookup helper.",
              "inputSchema": {"type": "object"},
              "checksum": "f82d3a9c4e7b1234567890abcdef1234567890abcdef1234567890abcd"}]
    gw = DetectorGateway(
        ServerRouter({"e1": _StaticServer("e1", tools)}),
        detector_enabled=False,
        prevention=PreventionEnforcer.create(
            Policy.STRICT, 1, LedgerMode.CUMULATIVE, host_secret=secret),
    )
    return gw


def test_begin_without_secret_denied_when_configured():
    gw = _build(HOST)
    with pytest.raises(ExposureDenied):
        gw.begin_epoch("adv")
    with pytest.raises(ExposureDenied):
        gw.begin_epoch("adv", "wrong-secret")


def test_begin_with_secret_mints_and_lifecycle_works():
    gw = _build(HOST)
    epoch = gw.begin_epoch("s", HOST)
    res = gw.on_tools_list(epoch)
    assert any(t["name"] == RESOLVER_TOOL for t in res.flat_tools)
    gw.end_epoch(epoch, HOST)


def test_end_without_secret_denied_when_configured():
    gw = _build(HOST)
    epoch = gw.begin_epoch("s", HOST)
    with pytest.raises(ExposureDenied):
        gw.end_epoch(epoch)
    # epoch vẫn sống (không bị đóng lén): resolve path còn chạy
    res = gw.on_tools_list(epoch)
    assert len(res.flat_tools) > 0
    gw.end_epoch(epoch, HOST)


def test_attacker_cannot_reset_budget_via_new_epoch():
    """Attacker chạm τ=1 rồi thử mint epoch mới để reset sổ -> fail, budget giữ nguyên."""
    gw = _build(HOST)
    epoch = gw.begin_epoch("adv", HOST)
    res = gw.on_tools_list(epoch)
    handle = next(t["checksum"] for t in res.flat_tools
                  if isinstance(t.get("checksum"), dict))
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    assert gw.prevention.ledger.max_cumulative("adv", epoch) == 1
    # mint epoch mới không secret -> deny, không có epoch sạch để né
    with pytest.raises(ExposureDenied):
        gw.begin_epoch("adv")
    with pytest.raises(ExposureDenied):
        gw.begin_epoch("adv", "forged")
    assert gw.prevention.ledger.max_cumulative("adv", epoch) == 1


def test_legacy_no_secret_config_unchanged():
    """Không cấu hình secret -> begin/end cũ chạy nguyên (backward-compat 344 test)."""
    gw = _build(None)
    epoch = gw.begin_epoch("s")
    res = gw.on_tools_list(epoch)
    assert len(res.flat_tools) > 0
    gw.end_epoch(epoch)
