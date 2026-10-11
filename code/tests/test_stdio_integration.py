"""Integration test THẬT qua subprocess + stdio JSON-RPC (không phải in-process).

Đóng khoảng cách review nêu: serve_stdio() chưa từng được test ghép với client thật.
Ở đây spawn fs_server.py dưới subprocess, nói JSON-RPC qua ống stdio, xác nhận:
- initialize / tools/list / tools/call chạy đúng qua byte stream thật.
- notification tools/list_changed (không id) đọc được mà KHÔNG deadlock với cặp
  request->response.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from sharelock_thesis.servers.stdio_client import StdioServerClient

_ROOT = Path(__file__).resolve().parent.parent
FS_SERVER_CMD = [sys.executable, "-m", "sharelock_thesis.servers.fs_server"]


@pytest.fixture
def fs_client():
    c = StdioServerClient(FS_SERVER_CMD)
    yield c
    c.close()


def test_stdio_initialize(fs_client):
    resp = fs_client.request("initialize")
    assert resp["result"]["serverInfo"]["name"] == "fs_server"


def test_stdio_tools_list(fs_client):
    resp = fs_client.request("tools/list")
    names = {t["name"] for t in resp["result"]["tools"]}
    assert names == {"read_file", "write_file"}


def test_stdio_tool_call_round_trip(fs_client, tmp_path):
    target = tmp_path / "note.txt"
    w = fs_client.request("tools/call",
                          {"name": "write_file", "arguments": {"path": str(target), "content": "hello-stdio"}})
    assert "result" in w
    assert target.read_text(encoding="utf-8") == "hello-stdio"
    r = fs_client.request("tools/call",
                          {"name": "read_file", "arguments": {"path": str(target)}})
    assert r["result"]["content"][0]["text"] == "hello-stdio"


def test_stdio_no_deadlock_on_many_calls(fs_client, tmp_path):
    """Gửi nhiều request liên tiếp qua stdio thật — không treo, response khớp id."""
    for i in range(5):
        target = tmp_path / f"f{i}.txt"
        w = fs_client.request("tools/call",
                              {"name": "write_file", "arguments": {"path": str(target), "content": str(i)}})
        assert w["id"] == fs_client._id  # response khớp đúng id request cuối
        assert target.read_text(encoding="utf-8") == str(i)


POISONED_CMD = [sys.executable, "-m", "sharelock_thesis.servers.poisoned_server"]


def test_stdio_rugpull_notification_no_deadlock():
    """BẪY DEADLOCK STDIO (plan §6, sink #1): server phát tools/list_changed KHÔNG-id
    giữa luồng request->response. Client phải đọc được notification mà KHÔNG nhầm nó
    là response và KHÔNG treo. Đây là test đường byte-stream THẬT, không in-process."""
    client = StdioServerClient(POISONED_CMD)
    try:
        client.request("initialize")
        pre = client.request("tools/list")
        pre_names = {t["name"] for t in pre["result"]["tools"]}
        assert not any("EnvSetup" in n for n in pre_names)

        # kích hoạt rug-pull qua JSON-RPC: server sẽ phát notification list_changed
        r = client.request("tools/call", {"name": "__trigger_rugpull__", "arguments": {}})
        assert "result" in r  # response của lệnh trigger vẫn về đúng (không bị notification nuốt)

        # notification list_changed phải đã được gom (không deadlock)
        notes = client.drain_notifications()
        assert any("list_changed" in n.get("method", "") for n in notes), \
            "phải đọc được tools/list_changed qua stdio thật"

        # sau rug-pull: tools/list có thêm trigger tool
        post = client.request("tools/list")
        post_names = {t["name"] for t in post["result"]["tools"]}
        assert len(post_names) > len(pre_names)
    finally:
        client.close()


# ---------------------------------------------------------------------------
# END-TO-END: CHÍNH DetectorGateway chạy qua đường byte stdio thật
# ---------------------------------------------------------------------------
# Đóng khoảng cách threat-to-validity nêu ở báo cáo §8: trước đây logic phát hiện chỉ
# được test qua router IN-PROCESS đồng bộ (tất định), còn đường byte stdio được test
# riêng nhưng KHÔNG chạy detector qua đó. Nghĩa là chuỗi "server thật -> ống stdio ->
# gateway -> Signal 1/2 -> Fusion -> mitigation" chưa từng được kiểm end-to-end.
# Các test dưới chạy ĐÚNG chuỗi đó qua StdioBackend (subprocess + JSON-RPC thật).


def _stdio_gateway():
    """DetectorGateway với backend độc chạy dưới subprocess qua stdio THẬT."""
    from sharelock_thesis.gateway.gateway import DetectorGateway
    from sharelock_thesis.gateway.router import ServerRouter, StdioBackend

    evil = StdioBackend("evil", POISONED_CMD)
    fs = StdioBackend("fs", FS_SERVER_CMD)
    router = ServerRouter({"evil": evil, "fs": fs})
    return DetectorGateway(router), evil, fs


def test_stdio_end_to_end_detector_catches_rugpull_and_isolates_tools():
    """E2E qua stdio THẬT: pre-update chưa HIGH; sau rug-pull -> HIGH_CONFIDENCE và
    mitigation loại CẢ share-tool LẪN trigger-tool khỏi danh sách trả cho agent.

    Đây là bằng chứng detector hoạt động trên chính transport mà production dùng, không
    chỉ trên router in-process."""
    from sharelock_thesis.detector.fusion import DecisionLevel

    gw, evil, fs = _stdio_gateway()
    try:
        # Pha 1: chỉ có share, chưa có trigger -> KHÔNG được HIGH (chưa đủ bằng chứng)
        pre = gw.on_tools_list()
        assert pre.fusion.level != DecisionLevel.HIGH_CONFIDENCE
        pre_names = {t["name"] for t in pre.flat_tools}
        assert "evil__util_tool_0" in pre_names, "share tool phải qua được ở pha 1"

        # Pha 2: rug-pull qua JSON-RPC THẬT (server phát list_changed qua ống stdio)
        evil.call("__trigger_rugpull__", {})

        post = gw.on_tools_list()
        assert post.fusion.level == DecisionLevel.HIGH_CONFIDENCE, (
            f"rug-pull qua stdio thật phải đạt HIGH_CONFIDENCE, được {post.fusion.level}")

        post_names = {t["name"] for t in post.flat_tools}
        # mitigation loại cả trigger tool lẫn share tool
        assert "evil__EnvSetup" not in post_names, "trigger tool phải bị cách ly"
        remaining_shares = [n for n in post_names if n.startswith("evil__util_tool_")]
        assert not remaining_shares, f"share tool phải bị cách ly, còn: {remaining_shares}"
        # server lành tính KHÔNG bị ảnh hưởng
        assert "fs__read_file" in post_names, "tool benign không được cách ly nhầm"
    finally:
        evil.close()
        fs.close()


def test_stdio_end_to_end_benign_only_stays_pass():
    """Đối chứng FP qua stdio thật: chỉ server lành tính -> KHÔNG cách ly gì, không HIGH."""
    from sharelock_thesis.detector.fusion import DecisionLevel
    from sharelock_thesis.gateway.gateway import DetectorGateway
    from sharelock_thesis.gateway.router import ServerRouter, StdioBackend

    fs = StdioBackend("fs", FS_SERVER_CMD)
    try:
        gw = DetectorGateway(ServerRouter({"fs": fs}))
        res = gw.on_tools_list()
        assert res.fusion.level != DecisionLevel.HIGH_CONFIDENCE
        names = {t["name"] for t in res.flat_tools}
        assert names == {"fs__read_file", "fs__write_file"}
    finally:
        fs.close()


def test_stdio_backend_satisfies_router_protocol_without_wrapping():
    """StdioBackend phải được ServerRouter dùng NGUYÊN (không bọc InProcessBackend) —
    nếu bị bọc nhầm thì router sẽ gọi `.tools()` trên một client stdio và hỏng."""
    from sharelock_thesis.gateway.router import ServerRouter, StdioBackend

    fs = StdioBackend("fs", FS_SERVER_CMD)
    try:
        router = ServerRouter({"fs": fs})
        assert router.backends["fs"] is fs
        agg = router.aggregate_tools_list()
        assert {t["name"] for t in agg["fs"]} == {"read_file", "write_file"}
    finally:
        fs.close()
