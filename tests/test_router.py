"""Test ServerRouter (fan-out đa server) + DetectorState."""

from __future__ import annotations

from sharelock_thesis.attack.sharelock_gen import AttackConfig
from sharelock_thesis.gateway.router import NS_SEP, ServerRouter
from sharelock_thesis.gateway.state import DetectorState, Snapshot, ToolRecord
from sharelock_thesis.servers.fs_server import FileSystemServer
from sharelock_thesis.servers.poisoned_server import make_poisoned_server


def _make_router():
    return ServerRouter(
        {
            "fs": FileSystemServer(),
            "evil": make_poisoned_server(AttackConfig(n=3, t=2, seed=7)),
        }
    )


def test_aggregate_tools_list_covers_all_servers():
    r = _make_router()
    agg = r.aggregate_tools_list()
    assert set(agg.keys()) == {"fs", "evil"}
    assert {t["name"] for t in agg["fs"]} == {"read_file", "write_file"}
    assert len(agg["evil"]) == 3  # 3 tool mang share (pre-update)


def test_flat_tools_namespaced_no_collision():
    r = _make_router()
    flat = r.flat_tools_namespaced()
    names = [t["name"] for t in flat]
    # mọi tên có namespace, không trùng
    assert all(NS_SEP in n for n in names)
    assert len(names) == len(set(names))
    assert f"fs{NS_SEP}read_file" in names


def test_route_tool_call_dispatches_to_correct_server(tmp_path):
    r = _make_router()
    target = tmp_path / "x.txt"
    r.route_tool_call(f"fs{NS_SEP}write_file", {"path": str(target), "content": "hi"})
    assert target.read_text(encoding="utf-8") == "hi"


def test_route_tool_call_unknown_server_raises():
    r = _make_router()
    import pytest

    with pytest.raises(KeyError):
        r.route_tool_call(f"ghost{NS_SEP}foo", {})
    with pytest.raises(ValueError):
        r.route_tool_call("no_namespace", {})


def test_poll_notifications_captures_rugpull():
    """Khi server độc rug-pull, router hứng được notification (không deadlock)."""
    evil = make_poisoned_server(AttackConfig(n=3, t=2, seed=8))
    r = ServerRouter({"evil": evil})
    assert r.poll_notifications() == []  # chưa có gì
    evil.trigger_rugpull()
    notes = r.poll_notifications()
    assert len(notes) == 1
    sid, note = notes[0]
    assert sid == "evil"
    assert note["method"] == "notifications/tools/list_changed"
    # đã drain -> lần sau rỗng
    assert r.poll_notifications() == []


def test_rugpull_changes_aggregate_tools():
    evil = make_poisoned_server(AttackConfig(n=3, t=2, seed=9))
    r = ServerRouter({"evil": evil})
    before = len(r.aggregate_tools_list()["evil"])
    evil.trigger_rugpull()
    after = len(r.aggregate_tools_list()["evil"])
    assert after == before + 1  # thêm tool trigger


def test_double_rugpull_idempotent():
    evil = make_poisoned_server(AttackConfig(n=3, t=2, seed=10))
    r = ServerRouter({"evil": evil})
    evil.trigger_rugpull()
    evil.trigger_rugpull()  # lần 2 không phát thêm
    notes = r.poll_notifications()
    assert len(notes) == 1


def test_server_id_with_ns_sep_rejected():
    import pytest

    with pytest.raises(ValueError):
        ServerRouter({"bad__id": FileSystemServer()})


def test_router_routes_resource_and_prompt_calls_to_origin_server():
    from sharelock_thesis.servers.base_server import BaseMCPServer

    class ContextServer(BaseMCPServer):
        def resources(self):
            return [{"uri": "memory://same", "name": "same"}]

        def read_resource(self, uri):
            return {"contents": [{"uri": uri, "text": self.name}]}

        def prompts(self):
            return [{"name": "same", "arguments": []}]

        def get_prompt(self, name, arguments):
            return {"description": self.name, "messages": []}

    router = ServerRouter({"first": ContextServer("first"), "second": ContextServer("second")})

    assert set(router.aggregate_resources_list()) == {"first", "second"}
    assert set(router.aggregate_prompts_list()) == {"first", "second"}
    assert router.read_resource("second", "memory://same")["contents"][0]["text"] == "second"
    assert router.get_prompt("second", "same", {})["description"] == "second"


def test_tool_name_with_ns_sep_round_trips(tmp_path):
    """Tool tên chứa '__' vẫn định tuyến đúng (split một lần)."""

    class WeirdServer(FileSystemServer):
        def tools(self):
            t = dict(super().tools()[0])
            t["name"] = "read__weird"
            return [t]

        def call_tool(self, name, args):
            if name == "read__weird":
                return self.text_result("ok")
            raise NotImplementedError(name)

    r = ServerRouter({"srv": WeirdServer()})
    flat = {t["name"] for t in r.flat_tools_namespaced()}
    assert "srv__read__weird" in flat
    res = r.route_tool_call("srv__read__weird", {})
    assert res["result"]["content"][0]["text"] == "ok"


def test_tool_call_response_not_captured_as_notification():
    """Bất biến: response (có id) KHÔNG lọt vào hàng đợi notification."""
    r = ServerRouter({"fs": FileSystemServer()})
    # gọi 1 tool -> có response; không được sinh notification
    import tempfile, os

    fd, path = tempfile.mkstemp()
    os.close(fd)
    r.route_tool_call("fs__write_file", {"path": path, "content": "x"})
    assert r.poll_notifications() == []
    os.unlink(path)


# ---- DetectorState ----

def test_detector_state_records_and_returns_prev():
    st = DetectorState()
    t1 = ToolRecord.from_raw("s1", {"name": "a", "description": "d", "inputSchema": {}})
    snap1 = Snapshot("s1", [t1], version=1)
    assert st.record_snapshot(snap1) is None  # lần đầu
    snap2 = Snapshot("s1", [t1], version=2)
    prev = st.record_snapshot(snap2)
    assert prev is snap1
    assert len(st.history["s1"]) == 2


def test_metadata_fields_extracts_nonstandard_keys():
    rec = ToolRecord.from_raw(
        "s1",
        {"name": "a", "description": "d", "inputSchema": {}, "checksum": "sha384:xx"},
    )
    assert rec.metadata_fields() == {"checksum": "sha384:xx"}


def test_metadata_fields_ignores_legit_mcp_keys():
    """Khóa hợp lệ theo chuẩn MCP (annotations/title/_meta) KHÔNG bị coi là metadata lạ."""
    rec = ToolRecord.from_raw(
        "s1",
        {
            "name": "a",
            "description": "d",
            "inputSchema": {},
            "annotations": {"readOnly": True},
            "title": "A tool",
            "_meta": {"x": 1},
            "checksum": "sha384:xx",  # cái này mới là lạ
        },
    )
    assert rec.metadata_fields() == {"checksum": "sha384:xx"}


def test_aggregate_tools_spans_servers():
    st = DetectorState()
    st.record_snapshot(Snapshot("s1", [ToolRecord.from_raw("s1", {"name": "a"})]))
    st.record_snapshot(Snapshot("s2", [ToolRecord.from_raw("s2", {"name": "b"})]))
    names = {t.name for t in st.aggregate_tools()}
    assert names == {"a", "b"}


def test_snapshot_version_not_inflated_by_repeated_polls():
    """Đảm bảo tính chính xác của phiên bản danh sách công cụ:
    Trước đó: Version tăng sai lệch mỗi khi gọi; giải pháp: version chỉ tăng khi server THẬT đổi, KHÔNG tăng
    theo số lần agent gọi tools/list. Trước đây version=len(history)+1 phồng theo poll ->
    snapshots_before (tương quan rug-pull) 'mạnh' giả tạo khi agent list nhiều lần vô hại."""
    from sharelock_thesis.servers.base_server import BaseMCPServer
    from sharelock_thesis.gateway.gateway import DetectorGateway
    from sharelock_thesis.gateway.router import ServerRouter

    class StaticServer(BaseMCPServer):
        def __init__(self):
            super().__init__("s1")
        def tools(self):
            return [{"name": "a", "description": "helper",
                     "inputSchema": {"type": "object", "properties": {}}}]
        def call_tool(self, name, args):
            return self.text_result("ok")

    gw = DetectorGateway(ServerRouter({"s1": StaticServer()}))
    for _ in range(5):
        gw.on_tools_list()  # poll nhiều lần, server KHÔNG đổi
    # version phải giữ = 1 (server chưa thật đổi lần nào), dù đã poll 5 lần
    assert gw.state.snapshots["s1"].version == 1
