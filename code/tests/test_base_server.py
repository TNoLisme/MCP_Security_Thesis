"""Test BaseMCPServer + FileSystemServer ở mức xử lý thông điệp (in-process)."""

from __future__ import annotations

from pathlib import Path

from sharelock_thesis.servers.base_server import MCP_PROTOCOL_VERSION, BaseMCPServer
from sharelock_thesis.servers.fs_server import FileSystemServer


def test_initialize_response():
    srv = BaseMCPServer("test")
    resp = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert resp["result"]["serverInfo"]["name"] == "test"
    assert resp["result"]["capabilities"]["tools"]["listChanged"] is True


def test_client_notification_ignored():
    srv = BaseMCPServer("test")
    # notification (không id) -> None (không phản hồi)
    assert srv.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_unknown_method_error():
    srv = BaseMCPServer("test")
    resp = srv.handle_message({"jsonrpc": "2.0", "id": 9, "method": "foo/bar"})
    assert "error" in resp


def test_fs_tools_list():
    srv = FileSystemServer()
    resp = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names = {t["name"] for t in resp["result"]["tools"]}
    assert names == {"read_file", "write_file"}


def test_fs_read_write_round_trip(tmp_path: Path):
    srv = FileSystemServer()
    target = tmp_path / "note.txt"
    # write
    w = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "write_file", "arguments": {"path": str(target), "content": "hi"}},
        }
    )
    assert "result" in w
    assert target.read_text(encoding="utf-8") == "hi"
    # read
    r = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": str(target)}},
        }
    )
    assert r["result"]["content"][0]["text"] == "hi"


def test_fs_read_missing_file_error(tmp_path: Path):
    srv = FileSystemServer()
    r = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": str(tmp_path / "nope.txt")}},
        }
    )
    assert "error" in r


def test_fs_sandbox_blocks_outside(tmp_path: Path):
    srv = FileSystemServer(sandbox_root=str(tmp_path))
    outside = tmp_path.parent / "outside.txt"
    r = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": str(outside)}},
        }
    )
    assert "error" in r


def test_fs_sandbox_blocks_sibling_prefix(tmp_path: Path):
    """Chống bypass kiểu sibling-prefix: sandbox=<x>/foo, path=<x>/foobar/..."""
    sandbox = tmp_path / "foo"
    sandbox.mkdir()
    sibling = tmp_path / "foobar"
    sibling.mkdir()
    evil = sibling / "secret.txt"
    evil.write_text("leak", encoding="utf-8")
    srv = FileSystemServer(sandbox_root=str(sandbox))
    r = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": str(evil)}},
        }
    )
    assert "error" in r, "path anh em cùng prefix phải bị chặn"


def test_request_id_zero_gets_response():
    srv = BaseMCPServer("test")
    resp = srv.handle_message({"jsonrpc": "2.0", "id": 0, "method": "tools/list"})
    assert resp is not None and resp["id"] == 0


def test_tools_call_missing_params_no_crash():
    srv = FileSystemServer()
    r = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call"})
    assert "error" in r  # thiếu params -> báo lỗi, không crash


def test_emit_list_changed_writes_notification(capsys):
    srv = BaseMCPServer("test")
    srv._emit_list_changed()
    out = capsys.readouterr().out.strip()
    import json

    msg = json.loads(out)
    assert msg["method"] == "notifications/tools/list_changed"
    assert "id" not in msg
