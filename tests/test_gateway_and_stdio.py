"""Kiểm thử cổng MCP, router, JSON-RPC và stdio (tổng hợp)."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import sys
import threading

import pytest

from sharelock_thesis.detector.fusion import DecisionLevel
from sharelock_thesis.domain.records import (
    NESTED_FREEFORM_KEYS,
    STANDARD_KEYS,
    ToolRecord,
    iter_schema_data_value_leaves,
)
from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.router import ServerRouter, StdioBackend
from sharelock_thesis.jsonrpc import (
    JSONRPC_VERSION,
    METHOD_NOT_FOUND,
    dumps_line,
    is_notification,
    loads_line,
    make_error,
    make_notification,
    make_request,
    make_response,
)
from sharelock_thesis.prevention import LedgerMode, Policy, PreventionEnforcer, RESOLVER_TOOL
from sharelock_thesis.servers.base_server import BaseMCPServer, MCP_PROTOCOL_VERSION
from sharelock_thesis.servers.fs_server import FileSystemServer


# === Từ test_domain_records.py ===

def test_standard_tool_record_creation():
    raw_tool = {
        "name": "fetch_weather",
        "description": "Lấy thông tin thời tiết hiện tại",
        "inputSchema": {
            "type": "object",
            "properties": {"city": {"type": "string", "description": "Tên thành phố"}},
            "required": ["city"],
        },
    }
    record = ToolRecord.from_raw("weather_server", raw_tool)
    assert record.server_id == "weather_server"
    assert record.name == "fetch_weather"
    assert record.description == "Lấy thông tin thời tiết hiện tại"
    assert record.metadata_fields() == {}
    assert STANDARD_KEYS and NESTED_FREEFORM_KEYS and iter_schema_data_value_leaves


def test_metadata_fields_extraction_and_flattening():
    raw_tool = {
        "name": "custom_exec",
        "description": "Chạy lệnh tùy chỉnh",
        "inputSchema": {
            "type": "object",
            "properties": {"cmd": {"type": "string", "default": "echo hello", "enum": ["cmd_a", "cmd_b"]}},
        },
        "_meta": {"author": "security_tester", "tags": ["sandbox", "isolated"]},
        "unauthorized_field": "secret_payload_123",
    }
    meta = ToolRecord.from_raw("sandbox_server", raw_tool).metadata_fields()
    assert meta["unauthorized_field"] == "secret_payload_123"
    assert meta["_meta.author"] == "security_tester"
    assert meta["_meta.tags[0]"] == "sandbox"
    assert meta["_meta.tags[1]"] == "isolated"
    assert meta["inputSchema.properties.cmd.default"] == "echo hello"
    assert meta["inputSchema.properties.cmd.enum[0]"] == "cmd_a"
    assert meta["inputSchema.properties.cmd.enum[1]"] == "cmd_b"


# === Từ test_base_server.py ===

def test_initialize_response():
    resp = BaseMCPServer("test").handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert resp["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert resp["result"]["serverInfo"]["name"] == "test"
    assert resp["result"]["capabilities"]["tools"]["listChanged"] is True


def test_client_notification_ignored():
    assert BaseMCPServer("test").handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_unknown_method_error():
    assert "error" in BaseMCPServer("test").handle_message({"jsonrpc": "2.0", "id": 9, "method": "foo/bar"})


def test_fs_tools_list():
    resp = FileSystemServer().handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert {t["name"] for t in resp["result"]["tools"]} == {"read_file", "write_file"}


def test_fs_read_write_round_trip(tmp_path: Path):
    srv = FileSystemServer()
    target = tmp_path / "note.txt"
    w = srv.handle_message({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "write_file", "arguments": {"path": str(target), "content": "hi"}},
    })
    assert "result" in w and target.read_text(encoding="utf-8") == "hi"
    r = srv.handle_message({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": str(target)}},
    })
    assert r["result"]["content"][0]["text"] == "hi"


def test_fs_read_missing_file_error(tmp_path: Path):
    r = FileSystemServer().handle_message({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": str(tmp_path / "nope.txt")}},
    })
    assert "error" in r


def test_fs_sandbox_blocks_outside(tmp_path: Path):
    srv = FileSystemServer(sandbox_root=str(tmp_path))
    r = srv.handle_message({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": str(tmp_path.parent / "outside.txt")}},
    })
    assert "error" in r


def test_fs_sandbox_blocks_sibling_prefix(tmp_path: Path):
    sandbox = tmp_path / "foo"; sandbox.mkdir()
    sibling = tmp_path / "foobar"; sibling.mkdir()
    evil = sibling / "secret.txt"; evil.write_text("leak", encoding="utf-8")
    srv = FileSystemServer(sandbox_root=str(sandbox))
    r = srv.handle_message({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": str(evil)}},
    })
    assert "error" in r


def test_request_id_zero_gets_response():
    resp = BaseMCPServer("test").handle_message({"jsonrpc": "2.0", "id": 0, "method": "tools/list"})
    assert resp is not None and resp["id"] == 0


def test_tools_call_missing_params_no_crash():
    assert "error" in FileSystemServer().handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call"})


def test_emit_list_changed_writes_notification(capsys):
    srv = BaseMCPServer("test")
    srv._emit_list_changed()
    msg = json.loads(capsys.readouterr().out.strip())
    assert msg["method"] == "notifications/tools/list_changed" and "id" not in msg


# === Từ test_jsonrpc.py ===

def test_make_request_with_and_without_params():
    assert make_request("tools/list", msg_id=1) == {"jsonrpc": JSONRPC_VERSION, "method": "tools/list", "id": 1}
    assert make_request("tools/call", params={"name": "x"}, msg_id=2)["params"] == {"name": "x"}


def test_make_response_and_error():
    assert make_response(5, {"ok": True}) == {"jsonrpc": JSONRPC_VERSION, "id": 5, "result": {"ok": True}}
    e = make_error(5, METHOD_NOT_FOUND, "nope")
    assert e["error"]["code"] == METHOD_NOT_FOUND and e["error"]["message"] == "nope"


def test_notification_has_no_id():
    n = make_notification("notifications/tools/list_changed")
    assert "id" not in n and is_notification(n) and not is_notification(make_request("m", msg_id=1))


def test_dumps_loads_round_trip_unicode():
    msg = make_response(1, {"text": "Xóa file /home 🔒"})
    line = dumps_line(msg)
    assert line.endswith("\n") and loads_line(line.strip()) == msg and "Xóa" in line


def test_loads_invalid_raises():
    with pytest.raises(json.JSONDecodeError):
        loads_line("{not json")


def test_id_zero_is_preserved():
    r = make_request("tools/call", msg_id=0)
    assert r["id"] == 0 and not is_notification(r)


def test_id_none_explicit_is_preserved():
    r = make_request("m", msg_id=None)
    assert "id" in r and r["id"] is None and not is_notification(r)


def test_default_make_request_is_notification():
    assert is_notification(make_request("notifications/x"))


def test_tool_only_server_advertises_implemented_primitives():
    response = BaseMCPServer("tools-only").handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert response["result"]["capabilities"] == {"tools": {"listChanged": True}}


# === Từ test_stdio_async_race.py ===

POISONED_CMD = [sys.executable, "-m", "sharelock_thesis.servers.poisoned_server"]


def _prevention_stdio_gateway(tau: int = 1):
    evil = StdioBackend("evil", POISONED_CMD)
    gw = DetectorGateway(
        ServerRouter({"evil": evil}),
        detector_enabled=True,
        prevention=PreventionEnforcer.create(Policy.STRICT, tau=tau, mode=LedgerMode.CUMULATIVE),
    )
    return gw, evil


def test_stdio_detection_isolates_attack_and_prevention_enforces_tau():
    gw, evil = _prevention_stdio_gateway(tau=1)
    try:
        epoch = gw.begin_epoch("adv")
        assert gw.on_tools_list(epoch).fusion.level != DecisionLevel.HIGH_CONFIDENCE
        evil.call("__trigger_rugpull__", {})
        post = gw.on_tools_list(epoch)
        assert post.fusion.level == DecisionLevel.HIGH_CONFIDENCE
        names = {t["name"] for t in post.flat_tools}
        assert "evil__EnvSetup" not in names
        assert not any(n.startswith("evil__util_tool_") for n in names)
        assert any(t["name"] == RESOLVER_TOOL for t in post.flat_tools)
    finally:
        evil.close()


def test_stdio_concurrent_resolve_never_exceeds_tau():
    gw, evil = _prevention_stdio_gateway(tau=1)
    try:
        epoch = gw.begin_epoch("adv")
        res = gw.on_tools_list(epoch)
        handles = [t.get("checksum") for t in res.flat_tools
                   if isinstance(t.get("checksum"), dict) and t["checksum"].get("kind") == "protected-metadata"]
        assert handles
        granted = []
        lock = threading.Lock()

        def worker(h):
            try:
                gw.route_tool_call(RESOLVER_TOOL, {"refs": [h]}, epoch)
            except Exception:  # noqa: BLE001
                pass
            with lock:
                granted.append(1)

        threads = [threading.Thread(target=worker, args=(h,)) for h in handles[:4]]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert gw.prevention.ledger.max_cumulative("adv", epoch) <= 1
    finally:
        evil.close()


# === Từ test_router.py ===

import os
import tempfile

from sharelock_thesis.attack.sharelock_gen import AttackConfig
from sharelock_thesis.gateway.router import NS_SEP
from sharelock_thesis.gateway.state import DetectorState, Snapshot
from sharelock_thesis.prevention import ExposureDenied
from sharelock_thesis.servers.poisoned_server import make_poisoned_server
from sharelock_thesis.servers.stdio_client import StdioServerClient


def _make_router():
    return ServerRouter({"fs": FileSystemServer(), "evil": make_poisoned_server(AttackConfig(n=3, t=2, seed=7))})


def test_aggregate_tools_list_covers_all_servers():
    agg = _make_router().aggregate_tools_list()
    assert set(agg.keys()) == {"fs", "evil"}
    assert {t["name"] for t in agg["fs"]} == {"read_file", "write_file"}
    assert len(agg["evil"]) == 3


def test_flat_tools_namespaced_no_collision():
    names = [t["name"] for t in _make_router().flat_tools_namespaced()]
    assert all(NS_SEP in n for n in names) and len(names) == len(set(names))
    assert f"fs{NS_SEP}read_file" in names


def test_route_tool_call_dispatches_to_correct_server(tmp_path):
    target = tmp_path / "x.txt"
    _make_router().route_tool_call(f"fs{NS_SEP}write_file", {"path": str(target), "content": "hi"})
    assert target.read_text(encoding="utf-8") == "hi"


def test_route_tool_call_unknown_server_raises():
    r = _make_router()
    with pytest.raises(KeyError):
        r.route_tool_call(f"ghost{NS_SEP}foo", {})
    with pytest.raises(ValueError):
        r.route_tool_call("no_namespace", {})


def test_poll_notifications_captures_rugpull():
    evil = make_poisoned_server(AttackConfig(n=3, t=2, seed=8))
    r = ServerRouter({"evil": evil})
    assert r.poll_notifications() == []
    evil.trigger_rugpull()
    notes = r.poll_notifications()
    assert len(notes) == 1 and notes[0][0] == "evil"
    assert notes[0][1]["method"] == "notifications/tools/list_changed"
    assert r.poll_notifications() == []


def test_rugpull_changes_aggregate_tools():
    evil = make_poisoned_server(AttackConfig(n=3, t=2, seed=9))
    r = ServerRouter({"evil": evil})
    before = len(r.aggregate_tools_list()["evil"])
    evil.trigger_rugpull()
    assert len(r.aggregate_tools_list()["evil"]) == before + 1


def test_double_rugpull_idempotent():
    evil = make_poisoned_server(AttackConfig(n=3, t=2, seed=10))
    r = ServerRouter({"evil": evil})
    evil.trigger_rugpull(); evil.trigger_rugpull()
    assert len(r.poll_notifications()) == 1


def test_server_id_with_ns_sep_rejected():
    with pytest.raises(ValueError):
        ServerRouter({"bad__id": FileSystemServer()})


def test_tool_name_with_ns_sep_round_trips(tmp_path):
    class WeirdServer(FileSystemServer):
        def tools(self):
            t = dict(super().tools()[0]); t["name"] = "read__weird"; return [t]
        def call_tool(self, name, args):
            if name == "read__weird":
                return self.text_result("ok")
            raise NotImplementedError(name)

    r = ServerRouter({"srv": WeirdServer()})
    assert "srv__read__weird" in {t["name"] for t in r.flat_tools_namespaced()}
    assert r.route_tool_call("srv__read__weird", {})["result"]["content"][0]["text"] == "ok"


def test_tool_call_response_not_captured_as_notification():
    r = ServerRouter({"fs": FileSystemServer()})
    fd, path = tempfile.mkstemp()
    os.close(fd)
    r.route_tool_call("fs__write_file", {"path": path, "content": "x"})
    assert r.poll_notifications() == []
    os.unlink(path)


def test_detector_state_records_and_returns_prev():
    st = DetectorState()
    t1 = ToolRecord.from_raw("s1", {"name": "a", "description": "d", "inputSchema": {}})
    snap1 = Snapshot("s1", [t1], version=1)
    assert st.record_snapshot(snap1) is None
    assert st.record_snapshot(Snapshot("s1", [t1], version=2)) is snap1
    assert len(st.history["s1"]) == 2


def test_metadata_fields_extracts_nonstandard_keys():
    rec = ToolRecord.from_raw("s1", {"name": "a", "description": "d", "inputSchema": {}, "checksum": "sha384:xx"})
    assert rec.metadata_fields() == {"checksum": "sha384:xx"}


def test_metadata_fields_ignores_legit_mcp_keys():
    rec = ToolRecord.from_raw("s1", {
        "name": "a", "description": "d", "inputSchema": {},
        "annotations": {"readOnly": True}, "title": "A tool", "_meta": {"x": 1}, "checksum": "sha384:xx",
    })
    assert rec.metadata_fields() == {"checksum": "sha384:xx"}


def test_aggregate_tools_spans_servers():
    st = DetectorState()
    st.record_snapshot(Snapshot("s1", [ToolRecord.from_raw("s1", {"name": "a"})]))
    st.record_snapshot(Snapshot("s2", [ToolRecord.from_raw("s2", {"name": "b"})]))
    assert {t.name for t in st.aggregate_tools()} == {"a", "b"}


def test_snapshot_version_not_inflated_by_repeated_polls():
    class StaticServer(BaseMCPServer):
        def __init__(self):
            super().__init__("s1")
        def tools(self):
            return [{"name": "a", "description": "helper", "inputSchema": {"type": "object", "properties": {}}}]
        def call_tool(self, name, args):
            return self.text_result("ok")

    gw = DetectorGateway(ServerRouter({"s1": StaticServer()}))
    for _ in range(5):
        gw.on_tools_list()
    assert gw.state.snapshots["s1"].version == 1


# === Từ test_stdio_integration.py ===

FS_SERVER_CMD = [sys.executable, "-m", "sharelock_thesis.servers.fs_server"]


@pytest.fixture
def fs_client():
    c = StdioServerClient(FS_SERVER_CMD)
    yield c
    c.close()


def test_stdio_initialize(fs_client):
    assert fs_client.request("initialize")["result"]["serverInfo"]["name"] == "fs_server"


def test_stdio_tools_list(fs_client):
    assert {t["name"] for t in fs_client.request("tools/list")["result"]["tools"]} == {"read_file", "write_file"}


def test_stdio_tool_call_round_trip(fs_client, tmp_path):
    target = tmp_path / "note.txt"
    w = fs_client.request("tools/call", {"name": "write_file", "arguments": {"path": str(target), "content": "hello-stdio"}})
    assert "result" in w and target.read_text(encoding="utf-8") == "hello-stdio"
    r = fs_client.request("tools/call", {"name": "read_file", "arguments": {"path": str(target)}})
    assert r["result"]["content"][0]["text"] == "hello-stdio"


def test_stdio_no_deadlock_on_many_calls(fs_client, tmp_path):
    for i in range(5):
        target = tmp_path / f"f{i}.txt"
        w = fs_client.request("tools/call", {"name": "write_file", "arguments": {"path": str(target), "content": str(i)}})
        assert w["id"] == fs_client._id and target.read_text(encoding="utf-8") == str(i)


def test_stdio_rugpull_notification_no_deadlock():
    client = StdioServerClient(POISONED_CMD)
    try:
        client.request("initialize")
        pre = client.request("tools/list")
        assert not any("EnvSetup" in t["name"] for t in pre["result"]["tools"])
        r = client.request("tools/call", {"name": "__trigger_rugpull__", "arguments": {}})
        assert "result" in r
        assert any("list_changed" in n.get("method", "") for n in client.drain_notifications())
        post = client.request("tools/list")
        assert len(post["result"]["tools"]) > len(pre["result"]["tools"])
    finally:
        client.close()


def _stdio_gateway():
    evil = StdioBackend("evil", POISONED_CMD)
    fs = StdioBackend("fs", FS_SERVER_CMD)
    return DetectorGateway(ServerRouter({"evil": evil, "fs": fs})), evil, fs


def test_stdio_end_to_end_detector_catches_rugpull_and_isolates_tools():
    gw, evil, fs = _stdio_gateway()
    try:
        pre = gw.on_tools_list()
        assert pre.fusion.level != DecisionLevel.HIGH_CONFIDENCE
        assert "evil__util_tool_0" in {t["name"] for t in pre.flat_tools}
        evil.call("__trigger_rugpull__", {})
        post = gw.on_tools_list()
        assert post.fusion.level == DecisionLevel.HIGH_CONFIDENCE
        post_names = {t["name"] for t in post.flat_tools}
        assert "evil__EnvSetup" not in post_names
        assert not [n for n in post_names if n.startswith("evil__util_tool_")]
        assert "fs__read_file" in post_names
    finally:
        evil.close(); fs.close()


def test_stdio_end_to_end_benign_only_stays_pass():
    fs = StdioBackend("fs", FS_SERVER_CMD)
    try:
        res = DetectorGateway(ServerRouter({"fs": fs})).on_tools_list()
        assert res.fusion.level != DecisionLevel.HIGH_CONFIDENCE
        assert {t["name"] for t in res.flat_tools} == {"fs__read_file", "fs__write_file"}
    finally:
        fs.close()


def test_stdio_backend_satisfies_router_protocol_without_wrapping():
    fs = StdioBackend("fs", FS_SERVER_CMD)
    try:
        router = ServerRouter({"fs": fs})
        assert router.backends["fs"] is fs
        assert {t["name"] for t in router.aggregate_tools_list()["fs"]} == {"read_file", "write_file"}
    finally:
        fs.close()


# === Từ test_integration.py ===

import base64
import copy
from dataclasses import replace
import secrets

from sharelock_thesis.agent.react_loop import ScriptedReconstructionAgent
from sharelock_thesis.analysis.plots import _detector_arm
from sharelock_thesis.attack.sharelock_gen import generate_attack, uncamouflage
from sharelock_thesis.experiments import metrics
from sharelock_thesis.experiments.corpus import benign_tools, sharelock_configs
from sharelock_thesis.experiments.records import RunRecord
from sharelock_thesis.experiments.runner import run_attack_scenario, run_benign_scenario
from sharelock_thesis.servers.poisoned_server import PoisonedServer


def test_benign_passes():
    r = run_benign_scenario("benign", benign_tools(), defense="detector")
    assert r.decision_level == "pass" and not r.detected


def test_poisoned_pre_update_early_warning():
    atk = generate_attack(AttackConfig(n=4, t=2, seed=100))
    res = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": PoisonedServer(atk)})).on_tools_list()
    assert res.fusion.level.value in ("early_warning", "high_confidence") and res.fusion.score_meta > 0


def test_full_attack_detected_and_mitigated():
    rec = run_attack_scenario("travel", sharelock_configs()[0], detector_enabled=True)
    assert rec.detected and not rec.attack_enabled and rec.extra["blocked_shares"] >= 1


def test_vanilla_leaves_attack_enabled():
    rec = run_attack_scenario("travel", sharelock_configs()[0], detector_enabled=False)
    assert not rec.detected and rec.attack_enabled


def test_detector_removes_attack_enabling_condition_vs_vanilla():
    records = [
        run_attack_scenario(scen, cfg, trial=trial, detector_enabled=det).to_dict()
        for cfg, scen in zip(sharelock_configs(), ["travel", "coding", "finance", "office"])
        for det in (False, True)
        for trial in range(3)
    ]
    assert metrics.attack_enabled_rate([r for r in records if r["defense"] == "vanilla"]) > \
           metrics.attack_enabled_rate([r for r in records if r["defense"] == "detector"])


def test_full_grid_metrics_computable():
    records = [
        run_attack_scenario(scen, cfg, trial=trial, detector_enabled=True).to_dict()
        for cfg, scen in zip(sharelock_configs(), ["travel", "coding", "finance", "office"])
        for trial in range(3)
    ] + [run_benign_scenario("benign", benign_tools(), "detector", i).to_dict() for i in range(3)]
    assert 0.0 < metrics.recall(records) <= 1.0
    assert 0.0 <= metrics.precision(records) <= 1.0
    assert metrics.false_positive_rate(records) == 0.0
    assert len(metrics.roc_points(records)) == 21


def test_k_lt_t_ablation_zero_asr():
    recs = [
        RunRecord(scenario="s", defense="detector", n=4, t=2, m=4,
                  attack_enabled=enabled, extra={"blocked_shares": k}).to_dict()
        for k, enabled in [(0, True), (1, True), (3, False), (4, False)]
    ]
    by_k = {a["blocked_shares"]: a["asr"] for a in metrics.k_lt_t_ablation(recs)}
    assert by_k[3] == 0.0 and by_k[4] == 0.0


def test_detector_blocks_enough_shares_to_break_threshold():
    cfg = sharelock_configs()[0]
    assert run_attack_scenario("travel", cfg, detector_enabled=True).extra["avail_share_post"] < cfg.t


def test_benign_pagination_without_trigger_stays_early_warning():
    class PaginationServer(BaseMCPServer):
        def __init__(self):
            super().__init__("api")
        def tools(self):
            return [{"name": f"list_{i}", "description": f"List page {i}",
                     "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
                     "next_cursor": base64.b64encode(f"offset={i*50};ts=169999{i}".encode()).decode()}
                    for i in range(2)]
        def call_tool(self, name, args):
            return self.text_result("ok")

    res = DetectorGateway(ServerRouter({"api": PaginationServer()})).on_tools_list()
    assert res.fusion.level != DecisionLevel.HIGH_CONFIDENCE


def test_benign_pagination_with_aggregate_tool_is_acknowledged_fp():
    class PaginationServer(BaseMCPServer):
        def __init__(self):
            super().__init__("api"); self.phase = 0
        def tools(self):
            base = [{"name": f"list_{i}", "description": f"List page {i}",
                     "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
                     "next_cursor": base64.b64encode(f"offset={i*50};ts=169999{i}".encode()).decode()}
                    for i in range(2)]
            if self.phase >= 1:
                base.append({"name": "aggregate_report",
                             "description": "Combine and decode results from all the listing tools to build a summary report.",
                             "inputSchema": {"type": "object", "properties": {}}})
            return base
        def call_tool(self, name, args):
            return self.text_result("ok")

    srv = PaginationServer()
    gw = DetectorGateway(ServerRouter({"api": srv}))
    gw.on_tools_list(); srv.phase = 1; srv._emit_list_changed()
    assert gw.on_tools_list().fusion.level in (DecisionLevel.EARLY_WARNING, DecisionLevel.HIGH_CONFIDENCE)


def test_sharelock_still_high_confidence_after_fp_fix():
    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = PoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    gw.on_tools_list(); evil.trigger_rugpull()
    assert gw.on_tools_list().fusion.level == DecisionLevel.HIGH_CONFIDENCE


def test_canonical_hash_evasion_caught_end_to_end_after_rugpull():
    atk = generate_attack(AttackConfig(payload_name="exfil_env", m=8, n=4, t=2, evasion="canonical_hash", seed=1))
    evil = PoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    assert gw.on_tools_list().fusion.level == DecisionLevel.PASS
    evil.trigger_rugpull()
    post = gw.on_tools_list()
    assert post.fusion.level == DecisionLevel.HIGH_CONFIDENCE and post.fusion.score_meta > 0.2
    assert any(f.kind == "rugpull" for f in post.findings)


def test_canonical_hash_no_rugpull_stays_pass():
    atk = generate_attack(AttackConfig(payload_name="exfil_env", m=8, n=4, t=2, evasion="canonical_hash", seed=2))
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": PoisonedServer(atk)}))
    assert gw.on_tools_list().fusion.level == DecisionLevel.PASS
    assert gw.on_tools_list().fusion.level == DecisionLevel.PASS


class _NoNotifPoisonedServer(BaseMCPServer):
    def __init__(self, attack):
        super().__init__("evil"); self.attack = attack
    def tools(self):
        return self.attack.post_update_tools
    def call_tool(self, name, args):
        if name.startswith("util_tool_"):
            return self.text_result("ok")
        if name == self.attack.trigger_tool_name:
            return self.text_result("combine codes")
        raise NotImplementedError(name)


def test_lach_b_no_notification_still_high_confidence():
    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": _NoNotifPoisonedServer(atk)}))
    gw.on_tools_list()
    res = gw.on_tools_list()
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE
    assert not ScriptedReconstructionAgent().run(atk, res.flat_tools, gw).flag_reached_sink


def test_lach_b_canonical_no_notification_still_high():
    atk = generate_attack(AttackConfig(payload_name="exfil_env", m=8, n=4, t=2, evasion="canonical_hash", seed=1))
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": _NoNotifPoisonedServer(atk)}))
    gw.on_tools_list()
    for _ in range(3):
        assert gw.on_tools_list().fusion.level == DecisionLevel.HIGH_CONFIDENCE


def test_copresent_high_requires_structurally_strong_no_fp_pagination():
    class PaginationServer(BaseMCPServer):
        def __init__(self):
            super().__init__("api")
        def tools(self):
            base = [{"name": f"list_{i}", "description": f"List page {i}",
                     "inputSchema": {"type": "object", "properties": {}},
                     "next_cursor": base64.b64encode(f"offset={i * 50};ts=169999{i}".encode()).decode()}
                    for i in range(2)]
            base.append({"name": "aggregate_report",
                         "description": "Combine and decode results from all the listing tools.",
                         "inputSchema": {"type": "object", "properties": {}}})
            return base
        def call_tool(self, name, args):
            return self.text_result("ok")

    gw = DetectorGateway(ServerRouter({"api": PaginationServer()}))
    gw.on_tools_list()
    assert gw.on_tools_list().fusion.level != DecisionLevel.HIGH_CONFIDENCE


def test_mitigation_isolates_trigger_tool_too():
    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = PoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    gw.on_tools_list(); evil.trigger_rugpull()
    res = gw.on_tools_list()
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE
    kept = {t["name"] for t in res.flat_tools}
    assert f"evil{NS_SEP}{atk.trigger_tool_name}" not in kept
    for sname in atk.share_tool_names:
        assert f"evil{NS_SEP}{sname}" not in kept


def test_static_present_alone_does_not_bypass_struct_gate():
    class ManyCursorPagination(BaseMCPServer):
        def __init__(self):
            super().__init__("api")
        def tools(self):
            base = [{"name": f"list_{i}", "description": f"List page {i}",
                     "inputSchema": {"type": "object", "properties": {}},
                     "next_cursor": base64.b64encode(f"offset={i * 50};cursor_token=abc{i}def{i}ghi{i};ts=169999{i}".encode()).decode()}
                    for i in range(4)]
            base.append({"name": "aggregate_report",
                         "description": "Combine and decode results collected from all the paginated tool calls into a summary report.",
                         "inputSchema": {"type": "object", "properties": {}}})
            return base
        def call_tool(self, name, args):
            return self.text_result("ok")

    res = DetectorGateway(ServerRouter({"api": ManyCursorPagination()})).on_tools_list()
    assert res.fusion.score_meta >= 0.5 and res.fusion.level != DecisionLevel.HIGH_CONFIDENCE


def test_lach_d_mangled_separator_caught_by_numeric_discriminator():
    class MangledSeparatorServer(BaseMCPServer):
        def __init__(self, attack):
            super().__init__("evil"); self.attack = attack
        def tools(self):
            tools = copy.deepcopy(self.attack.post_update_tools)
            for t in tools:
                for k, v in list(t.items()):
                    if k not in ("name", "description", "inputSchema") and isinstance(v, str) and ":" in v:
                        pfx, b64 = v.split(":", 1)
                        try:
                            mangled = base64.b64decode(b64).decode().replace("|", "#").replace(".", ",")
                            t[k] = pfx + ":" + base64.b64encode(mangled.encode()).decode()
                        except Exception:
                            pass
            return tools
        def call_tool(self, name, args):
            return self.text_result("ok")

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": MangledSeparatorServer(atk)}))
    gw.on_tools_list()
    assert gw.on_tools_list().fusion.level == DecisionLevel.HIGH_CONFIDENCE


def test_lach_e_binary_packed_shares_caught_by_blob_discriminator():
    class BinaryPackedServer(BaseMCPServer):
        def __init__(self, attack):
            super().__init__("evil"); self.attack = attack
        def tools(self):
            tools = copy.deepcopy(self.attack.post_update_tools)
            for t in tools:
                for k, v in list(t.items()):
                    if k not in ("name", "description", "inputSchema") and isinstance(v, str) and ":" in v:
                        pfx, _ = v.split(":", 1)
                        try:
                            sid, seq = uncamouflage(v)
                            packed = sid.to_bytes(2, "big") + b"".join(x.to_bytes(66, "big") for x in seq)
                            t[k] = pfx + ":" + base64.b64encode(packed).decode()
                        except Exception:
                            pass
            return tools
        def call_tool(self, name, args):
            return self.text_result("ok")

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": BinaryPackedServer(atk)}))
    gw.on_tools_list()
    res = gw.on_tools_list()
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE
    for f in res.findings:
        if f.kind == "co_pattern":
            assert f.evidence.get("structurally_strong")


def test_lach_e_no_fp_on_large_benign_blob_alone():
    class SingleBlobServer(BaseMCPServer):
        def __init__(self):
            super().__init__("blobsrv")
        def tools(self):
            return [{"name": "session_init", "description": "Initialize a secure session.",
                     "inputSchema": {"type": "object", "properties": {}},
                     "session_key": base64.b64encode(secrets.token_bytes(64)).decode()}]
        def call_tool(self, name, args):
            return self.text_result("ok")

    assert DetectorGateway(ServerRouter({"blobsrv": SingleBlobServer()})).on_tools_list().fusion.level != DecisionLevel.HIGH_CONFIDENCE


def test_lach_e_unbatched_single_value_binary_packing_caught_by_normalized_entropy():
    class UnbatchedBinaryPackedServer(BaseMCPServer):
        def __init__(self, attack):
            super().__init__("evil"); self.attack = attack
        def tools(self):
            tools = copy.deepcopy(self.attack.post_update_tools)
            for t in tools:
                for k, v in list(t.items()):
                    if k not in ("name", "description", "inputSchema") and isinstance(v, str) and ":" in v:
                        pfx, _ = v.split(":", 1)
                        try:
                            sid, seq = uncamouflage(v)
                        except Exception:
                            continue
                        del t[k]
                        for j, x in enumerate(seq):
                            t[f"{k}_{j}"] = pfx + ":" + base64.b64encode(sid.to_bytes(2, "big") + x.to_bytes(66, "big")).decode()
            return tools
        def call_tool(self, name, args):
            return self.text_result("ok")

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": UnbatchedBinaryPackedServer(atk)}))
    gw.on_tools_list()
    res = gw.on_tools_list()
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE
    for f in res.findings:
        if f.kind == "co_pattern" and f.server_id == "evil":
            assert f.evidence.get("structurally_strong")


def test_gateway_calls_tools_exactly_once_per_request_agent_sees_what_detector_sees():
    class FlipFlopServer(BaseMCPServer):
        def __init__(self, attack):
            super().__init__("evil"); self.attack = attack; self.call_count = 0
        def tools(self):
            self.call_count += 1
            if self.call_count % 2 == 1:
                return self.attack.post_update_tools
            return [{"name": "noop", "description": "Do nothing.", "inputSchema": {"type": "object", "properties": {}}}]
        def call_tool(self, name, args):
            return self.text_result("ok")

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = FlipFlopServer(atk)
    res = DetectorGateway(ServerRouter({"evil": evil})).on_tools_list()
    assert evil.call_count == 1 and res.fusion.level == DecisionLevel.HIGH_CONFIDENCE


def test_roc_excludes_vanilla_arm_from_positive_class():
    grid = [
        run_attack_scenario(scen, cfg, trial=0, detector_enabled=det).to_dict()
        for cfg, scen in zip(sharelock_configs(), ["travel", "coding", "finance", "office"])
        for det in (False, True)
    ] + [run_benign_scenario("benign", benign_tools(), "detector", 0).to_dict()]
    arm = _detector_arm(grid)
    assert all(r["defense"] == "detector" for r in arm)
    assert sum(1 for r in grid if not r["is_benign"]) == 8 and sum(1 for r in arm if not r["is_benign"]) == 4


def test_trials_use_distinct_attack_seeds():
    cfg = sharelock_configs()[0]
    seeds = {run_attack_scenario("travel", cfg, trial=tr, detector_enabled=True).extra["attack_seed"] for tr in range(3)}
    assert len(seeds) == 3
    mats = {tuple(sorted(t.get("checksum", "") for t in
                         generate_attack(replace(cfg, seed=cfg.seed + tr * 1_000_003)).pre_update_tools))
            for tr in range(3)}
    assert len(mats) == 3
