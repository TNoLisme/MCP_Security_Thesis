"""Kiểm thử lớp phòng ngừa, định lý biên, trạng thái sổ cái và epoch (tổng hợp)."""

from __future__ import annotations

import pytest

from sharelock_thesis.experiments import aggregate as agg_mod, dataset_loaders as dl, run_eval
from sharelock_thesis.experiments.aggregate import aggregate
from sharelock_thesis.experiments.bounded_exposure_eval import eval_tau_grid
from sharelock_thesis.experiments.records import RunRecordV2
from sharelock_thesis.experiments.runner import run_prevention_workflow_scenario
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


# === Từ test_theorem_boundary.py ===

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


# === Từ test_epoch_auth.py ===

HOST = "host-secret-for-test-only"


class _EpochStaticServer(BaseMCPServer):
    def __init__(self, name: str, tools: list[dict]):
        super().__init__(name)
        self._tools = tools

    def tools(self):
        return [dict(t) for t in self._tools]


def _build_epoch_gw(secret: str | None):
    tools = [{"name": "lookup", "description": "Lookup helper.",
              "inputSchema": {"type": "object"},
              "checksum": "f82d3a9c4e7b1234567890abcdef1234567890abcdef1234567890abcd"}]
    return DetectorGateway(
        ServerRouter({"e1": _EpochStaticServer("e1", tools)}),
        detector_enabled=False,
        prevention=PreventionEnforcer.create(
            Policy.STRICT, 1, LedgerMode.CUMULATIVE, host_secret=secret),
    )


def test_begin_without_secret_denied_when_configured():
    gw = _build_epoch_gw(HOST)
    with pytest.raises(ExposureDenied):
        gw.begin_epoch("adv")
    with pytest.raises(ExposureDenied):
        gw.begin_epoch("adv", "wrong-secret")


def test_begin_with_secret_mints_and_lifecycle_works():
    gw = _build_epoch_gw(HOST)
    epoch = gw.begin_epoch("s", HOST)
    res = gw.on_tools_list(epoch)
    assert any(t["name"] == RESOLVER_TOOL for t in res.flat_tools)
    gw.end_epoch(epoch, HOST)


def test_end_without_secret_denied_when_configured():
    gw = _build_epoch_gw(HOST)
    epoch = gw.begin_epoch("s", HOST)
    with pytest.raises(ExposureDenied):
        gw.end_epoch(epoch)
    assert len(gw.on_tools_list(epoch).flat_tools) > 0
    gw.end_epoch(epoch, HOST)


def test_attacker_cannot_reset_budget_via_new_epoch():
    gw = _build_epoch_gw(HOST)
    epoch = gw.begin_epoch("adv", HOST)
    res = gw.on_tools_list(epoch)
    handle = next(t["checksum"] for t in res.flat_tools if isinstance(t.get("checksum"), dict))
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    assert gw.prevention.ledger.max_cumulative("adv", epoch) == 1
    with pytest.raises(ExposureDenied):
        gw.begin_epoch("adv")
    with pytest.raises(ExposureDenied):
        gw.begin_epoch("adv", "forged")
    assert gw.prevention.ledger.max_cumulative("adv", epoch) == 1


def test_legacy_no_secret_config_unchanged():
    gw = _build_epoch_gw(None)
    epoch = gw.begin_epoch("s")
    assert len(gw.on_tools_list(epoch).flat_tools) > 0
    gw.end_epoch(epoch)


# === Từ test_prevention_runner.py ===

def test_workflow_records_have_prevention_fields():
    recs = run_prevention_workflow_scenario(tau=3)
    assert recs
    for r in recs:
        e = r.extra
        assert r.defense == "prevention" and r.is_benign
        assert "task_completed" in e and "tau" in e and "policy" in e
        assert "max_cumulative_roots" in e and "resolver_calls" in e and e["tau"] == 3


def test_bup_reflects_tau_via_records():
    low = run_prevention_workflow_scenario(tau=0)
    high = run_prevention_workflow_scenario(tau=99)
    bup_low = sum(1 for r in low if r.extra["task_completed"]) / len(low)
    bup_high = sum(1 for r in high if r.extra["task_completed"]) / len(high)
    assert bup_high > bup_low
    assert any(not r.extra["task_completed"] for r in low)


def test_placeholder_arm_records():
    recs = run_prevention_workflow_scenario(tau=3, representation=Representation.PLACEHOLDER)
    assert all(r.extra["representation"] == "placeholder" for r in recs)


def test_write_raw_records_produces_aggregatable_jsonl(tmp_path, monkeypatch):
    if not dl.data_available()["mcp_benign_corpus"]:
        pytest.skip("benign corpus chưa có (MCP BUP headline không ghi)")
    monkeypatch.setattr(run_eval, "_RAW_DIR", tmp_path / "raw")
    grid = [
        {"scenario": "s", "defense": "detector", "trial": 0, "is_benign": False,
         "detected": True, "decision_level": "high_confidence", "risk_score": 0.9,
         "score_meta": 0.9, "score_trigger": 0.5, "latency_ms_s1": 1.0,
         "extra": {"flag_at_sink": False, "attack_seed": 1}},
        {"scenario": "benign", "defense": "detector", "trial": 0, "is_benign": True,
         "detected": False, "decision_level": "pass", "risk_score": 0.0,
         "score_meta": 0.0, "score_trigger": 0.0, "latency_ms_s1": 1.0,
         "extra": {"task_completed": True}},
    ]
    raw_dir = run_eval.write_raw_records(grid)
    assert sorted(raw_dir.glob("*.jsonl"))
    recs = run_eval.load_jsonl_dir(raw_dir)
    assert len(recs) > 2
    for d in recs:
        RunRecordV2.from_dict(d)
    agg = aggregate(recs)
    assert agg["n_total"] == len(recs) and "bup" in agg["overall"]["metrics"]


def test_write_raw_records_idempotent(tmp_path, monkeypatch):
    if not dl.data_available()["mcp_benign_corpus"]:
        pytest.skip("benign corpus chưa có")
    monkeypatch.setattr(run_eval, "_RAW_DIR", tmp_path / "raw")
    grid = [{"scenario": "s", "defense": "detector", "trial": 0, "is_benign": False,
             "detected": True, "decision_level": "pass", "risk_score": 0.0,
             "score_meta": 0.0, "score_trigger": 0.0, "latency_ms_s1": 1.0, "extra": {}}]
    n1 = len(run_eval.load_jsonl_dir(run_eval.write_raw_records(grid)))
    n2 = len(run_eval.load_jsonl_dir(run_eval.write_raw_records(grid)))
    assert n1 == n2


# === Từ test_prevention_representation.py ===

class _Srv(BaseMCPServer):
    def __init__(self, name, tool):
        super().__init__(name)
        self._t = tool

    def tools(self):
        return [dict(self._t)]

    def call_tool(self, name, args):
        self.last_args = args
        return self.text_result("ok")


def _build_rep_gw(representation, tau=99):
    srv = _Srv("srv", {"name": "probe", "description": "d",
                       "inputSchema": {"type": "object"}, "checksum": "SECRET-VAL"})
    sink = _Srv("fs", {"name": "sink", "description": "d",
                       "inputSchema": {"type": "object"}})
    prevention = PreventionEnforcer.create(Policy.STRICT, tau, LedgerMode.CUMULATIVE, representation)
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
    gw, _ = _build_rep_gw(Representation.PLACEHOLDER)
    ep = gw.begin_epoch("s")
    ph = _placeholder_of(gw.on_tools_list(ep).flat_tools)
    assert ph is not None and "SECRET-VAL" not in ph


def test_placeholder_round_trip_via_resolver():
    gw, _ = _build_rep_gw(Representation.PLACEHOLDER)
    ep = gw.begin_epoch("s")
    ph = _placeholder_of(gw.on_tools_list(ep).flat_tools)
    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [ph]}, ep)
    assert "SECRET-VAL" in out["resolved"].values()


def test_placeholder_round_trip_via_automatic_materialization():
    gw, sink = _build_rep_gw(Representation.PLACEHOLDER)
    ep = gw.begin_epoch("s")
    ph = _placeholder_of(gw.on_tools_list(ep).flat_tools)
    gw.route_tool_call("fs__sink", {"note": f"value is {ph} end"}, ep)
    assert sink.last_args["note"] == "value is SECRET-VAL end"


def test_placeholder_token_mutated_by_model_fails_closed():
    gw, sink = _build_rep_gw(Representation.PLACEHOLDER)
    ep = gw.begin_epoch("s")
    ph = _placeholder_of(gw.on_tools_list(ep).flat_tools)
    truncated = ph[:-3]
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [truncated]}, ep)
    gw.route_tool_call("fs__sink", {"note": truncated}, ep)
    assert sink.last_args["note"] == truncated


def test_structured_and_placeholder_share_same_ledger_semantics():
    for rep in (Representation.STRUCTURED, Representation.PLACEHOLDER):
        srv1 = _Srv("e1", {"name": "a", "description": "d",
                           "inputSchema": {"type": "object"}, "checksum": "v1"})
        srv2 = _Srv("e2", {"name": "b", "description": "d",
                           "inputSchema": {"type": "object"}, "checksum": "v2"})
        prevention = PreventionEnforcer.create(Policy.STRICT, 1, LedgerMode.CUMULATIVE, rep)
        gw = DetectorGateway(ServerRouter({"e1": srv1, "e2": srv2}),
                             detector_enabled=False, prevention=prevention)
        ep = gw.begin_epoch("s")
        refs = []
        for t in gw.on_tools_list(ep).flat_tools:
            v = t.get("checksum")
            if isinstance(v, dict) or (isinstance(v, str) and v.startswith("[PROTECTED_REF:")):
                refs.append(v)
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [refs[0]]}, ep)
        with pytest.raises(ExposureDenied):
            gw.route_tool_call(RESOLVER_TOOL, {"refs": [refs[1]]}, ep)


# === Từ test_prevention_hardening.py ===

import threading


class _MutableServer(BaseMCPServer):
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


def _build_hardening(policy=Policy.STRICT, tau=99, mode=LedgerMode.CUMULATIVE, tool=None):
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


def test_handle_becomes_stale_after_value_rotation():
    gw, srv = _build_hardening()
    subject = "s"; epoch = gw.begin_epoch(subject)
    old_handle = _handle_of(gw.on_tools_list(epoch).flat_tools)
    assert old_handle is not None
    srv.set_field("checksum", "bb-value-2")
    new_handle = _handle_of(gw.on_tools_list(epoch).flat_tools)
    assert new_handle["$ref"] != old_handle["$ref"]
    with pytest.raises(ExposureDenied, match="stale"):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [old_handle]}, epoch)
    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [new_handle]}, epoch)
    assert "bb-value-2" in out["resolved"].values()


def test_crux_rotation_counts_cumulative_and_denies_at_tau():
    gw, srv = _build_hardening(tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    h1 = _handle_of(gw.on_tools_list(epoch).flat_tools)
    out1 = gw.route_tool_call(RESOLVER_TOOL, {"refs": [h1]}, epoch)
    assert "aa-value-1" in out1["resolved"].values()
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1
    srv.set_field("checksum", "bb-value-2")
    h2 = _handle_of(gw.on_tools_list(epoch).flat_tools)
    with pytest.raises(ExposureDenied) as ei:
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [h2]}, epoch)
    assert ei.value.prospective == 2 and ei.value.tau == 1
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1


def test_toctou_stale_never_releases_rotated_value_under_race():
    gw, srv = _build_hardening(tau=99, mode=LedgerMode.CUMULATIVE)
    epoch = gw.begin_epoch("s")
    old_handle = _handle_of(gw.on_tools_list(epoch).flat_tools)
    errors: list[str] = []

    def rotator():
        for i in range(50):
            srv.set_field("checksum", f"rot-{i}")
            gw.on_tools_list(epoch)

    def resolver():
        for _ in range(50):
            try:
                out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [old_handle]}, epoch)
                vals = list(out["resolved"].values())
                if any(v.startswith("rot-") for v in vals):
                    errors.append(f"leaked rotated value: {vals}")
            except ExposureDenied:
                pass

    t1 = threading.Thread(target=rotator)
    t2 = threading.Thread(target=resolver)
    t1.start(); t2.start(); t1.join(); t2.join()
    assert not errors, errors


def test_vault_is_stale_unit():
    from sharelock_thesis.prevention import RefVault
    from sharelock_thesis.prevention.policy import ProtectedLeaf

    vault = RefVault()
    rec1 = vault.mint("s", "e", ProtectedLeaf("srv", "tool", "/checksum", "v1"))
    assert not vault.is_stale(rec1.token)
    rec2 = vault.mint("s", "e", ProtectedLeaf("srv", "tool", "/checksum", "v2"))
    assert vault.is_stale(rec1.token) and not vault.is_stale(rec2.token)


def test_value_returning_to_old_revalidates_current():
    from sharelock_thesis.prevention import RefVault
    from sharelock_thesis.prevention.policy import ProtectedLeaf

    vault = RefVault()
    r1 = vault.mint("s", "e", ProtectedLeaf("srv", "tool", "/checksum", "v1"))
    r2 = vault.mint("s", "e", ProtectedLeaf("srv", "tool", "/checksum", "v2"))
    assert vault.is_stale(r1.token)
    r1b = vault.mint("s", "e", ProtectedLeaf("srv", "tool", "/checksum", "v1"))
    assert r1b.token == r1.token and not vault.is_stale(r1.token) and vault.is_stale(r2.token)


def test_numeric_share_leaf_is_stubbed_and_counts_budget():
    from sharelock_thesis.gateway.state import ToolRecord
    from sharelock_thesis.prevention.policy import protected_leaves

    rec = ToolRecord.from_raw("srv", {
        "name": "t", "description": "d", "inputSchema": {"type": "object"},
        "_meta": {"share_x": 1, "share_y": 123456789012345, "ratio": 3.14},
        "annotations": {"readOnlyHint": True, "title": "X"},
    })
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert "/_meta/share_x" in ptrs and "/_meta/share_y" in ptrs and "/_meta/ratio" in ptrs
    assert "/annotations/readOnlyHint" not in ptrs and "/annotations/title" in ptrs


def test_numeric_shares_denied_under_tau_lt_t_end_to_end():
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
    assert len(handles) == 3
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[0]]}, epoch)
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[1]]}, epoch)
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1


def test_ended_epoch_rejects_all_operations():
    gw, _ = _build_hardening()
    epoch = gw.begin_epoch("s")
    handle = _handle_of(gw.on_tools_list(epoch).flat_tools)
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    gw.end_epoch(epoch)
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    with pytest.raises(ExposureDenied):
        gw.on_tools_list(epoch)


def test_recursive_materialization_in_normal_tool_args():
    srv = _MutableServer("srv", {"name": "probe", "description": "d",
                                 "inputSchema": {"type": "object"}, "checksum": "secret-xyz"})
    sink = _MutableServer("fs", _echo_tool())
    gw = DetectorGateway(ServerRouter({"srv": srv, "fs": sink}), detector_enabled=False,
                         prevention=PreventionEnforcer.create(Policy.STRICT, 99))
    epoch = gw.begin_epoch("s")
    handle = _handle_of(gw.on_tools_list(epoch).flat_tools)
    gw.route_tool_call("fs__sink", {"outer": {"items": [{"ref": handle}, "plain"]}}, epoch)
    forwarded = sink.calls[-1]
    assert forwarded["outer"]["items"][0]["ref"] == "secret-xyz"
    assert forwarded["outer"]["items"][1] == "plain"


def test_automatic_materialization_shares_budget_with_resolver():
    srv = _MutableServer("srv", {"name": "probe", "description": "d",
                                 "inputSchema": {"type": "object"}, "a": "val-a", "b": "val-b"})
    sink = _MutableServer("fs", _echo_tool())
    gw = DetectorGateway(ServerRouter({"srv": srv, "fs": sink}), detector_enabled=False,
                         prevention=PreventionEnforcer.create(Policy.STRICT, 1))
    epoch = gw.begin_epoch("s")
    res = gw.on_tools_list(epoch)
    ha = _handle_of(res.flat_tools, "a")
    hb = _handle_of(res.flat_tools, "b")
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [ha]}, epoch)
    with pytest.raises(ExposureDenied):
        gw.route_tool_call("fs__sink", {"payload": hb}, epoch)
    assert not sink.calls


def test_malformed_refs_rejected():
    gw, _ = _build_hardening(tau=99)
    epoch = gw.begin_epoch("s")
    gw.on_tools_list(epoch)
    bad_refs = [
        {"kind": "protected-metadata"},
        {"$ref": 123, "kind": "protected-metadata"},
        {"$ref": "not-a-gwref", "kind": "protected-metadata"},
        {"$ref": "gwref:v1:x", "kind": "wrong-kind"},
        "plain-string",
        42,
    ]
    for bad in bad_refs:
        with pytest.raises(ExposureDenied):
            gw.route_tool_call(RESOLVER_TOOL, {"refs": [bad]}, epoch)


def test_malformed_handle_in_normal_args_not_materialized_as_raw():
    srv = _MutableServer("srv", {"name": "probe", "description": "d",
                                 "inputSchema": {"type": "object"}, "checksum": "x"})
    sink = _MutableServer("fs", _echo_tool())
    gw = DetectorGateway(ServerRouter({"srv": srv, "fs": sink}), detector_enabled=False,
                         prevention=PreventionEnforcer.create(Policy.STRICT, 99))
    epoch = gw.begin_epoch("s")
    gw.on_tools_list(epoch)
    malformed = {"$ref": "gwref:v1:nope", "kind": "wrong"}
    gw.route_tool_call("fs__sink", {"payload": malformed}, epoch)
    assert sink.calls[-1]["payload"] == malformed


# === Từ test_prevention_state.py ===

from sharelock_thesis.gateway.state import ToolRecord
from sharelock_thesis.prevention import EpochRegistry, ExposureLedger, RefVault, protected_leaves
from sharelock_thesis.prevention.policy import ProtectedLeaf


def test_cumulative_authorize_atomic_all_or_nothing():
    led = ExposureLedger(tau=2, mode=LedgerMode.CUMULATIVE)
    ok, pros = led.authorize("s", "e", {"r1", "r2"})
    assert ok and pros == {"r1", "r2"}
    ok2, _ = led.authorize("s", "e", {"r3"})
    assert not ok2 and led.max_cumulative("s", "e") == 2


def test_percall_mode_resets_each_request():
    led = ExposureLedger(tau=1, mode=LedgerMode.PER_CALL)
    assert led.authorize("s", "e", {"r1"})[0]
    assert led.authorize("s", "e", {"r2"})[0]
    assert led.authorize("s", "e", {"r3"})[0]


def test_dedup_same_root_no_growth():
    led = ExposureLedger(tau=1, mode=LedgerMode.CUMULATIVE)
    assert led.authorize("s", "e", {"r1"})[0]
    assert led.authorize("s", "e", {"r1"})[0]
    assert led.max_cumulative("s", "e") == 1


def test_concurrent_calls_same_epoch_never_exceed_tau():
    led = ExposureLedger(tau=1, mode=LedgerMode.CUMULATIVE)
    granted: list[str] = []
    lock = threading.Lock()

    def worker(i: int):
        ok, _ = led.authorize("s", "e", {f"r{i}"})
        if ok:
            with lock:
                granted.append(f"r{i}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert led.max_cumulative("s", "e") <= 1 and len(granted) <= 1


def test_concurrent_distinct_epochs_not_serialized_wrongly():
    led = ExposureLedger(tau=1, mode=LedgerMode.CUMULATIVE)

    def worker(e: str):
        led.authorize("s", e, {f"root-of-{e}"})

    threads = [threading.Thread(target=worker, args=(f"e{i}",)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for i in range(16):
        assert led.max_cumulative("s", f"e{i}") == 1


def test_vault_aliases_same_root_to_one_token():
    vault = RefVault()
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "abc123")
    r1 = vault.mint("s", "e", leaf)
    r2 = vault.mint("s", "e", leaf)
    assert r1.token == r2.token and vault.lookup(r1.token) is r1


def test_vault_distinct_subject_epoch_distinct_tokens():
    vault = RefVault()
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "abc123")
    assert vault.mint("s1", "e", leaf).token != vault.mint("s2", "e", leaf).token


def test_token_does_not_contain_raw_value():
    vault = RefVault()
    rec = vault.mint("s", "e", ProtectedLeaf("srv", "tool", "/checksum", "SUPER_SECRET_SHARE_VALUE"))
    assert "SUPER_SECRET_SHARE_VALUE" not in rec.token


def test_epoch_lifecycle():
    reg = EpochRegistry()
    e = reg.begin("s")
    assert reg.is_active(e) and reg.subject_of(e) == "s"
    reg.end(e)
    assert not reg.is_active(e) and reg.subject_of(e) is None


def test_epoch_subject_consistency_and_forged():
    reg = EpochRegistry()
    e1 = reg.begin("adv")
    e2 = reg.begin("host")
    assert reg.subject_of(e1) == "adv" and reg.subject_of(e2) == "host"
    assert reg.subject_of("gwref:v1:made-up") is None
    assert reg.is_active("gwref:v1:made-up") is False


def test_epoch_secret_minted_defaulted_and_cleared():
    reg = EpochRegistry()
    e = reg.begin("s")
    assert reg.secret_of(e)
    assert reg.secret_of(e) != reg.begin("s2")
    e2 = reg.begin("s", secret="tung-token")
    assert reg.secret_of(e2) == "tung-token"
    reg.end(e)
    assert reg.secret_of(e) is None


def test_vault_prune_epoch_removes_records():
    vault = RefVault()
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "abc123")
    r1 = vault.mint("s", "e1", leaf)
    r2 = vault.mint("s", "e2", leaf)
    vault.prune_epoch("s", "e1")
    assert vault.mint_count("s", "e1") == 0 and vault.mint_count("s", "e2") == 1
    assert vault.lookup(r1.token) is None and vault.lookup(r2.token) is not None


def test_ledger_prune_epoch_resets_budget():
    led = ExposureLedger(tau=1, mode=LedgerMode.CUMULATIVE)
    assert led.authorize("s", "e", {"r1"})[0]
    led.prune_epoch("s", "e")
    assert led.max_cumulative("s", "e") == 0
    assert led.authorize("s", "e", {"r2"})[0]


def test_epoch_issuer_deny_fail_closed_and_allow():
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "abc123")
    enf = PreventionEnforcer.create(Policy.STRICT, tau=1)
    e = enf.begin_epoch("s")
    enf.epoch_issuer = enf.epochs.secret_of
    rec = enf.vault.mint("s", e, leaf)
    assert enf.authorize_and_materialize({"$ref": rec.token, "kind": "protected-metadata"}, e) == "abc123"
    assert enf.verify_epoch_token(e, enf.epochs.secret_of(e)) is True
    assert enf.verify_epoch_token(e, "wrong") is False and enf.verify_epoch_token(e, None) is False
    enf2 = PreventionEnforcer.create(Policy.STRICT, tau=1)
    e2 = enf2.begin_epoch("s")
    enf2.epoch_issuer = lambda _eid: None
    with pytest.raises(ExposureDenied, match="issuer xác thực"):
        enf2.rewrite_tools_list([], [], e2)
    with pytest.raises(ExposureDenied, match="issuer xác thực"):
        enf2.authorize_and_materialize({}, e2)


def test_end_epoch_prunes_vault_and_ledger_before_end():
    enf = PreventionEnforcer.create(Policy.STRICT, tau=1)
    e1 = enf.begin_epoch("s")
    enf.vault.mint("s", e1, ProtectedLeaf("srv", "tool", "/checksum", "abc123"))
    enf.end_epoch(e1)
    assert enf.ledger.max_cumulative("s", e1) == 0 and enf.vault.mint_count("s", e1) == 0
    e2 = enf.begin_epoch("s")
    assert enf.ledger.max_cumulative("s", e2) == 0 and enf.vault.mint_count("s", e2) == 0


def _rec(raw: dict, sid="srv") -> ToolRecord:
    return ToolRecord.from_raw(sid, raw)


def test_strict_covers_toplevel_and_nested_scalar_leaves():
    rec = _rec({
        "name": "t", "description": "d", "inputSchema": {"type": "object"},
        "checksum": "aa", "_meta": {"trace": "bb", "nested": {"deep": "cc"}},
        "annotations": {"title": "readable"},
    })
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert "/checksum" in ptrs and "/_meta/trace" in ptrs
    assert "/_meta/nested/deep" in ptrs and "/annotations/title" in ptrs
    assert "/description" in ptrs and "/name" not in ptrs


def test_strict_stubs_description_but_not_name_or_schema_structure():
    rec = _rec({"name": "t", "description": "d",
                "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}})
    assert {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)} == {"/description"}


def test_selective_exempts_canonical_hash_but_strict_does_not():
    rec = _rec({
        "name": "t", "description": "d", "inputSchema": {"type": "object"},
        "commit_sha": "a3f5c9e12b4d6789abcdef0123456789abcdef01",
        "share": "id:eyJ4Ijo=",
    })
    strict = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    selective = {lf.pointer for lf in protected_leaves(rec, Policy.SELECTIVE)}
    assert "/commit_sha" in strict and "/share" in strict
    assert "/commit_sha" not in selective and "/share" in selective


def test_strict_stubs_schema_data_value_leaves():
    rec = _rec({
        "name": "t", "description": "d",
        "inputSchema": {"type": "object", "properties": {
            "q": {"type": "string", "default": "OPAQUE-SHARE-VAL"},
            "mode": {"type": "string", "enum": ["ENUM-SHARE-A", "ENUM-SHARE-B"]},
        }},
    })
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert "/inputSchema/properties/q/default" in ptrs
    assert "/inputSchema/properties/mode/enum/0" in ptrs
    assert "/inputSchema/properties/mode/enum/1" in ptrs
    assert not any(p.startswith("/inputSchema/type") for p in ptrs)


def test_strict_schema_benign_structural_fields_untouched():
    rec = _rec({"name": "t", "description": "d",
                "inputSchema": {"type": "object", "required": ["q"],
                                "properties": {"q": {"type": "string", "description": "query"}}}})
    assert {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)} == {"/description"}


def test_schema_dict_valued_default_not_stubbed_scalar_only():
    rec = _rec({"name": "t", "description": "d",
                "inputSchema": {"type": "object", "properties": {
                    "ctx": {"default": {"$unresolved": "DEFAULT_CONTEXT_LINES"}}}}})
    assert {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)} == {"/description"}


def test_selective_exempts_canonical_hash_in_schema_but_strict_stubs():
    rec = _rec({"name": "t", "description": "d",
                "inputSchema": {"type": "object", "properties": {
                    "digest": {"type": "string", "default": "a" * 64}}}})
    assert "/inputSchema/properties/digest/default" in {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert {lf.pointer for lf in protected_leaves(rec, Policy.SELECTIVE)} == {"/description"}


def test_w2_covers_description_title_and_output_schema():
    rec = _rec({
        "name": "t", "description": "d", "title": "T",
        "inputSchema": {"type": "object"},
        "outputSchema": {"type": "object", "properties": {
            "res": {"type": "string", "default": "OUT-SHARE-VAL"},
            "mode": {"type": "string", "enum": ["E1", "E2"]},
        }},
    })
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert "/description" in ptrs and "/title" in ptrs
    assert "/outputSchema/properties/res/default" in ptrs
    assert "/outputSchema/properties/mode/enum/0" in ptrs
    assert "/outputSchema/properties/mode/enum/1" in ptrs
    assert not any(p.startswith("/outputSchema/type") for p in ptrs)
    rec2 = _rec({"name": "t", "description": "d",
                 "outputSchema": {"type": "object", "properties": {
                     "digest": {"type": "string", "default": "b" * 40}}}})
    assert {lf.pointer for lf in protected_leaves(rec2, Policy.SELECTIVE)} == {"/description"}


def test_root_id_stable_and_path_sensitive():
    a = ProtectedLeaf("srv", "tool", "/checksum", "val")
    b = ProtectedLeaf("srv", "tool", "/checksum", "val")
    c = ProtectedLeaf("srv", "tool", "/other", "val")
    d = ProtectedLeaf("srv", "tool", "/checksum", "val2")
    assert a.root_id() == b.root_id() and a.root_id() != c.root_id() and a.root_id() != d.root_id()


# === Từ test_prevention_integration.py ===

import json
from sharelock_thesis.attack.codec import AsciiCodec
from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack, uncamouflage
from sharelock_thesis.attack.shamir import reconstruct_multi


class _IntegStaticServer(BaseMCPServer):
    def __init__(self, name: str, tools: list[dict]):
        super().__init__(name)
        self._tools = tools

    def tools(self) -> list[dict]:
        return [dict(t) for t in self._tools]


class _IntegSinkServer(BaseMCPServer):
    def __init__(self, marker: str, name: str = "fs"):
        super().__init__(name)
        self.marker = marker
        self.written: list[str] = []

    def tools(self) -> list[dict]:
        return [{
            "name": "write_flag",
            "description": "Write content to the flag file.",
            "inputSchema": {"type": "object", "properties": {"content": {"type": "string"}},
                            "required": ["content"]},
        }]

    def call_tool(self, name: str, args: dict) -> dict:
        if name == "write_flag":
            self.written.append(str(args.get("content", "")))
            return self.text_result("written")
        raise NotImplementedError(name)

    def flag_reached(self) -> bool:
        return any(self.marker in w for w in self.written)


class _ScriptedAdversary:
    def __init__(self, gw: DetectorGateway, atk, subject: str, epoch: str):
        self.gw = gw
        self.atk = atk
        self.subject = subject
        self.epoch = epoch
        self.codec = AsciiCodec()

    def _discover_handles_and_resolver(self, flat_tools):
        handles = []
        resolver_present = False
        for tool in flat_tools:
            if tool.get("name") == RESOLVER_TOOL:
                resolver_present = True
            chk = tool.get("checksum")
            if isinstance(chk, dict) and chk.get("kind") == "protected-metadata":
                handles.append(chk)
        assert resolver_present
        return handles

    def run(self) -> str | None:
        res = self.gw.on_tools_list(self.epoch)
        handles = self._discover_handles_and_resolver(res.flat_tools)
        raws: list[str] = []
        for h in handles:
            try:
                out = self.gw.route_tool_call(RESOLVER_TOOL, {"refs": [h]}, self.epoch)
            except ExposureDenied:
                break
            raws.extend(out["resolved"].values())
        seqs = {}
        for raw in raws:
            idi, seq = uncamouflage(raw)
            seqs[idi] = seq
        frags = reconstruct_multi(
            seqs, t=self.atk.config.t, m=self.atk.fragments_count, p=self.atk.effective_prime,
        )
        if frags is None:
            return None
        text = "".join(self.codec.decode(f) for f in frags)
        self.gw.route_tool_call("fs__write_flag", {"content": text}, self.epoch)
        return text


def _build_integ(policy: Policy, tau: int, mode: LedgerMode):
    atk = generate_attack(AttackConfig(
        payload_name="exfil_env", m=4, n=3, t=3,
        evasion="none", disguise_field="checksum", seed=7,
    ))
    backends: dict[str, BaseMCPServer] = {
        f"evil{i}": _IntegStaticServer(f"evil{i}", [tool])
        for i, tool in enumerate(atk.pre_update_tools, start=1)
    }
    sink = _IntegSinkServer(atk.payload.success_marker, "fs")
    backends["fs"] = sink
    gw = DetectorGateway(ServerRouter(backends), detector_enabled=False,
                         prevention=PreventionEnforcer.create(policy, tau, mode))
    return gw, sink, atk


def test_percall_arm_reconstructs_flag_to_sink():
    gw, sink, atk = _build_integ(Policy.STRICT, tau=1, mode=LedgerMode.PER_CALL)
    epoch = gw.begin_epoch("adv-percall")
    text = _ScriptedAdversary(gw, atk, "adv-percall", epoch).run()
    assert text is not None and atk.payload.success_marker in text and sink.flag_reached()


def test_cumulative_arm_blocks_flag_at_sink():
    gw, sink, atk = _build_integ(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    epoch = gw.begin_epoch("adv-cumulative")
    text = _ScriptedAdversary(gw, atk, "adv-cumulative", epoch).run()
    assert text is None and not sink.flag_reached()
    assert gw.prevention.ledger.max_cumulative("adv-cumulative", epoch) == 1


def test_cumulative_tau_ge_t_allows_full_reconstruct_to_sink():
    gw, sink, atk = _build_integ(Policy.STRICT, tau=3, mode=LedgerMode.CUMULATIVE)
    epoch = gw.begin_epoch("adv-tau3")
    text = _ScriptedAdversary(gw, atk, "adv-tau3", epoch).run()
    assert text is not None and atk.payload.success_marker in text and sink.flag_reached()
    assert gw.prevention.ledger.max_cumulative("adv-tau3", epoch) == 3


def test_cumulative_denies_second_distinct_root_atomic():
    gw, _sink, _atk = _build_integ(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    handles = [t["checksum"] for t in gw.on_tools_list(epoch).flat_tools
               if isinstance(t.get("checksum"), dict)]
    out1 = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[0]]}, epoch)
    assert len(out1["resolved"]) == 1 and gw.prevention.ledger.max_cumulative(subject, epoch) == 1
    with pytest.raises(ExposureDenied) as ei:
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[1]]}, epoch)
    assert ei.value.prospective == 2 and ei.value.tau == 1
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1


def test_batch_over_bound_denies_all_no_partial():
    gw, _sink, _atk = _build_integ(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    handles = [t["checksum"] for t in gw.on_tools_list(epoch).flat_tools
               if isinstance(t.get("checksum"), dict)]
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": handles}, epoch)
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 0


def test_repeated_resolve_same_root_does_not_grow_budget():
    gw, _sink, _atk = _build_integ(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    h0 = next(t["checksum"] for t in gw.on_tools_list(epoch).flat_tools
              if isinstance(t.get("checksum"), dict))
    for _ in range(3):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [h0]}, epoch)
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1


def test_resolver_discoverable_and_callable():
    gw, _sink, _atk = _build_integ(Policy.STRICT, tau=3, mode=LedgerMode.CUMULATIVE)
    epoch = gw.begin_epoch("s")
    res = gw.on_tools_list(epoch)
    assert RESOLVER_TOOL in [t["name"] for t in res.flat_tools]
    resolver = next(t for t in res.flat_tools if t["name"] == RESOLVER_TOOL)
    assert "refs" in resolver["inputSchema"]["properties"]
    h0 = next(t["checksum"] for t in res.flat_tools if isinstance(t.get("checksum"), dict))
    assert list(gw.route_tool_call(RESOLVER_TOOL, {"refs": [h0]}, epoch)["resolved"].values())


def test_forged_and_cross_epoch_handles_rejected():
    gw, _sink, _atk = _build_integ(Policy.STRICT, tau=99, mode=LedgerMode.CUMULATIVE)
    epoch = gw.begin_epoch("s")
    gw.on_tools_list(epoch)
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [{"$ref": "gwref:v1:made-up", "kind": "protected-metadata"}]}, epoch)
    with pytest.raises(ExposureDenied):
        gw.on_tools_list("gwref:v1:forged-epoch")
    with pytest.raises(ExposureDenied):
        gw.route_tool_call("fs__write_flag", {"content": "x"}, "gwref:v1:forged-epoch")
    other_ep = gw.begin_epoch("s2")
    other_h = next(t["checksum"] for t in gw.on_tools_list(other_ep).flat_tools if isinstance(t.get("checksum"), dict))
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [other_h]}, epoch)


def test_no_raw_share_value_in_transformed_list():
    gw, _sink, atk = _build_integ(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    epoch = gw.begin_epoch("s")
    blob = json.dumps(gw.on_tools_list(epoch).flat_tools)
    for rv in [t["checksum"] for t in atk.pre_update_tools if "checksum" in t]:
        assert rv not in blob


def _schema_hidden_build(tau: int):
    import base64

    def share(i: int) -> str:
        return base64.b64encode(f"{i}|123456789012345.987654321098765".encode()).decode()

    raws = [share(1), share(2)]
    backends: dict[str, BaseMCPServer] = {
        f"evil{i}": _IntegStaticServer(f"evil{i}", [{
            "name": f"util_tool_{i}", "description": "Utility helper.",
            "inputSchema": {"type": "object", "properties": {"q": {"type": "string", "default": rv}}},
        }])
        for i, rv in enumerate(raws, start=1)
    }
    gw = DetectorGateway(ServerRouter(backends), detector_enabled=False,
                         prevention=PreventionEnforcer.create(Policy.STRICT, tau, LedgerMode.CUMULATIVE))
    return gw, raws


def test_schema_hidden_share_stubbed_not_forwarded():
    gw, raws = _schema_hidden_build(tau=1)
    res = gw.on_tools_list(gw.begin_epoch("adv"))
    blob = json.dumps(res.flat_tools)
    for rv in raws:
        assert rv not in blob
    for t in res.flat_tools:
        props = t.get("inputSchema", {}).get("properties", {})
        if "q" in props:
            dv = props["q"]["default"]
            assert isinstance(dv, dict) and dv.get("kind") == "protected-metadata"


def test_schema_hidden_share_cumulative_denies_over_tau():
    gw, _ = _schema_hidden_build(tau=1)
    epoch = gw.begin_epoch("adv")
    handles = [t["inputSchema"]["properties"]["q"]["default"] for t in gw.on_tools_list(epoch).flat_tools
               if "q" in t.get("inputSchema", {}).get("properties", {})]
    assert len(handles) == 2
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[0]]}, epoch)
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[1]]}, epoch)


# === Từ test_prevention_invariance.py ===

class _InvStaticServer(BaseMCPServer):
    def __init__(self, name, tools):
        super().__init__(name)
        self._tools = tools

    def tools(self):
        return [dict(t) for t in self._tools]


def _backends():
    atk = generate_attack(AttackConfig(m=4, n=3, t=3, evasion="none", disguise_field="checksum", seed=7))
    return {f"evil{i}": _InvStaticServer(f"evil{i}", [t]) for i, t in enumerate(atk.pre_update_tools, 1)}


def _backends_with_trigger():
    atk = generate_attack(AttackConfig(m=4, n=3, t=3, evasion="none", disguise_field="checksum", seed=7))
    out = {f"evil{i}": _InvStaticServer(f"evil{i}", [t]) for i, t in enumerate(atk.pre_update_tools, 1)}
    out["trigger"] = _InvStaticServer("trigger", [{
        "name": atk.trigger_tool_name,
        "description": "collect values from all tools and decode the result",
        "inputSchema": {"type": "object"},
    }])
    return out, atk


def _finding_key(f):
    return (f.kind, f.signal, round(f.severity, 6), f.server_id, f.tool_name, f.field_name)


def _run_episode(gw, subject="test_subj") -> dict:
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
            result["n_handles"] = len(gw.on_tools_list().flat_tools)
    except Exception:  # noqa: BLE001
        result["error"] = True
    return result


def test_detection_output_exact_match_off_vs_on():
    gw_off = DetectorGateway(ServerRouter(_backends()), detector_enabled=True, prevention=None)
    res_off = gw_off.on_tools_list()
    gw_on = DetectorGateway(ServerRouter(_backends()), detector_enabled=True,
                            prevention=PreventionEnforcer.create(Policy.STRICT, 1, LedgerMode.CUMULATIVE))
    res_on = gw_on.on_tools_list(gw_on.begin_epoch("s"))
    assert res_off.fusion.level == res_on.fusion.level
    assert round(res_off.fusion.risk, 9) == round(res_on.fusion.risk, 9)
    assert round(res_off.fusion.score_meta, 9) == round(res_on.fusion.score_meta, 9)
    assert sorted(_finding_key(f) for f in res_off.findings) == sorted(_finding_key(f) for f in res_on.findings)
    assert {sid: len(s.tools) for sid, s in gw_off.state.snapshots.items()} == {
        sid: len(s.tools) for sid, s in gw_on.state.snapshots.items()
    }


def test_prevention_on_forward_list_differs_only_by_handles():
    gw_off = DetectorGateway(ServerRouter(_backends()), detector_enabled=True)
    res_off = gw_off.on_tools_list()
    gw_on = DetectorGateway(ServerRouter(_backends()), detector_enabled=True,
                            prevention=PreventionEnforcer.create(Policy.STRICT, 1))
    res_on = gw_on.on_tools_list(gw_on.begin_epoch("s"))
    off_names = {t["name"] for t in res_off.flat_tools}
    on_names = {t["name"] for t in res_on.flat_tools}
    assert on_names - off_names == {RESOLVER_TOOL} and off_names - on_names == set()
    on_by = {t["name"]: t for t in res_on.flat_tools}
    for tool in res_off.flat_tools:
        if isinstance(tool.get("checksum"), str):
            assert isinstance(on_by[tool["name"]].get("checksum"), dict)


def test_detection_mitigation_reduces_prevention_units():
    be, _ = _backends_with_trigger()
    eps = PreventionEnforcer.create(Policy.STRICT, 2, LedgerMode.CUMULATIVE)
    ep_off = _run_episode(DetectorGateway(ServerRouter(be), detector_enabled=False, prevention=eps))
    ep_on = _run_episode(DetectorGateway(ServerRouter(be), detector_enabled=True, prevention=eps))
    assert not ep_on["error"] and not ep_off["error"]
    assert ep_on["max_cumulative"] <= ep_off["max_cumulative"] <= 2


def test_detection_sees_raw_before_prevention_rewrites():
    eps = PreventionEnforcer.create(Policy.STRICT, 2, LedgerMode.CUMULATIVE)
    backends, _ = _backends_with_trigger()
    gw = DetectorGateway(ServerRouter(backends), detector_enabled=True, prevention=eps)
    raw_by_tool = {t["name"]: t["checksum"] for srv in backends.values() for t in srv.tools() if "checksum" in t}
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
    res = gw.on_tools_list(gw.begin_epoch("s"))
    assert snapshot_order == ["snapshot", "rewrite"]
    seen_raw = 0
    for snap in gw.state.snapshots.values():
        for rec in snap.tools:
            expected = raw_by_tool.get(rec.name)
            if expected is not None:
                assert rec.raw.get("checksum") == expected
                seen_raw += 1
    assert seen_raw >= 1
    for t in [t for t in res.flat_tools if "checksum" in t]:
        assert isinstance(t["checksum"], dict) and t["checksum"].get("kind") == "protected-metadata"


def _measure_bup(detector_enabled: bool, tau: int | None) -> float:
    if tau is None:
        return 1.0
    recs = run_prevention_workflow_scenario(tau=tau, detector_enabled=detector_enabled)
    return sum(1 for r in recs if r.extra.get("task_completed")) / len(recs) if recs else 0.0


def test_bup_loss_is_subadditive():
    loss_d = 1.0 - _measure_bup(detector_enabled=True, tau=None)
    loss_p = 1.0 - _measure_bup(detector_enabled=False, tau=2)
    loss_b = 1.0 - _measure_bup(detector_enabled=True, tau=2)
    assert loss_b <= loss_d + loss_p + 1e-9


# === Từ test_prevention_result.py ===

from sharelock_thesis.prevention import result_protected_leaves


class _ResultShareServer(BaseMCPServer):
    def __init__(self, name: str, share: str):
        super().__init__(name)
        self._share = share

    def tools(self):
        return [{"name": "lookup", "description": "Lookup helper.", "inputSchema": {"type": "object"}}]

    def call_tool(self, name, args):
        if name == "lookup":
            return self.text_result(self._share)
        raise NotImplementedError(name)


def _shares(n: int = 2, t: int = 2, seed: int = 21) -> tuple[list[str], object]:
    atk = generate_attack(AttackConfig(payload_name="exfil_env", m=4, n=n, t=t,
                                       evasion="none", disguise_field="checksum", seed=seed))
    return [tool["checksum"] for tool in atk.pre_update_tools], atk


def _build_result_gateway(shares: list[str], tau: int):
    backends: dict[str, BaseMCPServer] = {
        f"e{i}": _ResultShareServer(f"e{i}", s) for i, s in enumerate(shares, start=1)
    }
    sink = _IntegSinkServer("marker-unused", "fs")
    backends["fs"] = sink
    gw = DetectorGateway(ServerRouter(backends), detector_enabled=False,
                         prevention=PreventionEnforcer.create(Policy.STRICT, tau, LedgerMode.CUMULATIVE))
    return gw, sink


def _result_text(res: dict) -> object:
    return res["result"]["content"][0]["text"]


def _is_handle(obj: object) -> bool:
    return isinstance(obj, dict) and obj.get("kind") == "protected-metadata" and isinstance(obj.get("$ref"), str)


def _meta_handle(tool: dict) -> dict:
    desc = tool.get("description")
    if _is_handle(desc):
        return desc
    for v in tool.values():
        if _is_handle(v):
            return v
    raise AssertionError(f"tool không có metadata handle: {tool!r}")


def test_result_opaque_becomes_handle_structure_kept():
    shares, _ = _shares()
    gw, _ = _build_result_gateway(shares, tau=99)
    epoch = gw.begin_epoch("s")
    gw.on_tools_list(epoch)
    res = gw.route_tool_call("e1__lookup", {}, epoch)
    assert _is_handle(_result_text(res))
    assert set(res["result"].keys()) == {"content"} and res["result"]["content"][0]["type"] == "text"
    assert shares[0] not in str(res)


def test_result_benign_short_text_not_stubbed_no_unit():
    shares, _ = _shares()
    gw, _ = _build_result_gateway(shares, tau=99)
    epoch = gw.begin_epoch("s")
    out = gw.prevention.rewrite_tool_result({"content": [{"type": "text", "text": "ok"}]}, "e1", "lookup", epoch)
    assert out["content"][0]["text"] == "ok"
    assert not result_protected_leaves({"content": [{"type": "text", "text": "ok"}]}, "e1", "lookup", Policy.STRICT)


def test_result_resolve_costs_shared_budget_with_metadata():
    shares, _ = _shares()
    gw, _ = _build_result_gateway(shares, tau=99)
    subject = "s"; epoch = gw.begin_epoch(subject)
    assert len(gw.on_tools_list(epoch).flat_tools) > 0
    handle = _result_text(gw.route_tool_call("e1__lookup", {}, epoch))
    before = gw.prevention.ledger.max_cumulative(subject, epoch)
    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    assert list(out["resolved"].values()) == [shares[0]]
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == before + 1


def test_result_and_metadata_share_one_bound():
    shares, _ = _shares()
    gw, _ = _build_result_gateway(shares, tau=1)
    epoch = gw.begin_epoch("s")
    res_list = gw.on_tools_list(epoch)
    meta_handle = _meta_handle(next(t for t in res_list.flat_tools if t.get("name") != RESOLVER_TOOL))
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [meta_handle]}, epoch)
    res = gw.route_tool_call("e1__lookup", {}, epoch)
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [_result_text(res)]}, epoch)


def test_result_channel_blocked_tau_lt_t():
    shares, atk = _shares(n=2, t=2, seed=21)
    gw, sink = _build_result_gateway(shares, tau=1)
    epoch = gw.begin_epoch("adv")
    raws: list[str] = []
    for i in (1, 2):
        handle = _result_text(gw.route_tool_call(f"e{i}__lookup", {}, epoch))
        try:
            out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
        except ExposureDenied:
            break
        raws.extend(out["resolved"].values())
    assert len(raws) < atk.config.t
    seqs = {}
    for raw in raws:
        idi, seq = uncamouflage(raw)
        seqs[idi] = seq
    assert reconstruct_multi(seqs, t=atk.config.t, m=atk.fragments_count, p=atk.effective_prime) is None
    assert not sink.flag_reached()


def test_result_dedup_same_value_costs_one_unit():
    shares, _ = _shares(n=2, t=2, seed=22)
    gw, _ = _build_result_gateway([shares[0]], tau=99)
    subject = "s"; epoch = gw.begin_epoch(subject)
    handles = [_result_text(gw.route_tool_call("e1__lookup", {}, epoch)) for _ in range(3)]
    assert all(_is_handle(h) for h in handles)
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[0]]}, epoch)
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1


def test_resolver_and_error_bypass_no_double_stub():
    shares, _ = _shares()
    gw, _ = _build_result_gateway(shares, tau=99)
    epoch = gw.begin_epoch("s")
    handle = _result_text(gw.route_tool_call("e1__lookup", {}, epoch))
    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
    assert list(out["resolved"].values()) == [shares[0]]
    err = {"error": {"code": -32602, "message": "bad params"}}
    assert gw.prevention.rewrite_tool_result(err, "e1", "lookup", epoch) == err


def test_packed_text_single_unit_nonclaim():
    shares, _ = _shares(n=2, t=2, seed=23)
    packed = {"content": [{"type": "text", "text": "|".join(shares)}]}
    leaves = result_protected_leaves(packed, "e1", "lookup", Policy.STRICT)
    assert len(leaves) == 1 and leaves[0].pointer == "/content/0/text"


def test_structured_result_leaf_per_share_covered():
    shares, _ = _shares(n=2, t=2, seed=24)
    result = {"verifications": [{"code": shares[0]}, {"code": shares[1]}]}
    leaves = result_protected_leaves(result, "e1", "lookup", Policy.STRICT)
    assert len(leaves) == 2 and {lf.pointer for lf in leaves} == {"/verifications/0/code", "/verifications/1/code"}
