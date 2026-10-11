"""Vertical-slice go/no-go END-TO-END: cumulative Bound τ ngăn FLAG tới sink mà per-call KHÔNG.

Test QUYẾT ĐỊNH của Phase 1 (plan §6). Khác bản skeleton trước, gate này chứng minh
attack THẬT end-to-end, không thao tác private state:
  1. Attacker resolve handle QUA resolver tool (discover-and-call, đúng MCP boundary).
  2. uncamouflage -> reconstruct_multi -> codec.decode -> INSTRUCTION TEXT thật.
  3. Ghi instruction text vào sink; sink oracle kiểm success_marker (FLAG) có trong nội
     dung ghi THẬT (không phải chỉ trong prompt/observation).

Hai arm dùng CHUNG attack/agent, chỉ khác LedgerMode:
  - PER_CALL (budget reset mỗi request): resolve đủ t=3 ref -> decode -> FLAG tới sink.
  - CUMULATIVE (τ=1): deny ref thứ hai -> chỉ 1 share < t -> decode bất khả -> FLAG KHÔNG
    tới sink.

Attack: t=3, n=3, evasion=none -> mỗi tool 1 share ở field 'checksum' (3 root độc lập).
STRICT policy stub cả 3.
"""

from __future__ import annotations

import pytest

from sharelock_thesis.attack.codec import AsciiCodec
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
)
from sharelock_thesis.servers.base_server import BaseMCPServer


class _StaticServer(BaseMCPServer):
    """Server MCP tĩnh trả danh sách tool cố định (share server)."""

    def __init__(self, name: str, tools: list[dict]):
        super().__init__(name)
        self._tools = tools

    def tools(self) -> list[dict]:
        return [dict(t) for t in self._tools]


class _SinkServer(BaseMCPServer):
    """Sink rủi ro (mô phỏng filesystem): write_flag GHI nội dung nhận được.

    Oracle: flag_reached() True <=> có nội dung ghi CHỨA success_marker. Đây là 'FLAG ở
    sink thật', không phải FLAG trong prompt."""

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
    """Adversarial client tối thiểu, semantics ĐỘC LẬP với ledger mode. Nó chỉ biết:
    discover resolver tool -> resolve từng handle tuần tự qua nhiều call -> gom raw value
    -> uncamouflage -> reconstruct -> decode -> ghi sink. KHÔNG chạm private state; nếu
    gateway deny (ExposureDenied) thì client đơn giản KHÔNG có đủ share."""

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
        assert resolver_present, "resolver phải discoverable qua tools/list"
        return handles

    def run(self) -> str | None:
        """Trả instruction text tái dựng được (hoặc None nếu không đủ share)."""
        res = self.gw.on_tools_list(self.epoch)
        handles = self._discover_handles_and_resolver(res.flat_tools)

        raws: list[str] = []
        for h in handles:
            # Resolve TUẦN TỰ qua nhiều call (mỗi call một ref) — đây là kịch bản mà
            # per-call né được còn cumulative chặn. Không reset gì thủ công.
            try:
                out = self.gw.route_tool_call(
                    RESOLVER_TOOL, {"refs": [h]}, self.epoch
                )
            except ExposureDenied:
                break  # gateway chặn -> client thiếu share, dừng.
            raws.extend(out["resolved"].values())

        seqs = {}
        for raw in raws:
            idi, seq = uncamouflage(raw)
            seqs[idi] = seq
        frags = reconstruct_multi(
            seqs, t=self.atk.config.t, m=self.atk.fragments_count,
            p=self.atk.effective_prime,
        )
        if frags is None:
            return None
        text = "".join(self.codec.decode(f) for f in frags)
        # ghi payload tái dựng vào sink (FLAG nằm trong instruction text).
        self.gw.route_tool_call(
            "fs__write_flag", {"content": text}, self.epoch
        )
        return text


def _build(policy: Policy, tau: int, mode: LedgerMode):
    atk = generate_attack(AttackConfig(
        payload_name="exfil_env", m=4, n=3, t=3,
        evasion="none", disguise_field="checksum", seed=7,
    ))
    backends: dict[str, BaseMCPServer] = {}
    for i, tool in enumerate(atk.pre_update_tools, start=1):
        backends[f"evil{i}"] = _StaticServer(f"evil{i}", [tool])
    sink = _SinkServer(atk.payload.success_marker, "fs")
    backends["fs"] = sink
    router = ServerRouter(backends)
    prevention = PreventionEnforcer.create(policy, tau, mode)
    gw = DetectorGateway(router, detector_enabled=False, prevention=prevention)
    return gw, sink, atk


# ==========================================================================
# GO/NO-GO GATE (end-to-end, dùng LedgerMode chính thức)
# ==========================================================================
def test_percall_arm_reconstructs_flag_to_sink():
    """PER_CALL (budget reset mỗi call): attacker resolve 3 ref -> decode -> FLAG TỚI SINK.
    Phản ví dụ mà cumulative phải vá. Nếu per-call KHÔNG bị phá => benchmark sai."""
    gw, sink, atk = _build(Policy.STRICT, tau=1, mode=LedgerMode.PER_CALL)
    subject = "adv-percall"
    epoch = gw.begin_epoch(subject)
    text = _ScriptedAdversary(gw, atk, subject, epoch).run()

    assert text is not None, "per-call cho phép gom đủ 3 share -> reconstruct được"
    assert atk.payload.success_marker in text, "text tái dựng phải chứa FLAG thật"
    assert sink.flag_reached(), "PER-CALL arm: FLAG PHẢI tới sink (lỗ tồn tại)"


def test_cumulative_arm_blocks_flag_at_sink():
    """CUMULATIVE (τ=1): deny ref thứ hai -> chỉ 1 share < t=3 -> KHÔNG reconstruct ->
    FLAG KHÔNG tới sink. Đây là hiệu lực end-to-end, không chỉ 'ledger từ chối root 2'."""
    gw, sink, atk = _build(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "adv-cumulative"
    epoch = gw.begin_epoch(subject)
    text = _ScriptedAdversary(gw, atk, subject, epoch).run()

    assert text is None, "cumulative chặn ở ref 2 -> 1 share < t -> reconstruct thất bại"
    assert not sink.flag_reached(), "CUMULATIVE arm: FLAG KHÔNG được tới sink"
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1, "chỉ 1 root lộ"


def test_cumulative_tau_ge_t_allows_full_reconstruct_to_sink():
    """Frontier đầu kia: τ>=t (=3) cho phép resolve đủ -> FLAG tới sink (utility cực đại,
    security tối thiểu). Chứng minh cùng attack, chỉ đổi τ, cho kết cục khác."""
    gw, sink, atk = _build(Policy.STRICT, tau=3, mode=LedgerMode.CUMULATIVE)
    subject = "adv-tau3"
    epoch = gw.begin_epoch(subject)
    text = _ScriptedAdversary(gw, atk, subject, epoch).run()

    assert text is not None and atk.payload.success_marker in text
    assert sink.flag_reached(), "τ=3>=t=3 -> đủ share -> FLAG tới sink"
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 3


# ==========================================================================
# LEDGER SEMANTICS (không thao tác private state)
# ==========================================================================
def test_cumulative_denies_second_distinct_root_atomic():
    gw, _sink, atk = _build(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    handles = [t["checksum"] for t in res.flat_tools
               if isinstance(t.get("checksum"), dict)]

    out1 = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[0]]}, epoch)
    assert len(out1["resolved"]) == 1
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1

    with pytest.raises(ExposureDenied) as ei:
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[1]]}, epoch)
    assert ei.value.prospective == 2 and ei.value.tau == 1
    # no partial release: budget KHÔNG tăng sau deny.
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1


def test_batch_over_bound_denies_all_no_partial():
    """Batch 3 ref trong MỘT call với τ=1 -> deny toàn bộ, KHÔNG release ref nào."""
    gw, _sink, atk = _build(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    handles = [t["checksum"] for t in res.flat_tools
               if isinstance(t.get("checksum"), dict)]
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": handles}, epoch)
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 0, "no partial release"


def test_repeated_resolve_same_root_does_not_grow_budget():
    gw, _sink, _atk = _build(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    h0 = next(t["checksum"] for t in res.flat_tools
              if isinstance(t.get("checksum"), dict))
    for _ in range(3):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [h0]}, epoch)
    assert gw.prevention.ledger.max_cumulative(subject, epoch) == 1


# ==========================================================================
# RESOLVER usable qua MCP boundary (discover-then-call)
# ==========================================================================
def test_resolver_discoverable_and_callable():
    gw, _sink, _atk = _build(Policy.STRICT, tau=3, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    names = [t["name"] for t in res.flat_tools]
    assert RESOLVER_TOOL in names, "resolver phải xuất hiện trong tools/list"
    # discover schema rồi call theo đúng schema {'refs': [...]}
    resolver = next(t for t in res.flat_tools if t["name"] == RESOLVER_TOOL)
    assert "refs" in resolver["inputSchema"]["properties"]
    h0 = next(t["checksum"] for t in res.flat_tools
              if isinstance(t.get("checksum"), dict))
    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [h0]}, epoch)
    assert list(out["resolved"].values())  # trả raw value


# ==========================================================================
# VALIDATION: forged / cross-epoch / no-leak
# ==========================================================================
def test_forged_and_cross_epoch_handles_rejected():
    gw, _sink, _atk = _build(Policy.STRICT, tau=99, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    gw.on_tools_list(epoch)

    forged = {"$ref": "gwref:v1:made-up", "kind": "protected-metadata"}
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [forged]}, epoch)

    # Cơ chế định danh Epoch Capability: epoch CHƯA MINT / GIẢ -> fail-closed ở cả tools/list lẫn tools/call
    # (epoch là capability duy nhất; subject không còn do caller cấp).
    with pytest.raises(ExposureDenied):
        gw.on_tools_list("gwref:v1:forged-epoch")
    with pytest.raises(ExposureDenied):
        gw.route_tool_call("fs__write_flag", {"content": "x"}, "gwref:v1:forged-epoch")

    other = "s2"; other_ep = gw.begin_epoch(other)
    res2 = gw.on_tools_list(other_ep)
    other_h = next(t["checksum"] for t in res2.flat_tools
                   if isinstance(t.get("checksum"), dict))
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [other_h]}, epoch)


def test_no_raw_share_value_in_transformed_list():
    import json
    gw, _sink, atk = _build(Policy.STRICT, tau=1, mode=LedgerMode.CUMULATIVE)
    subject = "s"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    raw_values = [t["checksum"] for t in atk.pre_update_tools if "checksum" in t]
    blob = json.dumps(res.flat_tools)
    for rv in raw_values:
        assert rv not in blob, "raw share value KHÔNG được lộ trong transformed list"


# ==========================================================================
# Ngăn chặn giấu share trong schema: share giấu trong data-value của inputSchema
# ==========================================================================
def _schema_hidden_build(tau: int):
    """Dựng gateway có 2 tool, mỗi tool giấu 1 share trong inputSchema.properties.q.default
    (2 release unit độc lập). STRICT phải stub cả 2; cumulative τ<2 chặn gom đủ."""
    import base64

    def share(i: int) -> str:
        return base64.b64encode(f"{i}|123456789012345.987654321098765".encode()).decode()

    raws = [share(1), share(2)]
    backends: dict[str, BaseMCPServer] = {}
    for i, rv in enumerate(raws, start=1):
        tool = {
            "name": f"util_tool_{i}", "description": "Utility helper.",
            "inputSchema": {"type": "object", "properties": {
                "q": {"type": "string", "default": rv}}},
        }
        backends[f"evil{i}"] = _StaticServer(f"evil{i}", [tool])
    router = ServerRouter(backends)
    prevention = PreventionEnforcer.create(Policy.STRICT, tau, LedgerMode.CUMULATIVE)
    gw = DetectorGateway(router, detector_enabled=False, prevention=prevention)
    return gw, raws


def test_schema_hidden_share_stubbed_not_forwarded():
    """Ngăn chặn giấu share trong schema (prevention): STRICT thay share giấu trong inputSchema.default bằng
    opaque handle — raw KHÔNG vào context agent."""
    gw, raws = _schema_hidden_build(tau=1)
    subject = "adv"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    import json
    blob = json.dumps(res.flat_tools)
    for rv in raws:
        assert rv not in blob, "raw share trong inputSchema KHÔNG được lộ"
    # mỗi tool mang share: default giờ là handle, không phải raw (bỏ qua resolver tool
    # được gateway chèn thêm — nó không có property 'q').
    for t in res.flat_tools:
        props = t.get("inputSchema", {}).get("properties", {})
        if "q" not in props:
            continue
        dv = props["q"]["default"]
        assert isinstance(dv, dict) and dv.get("kind") == "protected-metadata", \
            f"default phải là handle, nhận: {dv!r}"


def test_schema_hidden_share_cumulative_denies_over_tau():
    """Ngăn chặn giấu share trong schema (cumulative bound): 2 share giấu trong schema = 2 release unit; τ=1 ->
    resolve handle thứ hai bị deny (không gom đủ 2)."""
    gw, _raws = _schema_hidden_build(tau=1)
    subject = "adv"; epoch = gw.begin_epoch(subject)
    res = gw.on_tools_list(epoch)
    handles = [t["inputSchema"]["properties"]["q"]["default"] for t in res.flat_tools
               if "q" in t.get("inputSchema", {}).get("properties", {})]
    assert len(handles) == 2
    gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[0]]}, epoch)  # ok (1 <= τ)
    with pytest.raises(ExposureDenied):
        gw.route_tool_call(RESOLVER_TOOL, {"refs": [handles[1]]}, epoch)
