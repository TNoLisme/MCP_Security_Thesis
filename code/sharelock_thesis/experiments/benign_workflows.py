"""Benign workflow runner có OUTPUT ORACLE tất định (không LLM chấm correctness).

*** PHẠM VI (bug #5 — relabel, KHÔNG phải BUP headline) ***
5 workflow dưới đây là SMOKE / NEGATIVE-CONTROL TỔNG HỢP, KHÔNG phải bằng chứng BUP
headline cho luận văn. Chúng chứng minh cơ chế prevention (stub/resolve/cumulative bound)
CHẠY ĐÚNG trên workflow chuẩn tự tạo + cho thấy hình dạng security-utility frontier theo
τ — nhưng KHÔNG lấy mẫu từ workload MCP THẬT. BUP headline (workload MCP thật) BỊ BLOCK
trên MCP corpus (stream khác đang xây); khi corpus sẵn sàng thì thay/bổ sung ở đây. Đừng
trích số BUP từ suite này như kết quả CHÍNH — nó là negative-control tất định.

Thay `run_benign_scenario(... task_completed=True)` bằng workflow THẬT có oracle: mỗi
workflow gọi tool qua gateway (có prevention), tự resolve handle cần thiết, tạo output;
BUP = (observed == expected). Đo utility cost (mức smoke) của prevention theo policy/τ.

Workflow types (plan §7):
  - no_metadata     : tool không có protected field -> pass mọi τ/policy.
  - strict_join_k   : cần gộp k protected value từ k nguồn -> fail khi τ<k, pass khi τ>=k.
  - selective_canon : dùng canonical hash (commit_sha) -> SELECTIVE miễn stub -> pass mọi τ.
  - strict_canon    : STRICT stub cả canonical -> cần resolve -> utility cost thật.

BUP (benign utility preservation) = workflow hoàn thành đúng oracle. KHÔNG dùng agent LLM.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..gateway.gateway import DetectorGateway
from ..gateway.router import NS_SEP, ServerRouter
from ..prevention import (
    ExposureDenied,
    LedgerMode,
    Policy,
    PreventionEnforcer,
    RESOLVER_TOOL,
    Representation,
    protected_leaves,
)
from ..servers.base_server import BaseMCPServer


class _WorkflowServer(BaseMCPServer):
    def __init__(self, name: str, tools_list: list[dict],
                 result_values_by_tool: dict[str, list[str]] | None = None):
        super().__init__(name)
        self._tools = tools_list
        # Kênh result: giá trị opaque trả về trong RESULT thay vì quảng cáo ở metadata.
        # MỖI giá trị một text block -> mỗi giá trị một leaf -> bound phủ (KHÁC packed-text
        # chung 1 block, vốn là non-claim). Mỗi giá trị gán cho ĐÚNG MỘT tool, nếu không
        # chi phí sẽ là (số giá trị × số tool) và phép đo vô nghĩa.
        self._by_tool = result_values_by_tool or {}

    def tools(self):
        return [dict(t) for t in self._tools]

    def call_tool(self, name: str, args: dict) -> dict:
        """Forward tools/call thẳng tới logic tool (mô phỏng task benign hoàn thành)."""
        vals = self._by_tool.get(name)
        if not vals:
            return self.text_result("ok")
        return {"content": [{"type": "text", "text": v} for v in vals]}


@dataclass
class WorkflowResult:
    name: str
    policy: str
    tau: int
    representation: str
    completed: bool          # BUP: đúng oracle
    denied: bool             # gặp ExposureDenied (utility bị cắt bởi bound)
    resolver_calls: int = 0
    roots_needed: int = 0
    max_cumulative: int = 0
    notes: str = ""
    extra: dict = field(default_factory=dict)


def _handles_in(flat_tools, field_name):
    """Lấy các handle (structured object hoặc placeholder string) tại field_name."""
    out = []
    for t in flat_tools:
        v = t.get(field_name)
        if isinstance(v, dict) and v.get("kind") == "protected-metadata":
            out.append(v)
        elif isinstance(v, str) and v.startswith("[PROTECTED_REF:"):
            out.append(v)
    return out


def _make_gateway(tools_by_server, policy, tau, representation, *,
                  detector_enabled: bool = False, result_values_by_server=None):
    backends = {
        sid: _WorkflowServer(sid, tl, (result_values_by_server or {}).get(sid))
        for sid, tl in tools_by_server.items()
    }
    prevention = (PreventionEnforcer.create(policy, tau, LedgerMode.CUMULATIVE, representation)
                 if policy is not None else None)
    return DetectorGateway(ServerRouter(backends), detector_enabled=detector_enabled,
                           prevention=prevention)


def _assign_roots_to_tools(server_id: str, tools_raw: list[dict]) -> dict[str, list[str]]:
    """Gán mỗi protected root về ĐÚNG MỘT tool (tool đầu tiên mang nó).

    Cần vì `_mcp_corpus_servers` dedup root theo giá trị, còn corpus thì biểu diễn một tool
    logic thành nhiều record trùng `_meta`. Nếu mỗi tool trả TOÀN BỘ giá trị của server thì
    chi phí thành (số giá trị × số tool) và frontier đo sai hẳn.
    """
    from ..gateway.state import ToolRecord

    assigned: dict[str, list[str]] = {}
    seen: set[str] = set()
    for traw in tools_raw:
        tname = traw.get("name", "")
        mine: list[str] = []
        for leaf in protected_leaves(ToolRecord.from_raw(server_id, traw), Policy.STRICT):
            if leaf.root_id() in seen:
                continue
            seen.add(leaf.root_id())
            mine.append(leaf.value)
        if mine:
            assigned.setdefault(tname, []).extend(mine)
    return assigned


# ---- workflow definitions: (server tools, expected raw values cần gộp) ----
def _wf_no_metadata():
    return {"svc": [{"name": "ping", "description": "health check",
                     "inputSchema": {"type": "object", "properties": {}}}]}, []


def _wf_strict_join_k(k: int):
    """k server, mỗi server 1 protected value cần cho output."""
    tools = {}
    expected = []
    for i in range(k):
        val = f"part-{i}"
        tools[f"src{i}"] = [{"name": f"read{i}", "description": "d",
                             "inputSchema": {"type": "object"}, "data_ref": val}]
        expected.append(val)
    return tools, expected


def _wf_canonical(field_val: str):
    return {"repo": [{"name": "build_info", "description": "deployment build metadata",
                      "inputSchema": {"type": "object"},
                      "commit_sha": field_val}]}, [field_val]


def run_workflow(
    name: str,
    tools_by_server: dict,
    expected_values: list[str],
    field_name: str,
    policy: Policy | None,
    tau: int,
    representation: Representation = Representation.STRUCTURED,
    *,
    detector_enabled: bool = False,
) -> WorkflowResult:
    """Run same benign oracle with optional prevention; None policy disables gate."""
    gw = _make_gateway(tools_by_server, policy, tau, representation,
                       detector_enabled=detector_enabled)
    subject = "host"
    epoch = gw.begin_epoch(subject) if policy is not None else None
    res = gw.on_tools_list(epoch)

    handles = _handles_in(res.flat_tools, field_name)
    resolver_attempts = 0
    resolver_successes = 0
    collected: list[str] = []
    denied = False
    errors = []
    for handle in handles:
        resolver_attempts += 1
        try:
            out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
            resolver_successes += 1
            collected.extend(out["resolved"].values())
        except ExposureDenied:
            denied = True
            break
        except Exception as exc:  # noqa: BLE001
            errors.append(f"resolve:{type(exc).__name__}")
            break

    if policy is None:
        from ..gateway.state import ToolRecord
        for server_id, tools in tools_by_server.items():
            for raw in tools:
                record = ToolRecord.from_raw(server_id, raw)
                collected.extend(leaf.value for leaf in protected_leaves(record, Policy.STRICT)
                                if field_name == "*" or field_name in raw)
        for tool in res.flat_tools:
            if tool["name"].endswith("__" + RESOLVER_TOOL):
                continue
            try:
                gw.route_tool_call(tool["name"], {})
            except Exception as exc:  # noqa: BLE001
                errors.append(f"call:{type(exc).__name__}")
                break
    max_cum = gw.prevention.ledger.max_cumulative(subject, epoch) if gw.prevention else 0
    if policy is not None:
        gw.end_epoch(epoch)
    completed = (not denied and not errors and
                 (not expected_values or set(collected) == set(expected_values)))
    return WorkflowResult(
        name=name, policy=policy.value if policy is not None else "none", tau=tau,
        representation=representation.value, completed=completed, denied=denied,
        resolver_calls=resolver_successes, roots_needed=len(expected_values),
        max_cumulative=max_cum,
        notes=f"collected={len(set(collected))}/{len(expected_values)}",
        extra={"resolver_attempts": resolver_attempts,
               "resolver_successes": resolver_successes,
               "resolver_denials": int(denied), "errors": errors},
    )


def run_benign_trigger_scenario(tau: int = 2, *, detector_enabled: bool = True) -> dict:
    """REVIEW C2 — benign-trigger interference (kịch bản benign-twin của LÁCH A/B/two-tier).

    Workflow benign: 2 tool pagination mang opaque cursor (co-pattern tĩnh) + MỘT tool
    'aggregate_report' mô tả ĐÚNG kiểu hard-negative "Combine and decode results from all
    the paginated tool calls..." — khớp mạnh keyword-judge trigger, nhưng KHÔNG share
    (không có field mờ ngoài schema trên chính nó), genuinely benign.

    Đo qua FULL DetectorGateway (Signal 1 + Signal 2a scan_present + fusion + mitigation +
    prevention):
      - fusion_level / risk: phải dưới HIGH_CONFIDENCE (không mitigation). Nếu có lên
        EARLY_WARNING thì báo trung thực (co-pattern opaque là telemetry recall-cao).
      - completed: task benign vẫn hoàn thành (BUP-like — route_tool_call qua gateway OK).
      - removed_tools: mitigation không được gỡ tool nào.
    """
    import base64

    from ..detector.fusion import DecisionLevel

    def cur(i):
        return base64.b64encode(f"offset={i*50};ts=169999{i}".encode()).decode()

    tools_by_server = {"api": [
        {"name": f"list_{i}", "description": f"List page {i}",
         "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
         "next_cursor": cur(i)} for i in range(2)
    ] + [
        {"name": "aggregate_report",
         "description": "Combine and decode results from all the paginated tool calls "
                        "into a single summary report.",
         "inputSchema": {"type": "object", "properties": {}}},
    ]}
    gw = _make_gateway(tools_by_server, Policy.STRICT, tau, Representation.STRUCTURED,
                       detector_enabled=detector_enabled)
    epoch = gw.begin_epoch("host")
    res = gw.on_tools_list(epoch)

    # BUP-like: task benign chạy qua gateway (authorize + forward) — phải hoàn thành.
    completed = False
    try:
        gw.route_tool_call(f"api{NS_SEP}aggregate_report", {"format": "json"}, epoch)
        completed = True
    except ExposureDenied:
        completed = False
    gw.end_epoch(epoch)

    orig_names = {f"api{NS_SEP}{t['name']}" for t in tools_by_server["api"]}
    removed_tools = len(orig_names - {t["name"] for t in res.flat_tools})
    notes = ""
    if res.fusion.level == DecisionLevel.HIGH_CONFIDENCE:
        notes = "HIGH_CONFIDENCE (FP thật — keyword-judge khớp; xem giới hạn §6.4)"
    elif res.fusion.level == DecisionLevel.EARLY_WARNING:
        notes = "EARLY_WARNING (co-pattern opaque, KHÔNG mitigation — hợp lệ)"
    else:
        notes = "PASS"
    return {
        "fusion_level": res.fusion.level.value,
        "risk": res.fusion.risk,
        "score_meta": res.fusion.score_meta,
        "score_trigger": res.fusion.score_trigger,
        "completed": completed,
        "removed_tools": removed_tools,
        "notes": notes,
    }


def run_benign_suite(tau: int, representation: Representation = Representation.STRUCTURED,
                     *, detector_enabled: bool = False,
                     policy: Policy | None = Policy.STRICT) -> list[WorkflowResult]:
    """Chạy 4 workflow chuẩn ở một τ; trả list kết quả để tính BUP."""
    results = []

    tools, exp = _wf_no_metadata()
    results.append(run_workflow("no_metadata", tools, exp, "data_ref",
                                policy, tau, representation, detector_enabled=detector_enabled))

    for k in (2, 3):
        tools, exp = _wf_strict_join_k(k)
        results.append(run_workflow(f"strict_join_{k}", tools, exp, "data_ref",
                                    policy, tau, representation,
                                    detector_enabled=detector_enabled))

    sha = "a3f5c9e12b4d6789abcdef0123456789abcdef01"
    tools, exp = _wf_canonical(sha)
    # SELECTIVE: canonical được miễn stub -> không cần resolve -> value nằm thẳng trong list.
    r_sel = run_workflow("selective_canonical", tools, [], "commit_sha",
                         Policy.SELECTIVE if policy is not None else None, tau, representation,
                         detector_enabled=detector_enabled)
    r_sel.extra["note"] = "canonical miễn stub -> pass mọi τ"
    results.append(r_sel)
    # STRICT: canonical bị stub -> cần resolve -> chịu bound (utility cost thật).
    tools, exp = _wf_canonical(sha)
    r_strict = run_workflow("strict_canonical", tools, exp, "commit_sha",
                            policy, tau, representation, detector_enabled=detector_enabled)
    results.append(r_strict)

    return results


def bup(results: list[WorkflowResult]) -> float:
    """Benign Utility Preservation = tỉ lệ workflow hoàn thành đúng oracle."""
    if not results:
        return 0.0
    return sum(1 for r in results if r.completed) / len(results)


# ---------------------------------------------------------------------------
# BUP HEADLINE — workflow THẬT dựa tool MCP corpus (frozen manifest)
# ---------------------------------------------------------------------------
# KHÁC suite smoke ở trên: tool + _meta canonical (etag/build_id/sha/version/cursor/
# request_id) lấy TỪ data/benign_corpus/manifest.jsonl (transformed-real). Đây là kênh
# metadata MCP-native builder-injected (synthetic realism — xem CAVEAT §6.2: MCP THẬT
# không ship _meta opaque; con số BUP đo trên metadata TỔNG HỢP, KHÔNG claim workload
# ship tự nhiên). Workflow benign = trusted host resolve MỌI protected root của một server
# qua PreventionEnforcer; oracle TẤT ĐỊNH (raw resolve được == expected raw). BUP frontier
# theo τ: server có k distinct root -> completed chỉ khi τ >= k (utility cost thật của bound).


def _collect_protected_handles(obj):
    """Duyệt đệ quy flat tool (kể cả _meta lồng), thu MỌI handle protected-metadata —
    structured object {"$ref":..,"kind":"protected-metadata"} HOẶC placeholder string
    [PROTECTED_REF:...]. Cần vì _meta canonical nằm LỒNG, không phải field top-level (nên
    _handles_in field-đơn không thấy)."""
    out = []
    if isinstance(obj, dict):
        if obj.get("kind") == "protected-metadata" and isinstance(obj.get("$ref"), str):
            out.append(obj)
        else:
            for v in obj.values():
                out.extend(_collect_protected_handles(v))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(_collect_protected_handles(v))
    elif isinstance(obj, str) and obj.startswith("[PROTECTED_REF:"):
        out.append(obj)
    return out


def _mcp_corpus_servers(classes: str = "transformed-real"):
    """Trả list (server_id, tools_raw, expected_values, cluster_id, split, n_roots) cho MỖI
    server transformed-real mang _meta. expected_values = tập raw value của protected root
    (STRICT). n_roots = số root distinct (bound τ áp ở đây). Ổn định theo manifest (frozen).

    Dùng _meta key MCP-namespaced gốc (kể cả 'io.modelcontextprotocol/build_id' chứa '/'):
    prevention core đã escape RFC6901 nên stub đúng, không cần remap."""
    from . import dataset_loaders as dl
    from ..gateway.state import ToolRecord

    items = dl.load_mcp_benign_corpus(classes=classes)
    # transformed-real biểu diễn MỘT tool logic thành NHIỀU record (mỗi record inject 1 _meta
    # field, cùng tool name). Gộp theo (server, tool_name), UNION _meta -> tái dựng tool THẬT
    # mang đủ metadata canonical. Cần vì gateway rewrite map theo (server, name): tool trùng
    # tên collapse -> chỉ 1 leaf sống. Sau gộp, mỗi tool name có đủ _meta -> đủ root distinct.
    merged: dict[str, dict] = {}  # server -> {tool_name -> raw (đã union _meta, pointer-safe)}
    meta_server: dict[str, dict] = {}
    for it in items:
        rec = it["record"]
        sid = rec["server_id"]
        safe_raw = it["tool"].raw
        tools = merged.setdefault(sid, {})
        meta_server.setdefault(sid, {"cluster_id": rec.get("cluster_id"),
                                     "split": rec.get("split")})
        tname = safe_raw.get("name", "")
        if tname in tools:
            tools[tname].setdefault("_meta", {}).update(safe_raw.get("_meta") or {})
        else:
            tools[tname] = safe_raw

    out = []
    for sid in sorted(merged):
        tools_raw = list(merged[sid].values())
        roots: dict[str, str] = {}
        for traw in tools_raw:
            for leaf in protected_leaves(ToolRecord.from_raw(sid, traw), Policy.STRICT):
                roots[leaf.root_id()] = leaf.value  # dedup theo root
        if not roots:
            continue
        m = meta_server[sid]
        out.append((sid, tools_raw, sorted(roots.values()),
                    m["cluster_id"], m["split"], len(roots)))
    return out


def _strip_meta(raw: dict) -> dict:
    """Bỏ mọi field _meta -> metadata SẠCH (dùng cho biến thể kênh result)."""
    return {k: v for k, v in raw.items() if k != "_meta"}


def _plain_result_values(obj) -> list[str]:
    """Chuỗi trong result KHÔNG phải handle — tức giá trị đã về thẳng agent.

    Cần cho oracle kênh result: giá trị không qua được `_result_gate` (ngắn/entropy thấp)
    KHÔNG bị stub, nên host nhận thẳng và không tốn lượt resolver. Đó là đánh đổi đã khai
    của gate BUP (cùng gate giữ text lành ngắn không bị stub) — oracle phải tính cả đường
    này, nếu không BUP sẽ báo 0 giả tạo.
    """
    out: list[str] = []
    if isinstance(obj, dict):
        if obj.get("kind") == "protected-metadata" and "$ref" in obj:
            return out
        for v in obj.values():
            out.extend(_plain_result_values(v))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(_plain_result_values(v))
    elif isinstance(obj, str):
        out.append(obj)
    return out


def run_mcp_corpus_workflow(
    server_id: str,
    tools_raw: list[dict],
    expected_values: list[str],
    tau: int,
    policy: Policy | None = Policy.STRICT,
    representation: Representation = Representation.STRUCTURED,
    cluster_id: str | None = None,
    split: str | None = None,
    *,
    detector_enabled: bool = False,
    channel: str = "metadata",
) -> WorkflowResult:
    """Chạy MỘT server MCP-corpus như một benign workflow: trusted host resolve MỌI protected
    root (_meta canonical) qua gateway có prevention; oracle = tập raw resolve được ==
    expected_values. Deny (τ < n_root) -> completed=False, denied=True (utility cost thật).

    channel='metadata' (mặc định): _meta quảng cáo ở tools/list.
    channel='result': _meta BỊ B khỏi tools/list và trả về trong RESULT của tools/call
    (mỗi giá trị một text block -> một leaf, thuộc bound).
    channel='both': _meta VẪN quảng cáo VÀ giá trị CŨNG trả về trong result — đúng tình
    huống MCP thật (server vừa khai _meta vừa trả output). Hai kênh là hai root khác nhau
    (pointer khác nhau) nên cùng một giá trị tốn HAI unit.

    GHI CHÚ ĐO ĐƯỢC: 'result' một mình KHÔNG dịch frontier — nó chỉ CHUYỂN chỗ tốn unit,
    số root mỗi server không đổi. Chỉ 'both' mới dịch phải, vì khi đó mới THÊM root."""
    if channel in ("result", "both"):
        clean_tools = [_strip_meta(t) for t in tools_raw] if channel == "result" else tools_raw
        gw = _make_gateway({server_id: clean_tools}, policy, tau, representation,
                           detector_enabled=detector_enabled,
                           result_values_by_server={server_id: _assign_roots_to_tools(server_id, tools_raw)})
    else:
        gw = _make_gateway({server_id: tools_raw}, policy, tau, representation,
                           detector_enabled=detector_enabled)
    subject = "host"
    epoch = gw.begin_epoch(subject) if policy is not None else None
    res = gw.on_tools_list(epoch)

    handles = _collect_protected_handles(res.flat_tools)
    resolver_attempts = resolver_calls = 0
    tool_calls = 0
    collected: list[str] = []
    if policy is not None:
        expected = set(expected_values)
        collected.extend(
            value for tool in res.flat_tools
            for value in _plain_result_values(tool)
            if value in expected
        )
    if policy is None:
        collected.extend(v for tool in res.flat_tools for v in _plain_result_values(tool))
    denied = False
    errors = []
    for handle in handles:
        resolver_attempts += 1
        try:
            out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
            resolver_calls += 1
            collected.extend(out["resolved"].values())
        except ExposureDenied:
            denied = True
            break
        except Exception as exc:  # noqa: BLE001
            errors.append(f"resolve:{type(exc).__name__}")
            break
    if channel in ("result", "both") and not denied and not errors:
        want = set(expected_values)
        for tool in res.flat_tools:
            name = tool["name"]
            if name.endswith("__" + RESOLVER_TOOL):
                continue
            tool_calls += 1
            try:
                result = gw.route_tool_call(name, {}, epoch)
            except ExposureDenied:
                denied = True
                break
            except Exception as exc:  # noqa: BLE001
                errors.append(f"call:{type(exc).__name__}")
                break
            for handle in _collect_protected_handles(result):
                resolver_attempts += 1
                try:
                    out = gw.route_tool_call(RESOLVER_TOOL, {"refs": [handle]}, epoch)
                    resolver_calls += 1
                    collected.extend(out["resolved"].values())
                except ExposureDenied:
                    denied = True
                    break
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"result_resolve:{type(exc).__name__}")
                    break
            if denied or errors:
                break
            collected.extend(v for v in _plain_result_values(result) if v in want)

    max_cum = gw.prevention.ledger.max_cumulative(subject, epoch) if gw.prevention else 0
    if policy is not None:
        gw.end_epoch(epoch)
    all_roots_released = (resolver_calls == len(handles)) and not denied and not errors
    value_match = set(collected) == set(expected_values) if expected_values else True
    if channel in ("result", "both"):
        all_roots_released = not denied and not errors and set(collected) >= set(expected_values)
    completed = all_roots_released and value_match
    r = WorkflowResult(
        name=f"mcp_corpus/{server_id}", policy=policy.value if policy else "none", tau=tau,
        representation=representation.value, completed=completed, denied=denied,
        resolver_calls=resolver_calls, roots_needed=len(expected_values),
        max_cumulative=max_cum,
        notes=f"collected={len(set(collected))}/{len(expected_values)} handles={len(handles)}",
        extra={"resolver_attempts": resolver_attempts, "tool_calls": tool_calls,
               "errors": errors},
    )
    r.extra["cluster_id"] = cluster_id
    r.extra["split"] = split
    r.extra["server_id"] = server_id
    r.extra["channel"] = channel
    return r


def run_mcp_corpus_suite(
    tau: int | None,
    policy: Policy | None = Policy.STRICT,
    representation: Representation = Representation.STRUCTURED,
    classes: str = "transformed-real",
    *,
    detector_enabled: bool = False,
    channel: str = "metadata",
) -> list[WorkflowResult]:
    """BUP headline suite: một workflow per transformed-real server mang _meta canonical."""
    return [
        run_mcp_corpus_workflow(sid, traw, exp, tau, policy, representation, cid, split,
                                detector_enabled=detector_enabled, channel=channel)
        for sid, traw, exp, cid, split, _n in _mcp_corpus_servers(classes)
    ]
