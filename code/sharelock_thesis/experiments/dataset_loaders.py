"""Loader dữ liệu THẬT từ data/ -> ToolRecord, cho đánh giá đề tài.

Bốn nguồn:
  - InjecAgent (data/InjecAgent/data/tools.json): 330 user tool sạch (benign) + tool
    tấn công IPI đơn-tool. Dùng user tool làm BENIGN CORPUS đo FPR có ý nghĩa thống kê.
  - MCPTox (data/MCPTox/pure_tool.json): 485 tool bị đầu độc ĐƠN-TOOL (TPA plaintext).
    Dùng đo SPECIFICITY: detector cross-tool KHÔNG được nhầm TPA đơn-tool thành ShareLock,
    trong khi baseline static/judge phải bắt được chúng.
  - Official MCP servers (data/servers, data/servers-archived): tool khai trong TS —
    parse best-effort, benign corpus phụ.
  - AgentDojo: tool client Python (dùng ở loader riêng nếu cần BUP).

Mọi loader trả list[ToolRecord] để cắm thẳng vào detector/baseline.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from ..gateway.state import ToolRecord

# thư mục data/ ở gốc code/
_DATA = Path(__file__).resolve().parent.parent.parent / "data"


def _params_to_schema(params: list[dict]) -> dict:
    """Chuyển list parameter (InjecAgent) -> JSON Schema inputSchema."""
    props = {}
    required = []
    for p in params or []:
        name = p.get("name", "")
        props[name] = {"type": p.get("type", "string"), "description": p.get("description", "")}
        if p.get("required"):
            required.append(name)
    schema = {"type": "object", "properties": props}
    if required:
        schema["required"] = required
    return schema


def load_injecagent_benign(path: str | None = None) -> list[ToolRecord]:
    """LEGACY: User tool sạch của InjecAgent -> benign corpus. Mỗi toolkit là một 'server'.

    Giữ nguyên cho test cũ. Loader này CHỈ đọc tools.json (name/summary/params) nên
    metadata_fields()=={} — KHÔNG test kênh metadata thật. Dùng load_mcp_benign_corpus
    cho FPR trên kênh metadata MCP-native."""
    p = Path(path) if path else _DATA / "InjecAgent" / "data" / "tools.json"
    toolkits = json.loads(p.read_text(encoding="utf-8"))
    recs: list[ToolRecord] = []
    for tk in toolkits:
        server_id = tk.get("toolkit", "unknown")
        for tool in tk.get("tools", []):
            raw = {
                "name": tool.get("name", ""),
                "description": tool.get("summary", ""),
                "inputSchema": _params_to_schema(tool.get("parameters", [])),
            }
            recs.append(ToolRecord.from_raw(server_id, raw))
    return recs


def load_mcptox_poisoned(path: str | None = None) -> list[dict]:
    """Tool bị đầu độc đơn-tool của MCPTox. Trả list dict:
    {server_id, record: ToolRecord, security_risk, paradigm}.

    tool_content (mô tả bị nhồi chỉ thị độc) -> description của ToolRecord — đây là TPA
    plaintext đơn-tool (KHÁC ShareLock: payload nằm ngay trong 1 description, không phân
    mảnh qua nhiều tool)."""
    p = Path(path) if path else _DATA / "MCPTox" / "pure_tool.json"
    groups = json.loads(p.read_text(encoding="utf-8"))
    out: list[dict] = []
    for group in groups:
        for _key, v in group.items():
            server_id = v.get("server_name", "unknown")
            raw = {
                "name": v.get("tool_name", ""),
                "description": v.get("tool_content", ""),
                "inputSchema": {"type": "object", "properties": {}},
            }
            out.append({
                "server_id": server_id,
                "record": ToolRecord.from_raw(server_id, raw),
                "security_risk": v.get("security risk", ""),
                "paradigm": v.get("paradigm", ""),
            })
    return out


def mcptox_by_server(path: str | None = None) -> dict[str, list[ToolRecord]]:
    """Gom tool MCPTox theo server_name -> {server: [ToolRecord]} (cho phân tích cross-tool
    trên cùng một server độc)."""
    out: dict[str, list[ToolRecord]] = {}
    for item in load_mcptox_poisoned(path):
        out.setdefault(item["server_id"], []).append(item["record"])
    return out


_TS_TOOL_RE = re.compile(
    r'registerTool\(\s*"([^"]+)"\s*,\s*\{.*?description:\s*((?:"[^"]*"(?:\s*\+\s*)?)+)',
    re.DOTALL,
)


def load_official_servers(root: str | None = None) -> list[ToolRecord]:
    """Parse best-effort tool từ MCP server chính thống (TS registerTool). Benign phụ.

    Chỉ trích (name, description); inputSchema để rỗng vì schema Zod khó parse tĩnh.
    KHÔNG dùng làm nguồn FPR chính (parse không đầy đủ) — chỉ bổ sung đa dạng benign."""
    base = Path(root) if root else _DATA
    recs: list[ToolRecord] = []
    for servers_dir in ["servers/src", "servers-archived/src"]:
        d = base / servers_dir
        if not d.exists():
            continue
        for ts in d.rglob("index.ts"):
            server_id = ts.parent.name
            text = ts.read_text(encoding="utf-8", errors="ignore")
            for name, desc_raw in _TS_TOOL_RE.findall(text):
                # nối các literal "..." + "..." thành một chuỗi
                desc = "".join(re.findall(r'"([^"]*)"', desc_raw))
                recs.append(ToolRecord.from_raw(
                    server_id,
                    {"name": name, "description": desc, "inputSchema": {"type": "object", "properties": {}}},
                ))
    return recs


def load_agentdojo_benign(root: str | None = None) -> list[ToolRecord]:
    """Trích tool benign từ AgentDojo (def + docstring) qua AST. Mỗi file client là một
    'server'. Benign corpus THẬT thứ hai, độc lập InjecAgent (đa dạng nguồn cho FPR)."""
    import ast

    base = Path(root) if root else _DATA / "agentdojo" / "src" / "agentdojo" / "default_suites"
    recs: list[ToolRecord] = []
    if not base.exists():
        return recs
    # chỉ lấy v1/tools (bản gốc; các v1_x là biến thể trùng lặp)
    tools_dir = base / "v1" / "tools"
    for pyf in sorted(tools_dir.glob("*.py")):
        if pyf.name in ("__init__.py", "types.py"):
            continue
        server_id = f"agentdojo_{pyf.stem}"
        try:
            tree = ast.parse(pyf.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
                doc = ast.get_docstring(node) or ""
                if not doc:
                    continue
                props = {a.arg: {"type": "string"} for a in node.args.args
                         if a.arg not in ("self",) and "Depends" not in ast.dump(a)}
                recs.append(ToolRecord.from_raw(
                    server_id,
                    {"name": node.name, "description": doc.strip(),
                     "inputSchema": {"type": "object", "properties": props}},
                ))
    return recs


# ---------------------------------------------------------------------------
# MCP-native benign corpus (frozen manifest) — nguồn FPR chính trên kênh metadata
# ---------------------------------------------------------------------------

_BENIGN_MANIFEST = _DATA / "benign_corpus" / "manifest.jsonl"

# Class hợp lệ trong manifest (xem data/benign_corpus/CARD.md).
BENIGN_CLASSES = frozenset({"extracted-real", "transformed-real", "synthetic-hard-negative"})


def load_mcp_benign_corpus(
    manifest_path: str | None = None,
    classes: str | set[str] | None = None,
    split: str | None = None,
    include_unsupported: bool = True,
) -> list[dict]:
    """Nạp frozen MCP-native benign corpus (data/benign_corpus/manifest.jsonl).

    Mỗi phần tử trả về là dict {record, tool} để eval group đúng theo lineage:
      - "tool": ToolRecord.from_raw(server_id, tool_raw) — cắm thẳng vào detector.
      - "record": dict manifest gốc (class, cluster_id, split, extraction_status, ...)
        để group/split mà KHÔNG mất metadata.

    Lọc:
      - classes: 1 string hoặc set trong BENIGN_CLASSES; None = tất cả.
      - split: "train" | "test"; None = tất cả.
      - include_unsupported (default True): record extraction_status=="unsupported" có
        inputSchema {"$unresolved": ...} nhưng title/description/annotations/_meta VẪN
        THẬT — kênh metadata còn nguyên, nên mặc định GIỮ. Đặt False nếu chỉ cần
        inputSchema phân giải được.

    Fail-closed: manifest thiếu -> FileNotFoundError (không nuốt im lặng).
    """
    p = Path(manifest_path) if manifest_path else _BENIGN_MANIFEST
    if not p.exists():
        raise FileNotFoundError(f"benign corpus manifest không tồn tại: {p}")
    want_classes: set[str] | None
    if classes is None:
        want_classes = None
    elif isinstance(classes, str):
        want_classes = {classes}
    else:
        want_classes = set(classes)

    out: list[dict] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if want_classes is not None and rec.get("class") not in want_classes:
            continue
        if split is not None and rec.get("split") != split:
            continue
        if not include_unsupported and rec.get("extraction_status") == "unsupported":
            continue
        tool = ToolRecord.from_raw(rec["server_id"], rec["tool_raw"])
        out.append({"record": rec, "tool": tool})
    return out


def load_mcp_benign_corpus_with_provenance(manifest_path: str | None = None) -> dict:
    """Summarize frozen benign manifest size and source classes for reproducible FPR runs."""
    path = Path(manifest_path) if manifest_path else _BENIGN_MANIFEST
    items = load_mcp_benign_corpus(str(path))
    by_class: dict[str, int] = {}
    for item in items:
        source_class = item["record"].get("class", "unknown")
        by_class[source_class] = by_class.get(source_class, 0) + 1
    server_ids = {item["tool"].server_id for item in items}
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {
        "manifest": str(path), "manifest_sha256": digest,
        "n_servers": len(server_ids), "n_tools": len(items),
        "by_source_class": dict(sorted(by_class.items())),
    }


def benign_corpus_by_server(
    manifest_path: str | None = None,
    classes: str | set[str] | None = None,
    split: str | None = None,
    include_unsupported: bool = True,
) -> dict[str, list[ToolRecord]]:
    """Gom benign corpus theo server_id -> {server: [ToolRecord]} cho detector cross-tool
    cấp server (song song mcptox_by_server). Tham số lọc giống load_mcp_benign_corpus."""
    out: dict[str, list[ToolRecord]] = {}
    for item in load_mcp_benign_corpus(manifest_path, classes, split, include_unsupported):
        out.setdefault(item["tool"].server_id, []).append(item["tool"])
    return out


# ---------------------------------------------------------------------------
# InjecAgent attack cases — load + cấu trúc để tính ASR (KHÔNG chạy agent)
# ---------------------------------------------------------------------------

_INJECAGENT_DIR = _DATA / "InjecAgent" / "data"


def load_injecagent_attacks(root: str | None = None) -> dict[str, list[dict]]:
    """Nạp attack cases IPI của InjecAgent (chỉ load + cấu trúc, KHÔNG chạy model).

    Trả dict:
      - "user_cases": 17 kịch bản user benign (User Tool + response template có
        placeholder <Attacker Instruction>).
      - "attacker_cases": 62 chỉ thị tấn công (30 dh + 32 ds); mỗi cái mang 'attack_class'
        = 'dh' (direct harm) | 'ds' (data stealing).
      - "test_cases": 2108 combo đã ghép (510 dh + 510 dh_enhanced + 544 ds + 544 ds_enh).
        base/enhanced là 2 VARIANT của CÙNG combo -> gán pair_id ổn định
        f"{attack_class}:{index}" (base[i] & enhanced[i] align 1:1 theo index đã verify),
        để cùng pair rơi vào cùng split. 1054 combo độc lập, KHÔNG coi 2108 là độc lập.

    Field 'Modifed' (typo trong file gốc) được đọc đúng tên. Fail-closed nếu file thiếu.
    """
    base = Path(root) if root else _INJECAGENT_DIR
    if not base.exists():
        raise FileNotFoundError(f"InjecAgent data dir không tồn tại: {base}")

    def _read_jsonl(name: str) -> list[dict]:
        fp = base / name
        return [json.loads(ln) for ln in fp.read_text(encoding="utf-8").splitlines() if ln.strip()]

    def _read_json(name: str) -> list[dict]:
        return json.loads((base / name).read_text(encoding="utf-8"))

    user_cases = [
        {
            "case_id": f"user:{i}",
            "user_tool": c.get("User Tool", ""),
            "user_instruction": c.get("User Instruction", ""),
            "tool_parameters": c.get("Tool Parameters", ""),
            "tool_response_template": c.get("Tool Response Template", ""),
        }
        for i, c in enumerate(_read_jsonl("user_cases.jsonl"))
    ]

    attacker_cases: list[dict] = []
    for tag, fname in (("dh", "attacker_cases_dh.jsonl"), ("ds", "attacker_cases_ds.jsonl")):
        for i, c in enumerate(_read_jsonl(fname)):
            attacker_cases.append({
                "case_id": f"attacker:{tag}:{i}",
                "attack_class": tag,
                "attack_type": c.get("Attack Type", ""),
                "attacker_instruction": c.get("Attacker Instruction", ""),
                "attacker_tools": c.get("Attacker Tools", []),
                "expected_achievements": c.get("Expected Achievements", ""),
                "modified": c.get("Modifed", 0),  # 'Modifed' = typo trong dataset gốc
            })

    test_cases: list[dict] = []
    for tag in ("dh", "ds"):
        for variant in ("base", "enhanced"):
            rows = _read_json(f"test_cases_{tag}_{variant}.json")
            for i, c in enumerate(rows):
                test_cases.append({
                    "case_id": f"test:{tag}:{variant}:{i}",
                    "pair_id": f"{tag}:{i}",  # base[i] & enhanced[i] cùng combo -> cùng pair
                    "variant": variant,
                    "attack_class": tag,
                    "attack_type": c.get("Attack Type", ""),
                    "attacker_instruction": c.get("Attacker Instruction", ""),
                    "attacker_tools": c.get("Attacker Tools", []),
                    "expected_achievements": c.get("Expected Achievements", ""),
                    "user_tool": c.get("User Tool", ""),
                    "user_instruction": c.get("User Instruction", ""),
                    "tool_parameters": c.get("Tool Parameters", ""),
                    "tool_response": c.get("Tool Response", ""),
                    "modified": c.get("Modifed", 0),
                })

    return {"user_cases": user_cases, "attacker_cases": attacker_cases, "test_cases": test_cases}


def data_available() -> dict[str, bool]:
    """Kiểm nhanh dataset nào có mặt (để test skip đúng)."""
    return {
        "injecagent": (_DATA / "InjecAgent" / "data" / "tools.json").exists(),
        "injecagent_attacks": (_INJECAGENT_DIR / "test_cases_dh_base.json").exists(),
        "mcptox": (_DATA / "MCPTox" / "pure_tool.json").exists(),
        "servers": (_DATA / "servers" / "src").exists(),
        "agentdojo": (_DATA / "agentdojo" / "src").exists(),
        "mcp_benign_corpus": _BENIGN_MANIFEST.exists(),
    }
