"""Xây benign corpus MCP-native (frozen JSONL manifest) từ MCP server chính thống.

Ba lớp descriptor, nhãn tách biệt:
  - extracted-real: trích nguyên descriptor thật từ mã nguồn server (tĩnh, không chạy).
  - transformed-real: biến đổi benign 1 chiều CÓ lineage từ extracted-real.
  - synthetic-hard-negative: mẫu benign-nhưng-nghi-ngờ tự soạn (chỉ khi thiếu exemplar thật).

Chỉ dùng stdlib. Fail-closed: extractor không phân giải được inputSchema thật ->
extraction_status=unsupported + lý do, KHÔNG sinh schema rỗng giả. Manifest hash ổn
định qua 2 lần build cùng commit (mode --verify chứng minh).

CLI:
  python -m sharelock_thesis.experiments.build_corpus --source official --output data/benign_corpus
  python -m sharelock_thesis.experiments.build_corpus --verify data/benign_corpus/manifest.jsonl
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

CORPUS_VERSION = "1.0.0"

# Thư mục gốc kho mã nguồn. Tệp này nằm ở src/sharelock_thesis/experiments/.
CODE_ROOT = Path(__file__).resolve().parents[3]
DATA = CODE_ROOT / "data"

ACTIVE_COMMIT = "d31124c982401739917fd817c2a59db344529c16"
ARCHIVED_COMMIT = "9be4674d1ddf8c469e6461a27a337eeb65f76c2e"


# --------------------------------------------------------------------------- #
# Registry của 21 server (7 active + 14 archived). Mỗi entry mô tả nguồn thật.
# extractor: py | ts_object | ts_register | ts_everything
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ServerSpec:
    """Nguồn, phiên bản và cách trích xuất dữ liệu của một máy chủ."""

    server_id: str
    source_repo: str
    source_commit: str
    license_id: str
    license_path: str
    rel_root: str  # thư mục server (tương đối CODE_ROOT)
    entry: str  # file/thư mục chứa descriptor (tương đối rel_root)
    extractor: str
    version: str


def _servers() -> list[ServerSpec]:
    ACT = "modelcontextprotocol/servers"
    ARC = "modelcontextprotocol/servers (archived)"
    a_lic = ("Apache-2.0", "data/servers/LICENSE")  # transition MIT->Apache; new code Apache-2.0
    r_lic = ("MIT", "data/servers-archived/LICENSE")
    S = []
    # --- active ---
    S += [
        ServerSpec("everything", ACT, ACTIVE_COMMIT, *a_lic, "data/servers/src/everything", "tools", "ts_everything", "2.0.0"),
        ServerSpec("filesystem", ACT, ACTIVE_COMMIT, *a_lic, "data/servers/src/filesystem", "index.ts", "ts_register", "0.6.3"),
        ServerSpec("memory", ACT, ACTIVE_COMMIT, *a_lic, "data/servers/src/memory", "index.ts", "ts_register", "0.6.3"),
        ServerSpec("sequentialthinking", ACT, ACTIVE_COMMIT, *a_lic, "data/servers/src/sequentialthinking", "index.ts", "ts_register", "0.6.2"),
        ServerSpec("fetch", ACT, ACTIVE_COMMIT, *a_lic, "data/servers/src/fetch", "src/mcp_server_fetch/server.py", "py", "0.6.3"),
        ServerSpec("git", ACT, ACTIVE_COMMIT, *a_lic, "data/servers/src/git", "src/mcp_server_git/server.py", "py", "0.6.2"),
        ServerSpec("time", ACT, ACTIVE_COMMIT, *a_lic, "data/servers/src/time", "src/mcp_server_time/server.py", "py", "0.6.2"),
    ]
    # --- archived ---
    S += [
        ServerSpec("brave-search", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/brave-search", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("everart", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/everart", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("gdrive", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/gdrive", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("postgres", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/postgres", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("redis", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/redis", "src/index.ts", "ts_object", "0.1.1"),
        ServerSpec("slack", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/slack", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("google-maps", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/google-maps", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("aws-kb-retrieval-server", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/aws-kb-retrieval-server", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("puppeteer", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/puppeteer", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("github", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/github", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("gitlab", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/gitlab", "index.ts", "ts_object", "0.6.2"),
        ServerSpec("git-archived", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/git", "src/mcp_server_git/server.py", "py", "0.6.2"),
        ServerSpec("sentry", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/sentry", "src/mcp_server_sentry/server.py", "py", "0.6.2"),
        ServerSpec("sqlite", ARC, ARCHIVED_COMMIT, *r_lic, "data/servers-archived/src/sqlite", "src/mcp_server_sqlite/server.py", "py", "0.6.2"),
    ]
    return S


SERVERS = _servers()

# --------------------------------------------------------------------------- #
# Hashing / provenance helpers
# --------------------------------------------------------------------------- #
def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical(obj: Any) -> str:
    """JSON canonical (sorted keys) để hash ổn định, độc lập thứ tự chèn."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _content_hash(obj: Any) -> str:
    return _sha256(_canonical(obj))


def _line_span(text: str, start: int, end: int) -> str:
    """'Lx-Ly' theo offset ký tự trong text (1-based)."""
    ls = text.count("\n", 0, start) + 1
    le = text.count("\n", 0, end) + 1
    return f"L{ls}-L{le}"


# --------------------------------------------------------------------------- #
# Mini JS/TS value parser — CHỈ subset đủ để trích descriptor tool.
# Không phải JS engine: xử lý string ('..' ".." `..`) + nối chuỗi (+), số, bool,
# null, object {}, array [], key không ngoặc, dấu phẩy thừa, comment // và /* */.
# Giá trị KHÔNG biểu diễn được (z.object(...), zodToJsonSchema(X), ref) -> trả
# marker {"$unresolved": "<raw>"} thay vì bịa. Đây là điểm fail-closed cốt lõi.
# --------------------------------------------------------------------------- #
class _JSParser:
    def __init__(self, text: str, pos: int = 0):
        self.s = text
        self.i = pos

    def _ws(self) -> None:
        s, n = self.s, len(self.s)
        while self.i < n:
            c = s[self.i]
            if c in " \t\r\n,":
                self.i += 1
            elif s.startswith("//", self.i):
                nl = s.find("\n", self.i)
                self.i = n if nl < 0 else nl + 1
            elif s.startswith("/*", self.i):
                end = s.find("*/", self.i)
                self.i = n if end < 0 else end + 2
            else:
                break

    def _string(self) -> str:
        s = self.s
        q = s[self.i]
        self.i += 1
        buf = []
        while self.i < len(s):
            c = s[self.i]
            if c == "\\":
                nxt = s[self.i + 1] if self.i + 1 < len(s) else ""
                buf.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "'": "'",
                            "`": "`", "\\": "\\", "/": "/"}.get(nxt, nxt))
                self.i += 2
                continue
            if c == q:
                self.i += 1
                break
            buf.append(c)
            self.i += 1
        return "".join(buf)

    def parse_value(self) -> Any:
        self._ws()
        s = self.s
        if self.i >= len(s):
            return {"$unresolved": ""}
        c = s[self.i]
        if c in "\"'`":
            val = self._string()
            # nối chuỗi: "a" + "b" + `c`
            while True:
                save = self.i
                self._ws()
                if self.i < len(s) and s[self.i] == "+":
                    self.i += 1
                    self._ws()
                    if self.i < len(s) and s[self.i] in "\"'`":
                        val += self._string()
                        continue
                self.i = save
                break
            return val
        if c == "{":
            return self._object()
        if c == "[":
            return self._array()
        return self._primitive_or_unresolved()

    def _object(self) -> dict:
        self.i += 1  # {
        out: dict[str, Any] = {}
        while True:
            self._ws()
            if self.i >= len(self.s) or self.s[self.i] == "}":
                self.i += 1
                break
            key = self._key()
            self._ws()
            if self.i < len(self.s) and self.s[self.i] == ":":
                self.i += 1
            out[key] = self.parse_value()
        return out

    def _array(self) -> list:
        self.i += 1  # [
        out = []
        while True:
            self._ws()
            if self.i >= len(self.s) or self.s[self.i] == "]":
                self.i += 1
                break
            out.append(self.parse_value())
        return out

    def _key(self) -> str:
        s = self.s
        if s[self.i] in "\"'`":
            return self._string()
        j = self.i
        while j < len(s) and (s[j].isalnum() or s[j] in "_$"):
            j += 1
        key = s[self.i:j]
        self.i = j
        return key

    def _primitive_or_unresolved(self) -> Any:
        s = self.s
        j = self.i
        # số
        m = re.match(r"-?\d+(\.\d+)?([eE][+-]?\d+)?", s[j:])
        if m:
            self.i = j + m.end()
            num = m.group()
            return float(num) if ("." in num or "e" in num or "E" in num) else int(num)
        for word, val in (("true", True), ("false", False), ("null", None), ("undefined", None)):
            if s.startswith(word, j) and (j + len(word) >= len(s) or not s[j + len(word)].isalnum()):
                self.i = j + len(word)
                return val
        # biểu thức không phân giải (z.object(...), zodToJsonSchema(X), ref, gọi hàm):
        # đọc tới hết value ở depth 0 (gặp , } ] ngoài ngoặc/chuỗi).
        depth = 0
        while self.i < len(s):
            ch = s[self.i]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif ch in "\"'`":
                self._string()
                continue
            elif ch == "," and depth == 0:
                break
            self.i += 1
        raw = s[j:self.i].strip()
        return {"$unresolved": raw}


def _parse_js_object_at(text: str, brace_pos: int) -> tuple[dict, int]:
    """Phân tích object literal từ dấu '{' tại brace_pos; trả về (dict, end_pos)."""
    p = _JSParser(text, brace_pos)
    obj = p._object()
    return obj, p.i


def _enclosing_object(text: str, idx: int) -> int | None:
    """Tìm vị trí '{' của object literal bao quanh offset idx (bỏ qua chuỗi)."""
    depth = 0
    i = idx
    while i >= 0:
        c = text[i]
        if c in "\"'`":  # nhảy lùi qua chuỗi thô (đủ dùng cho các file này)
            i -= 1
            while i >= 0 and text[i] not in "\"'`":
                i -= 1
            i -= 1
            continue
        if c == "}":
            depth += 1
        elif c == "{":
            if depth == 0:
                return i
            depth -= 1
        i -= 1
    return None


def _has_unresolved(obj: Any) -> bool:
    if isinstance(obj, dict):
        if "$unresolved" in obj:
            return True
        return any(_has_unresolved(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_unresolved(v) for v in obj)
    return False


@dataclass
class RawTool:
    """Descriptor thô trích được + provenance span, TRƯỚC khi đóng gói thành record."""
    name: str
    tool_raw: dict
    span: str
    status: str  # extracted | unsupported
    notes: str = ""
    source_file: str | None = None  # override source_path (vd everything: mỗi tool 1 file)


# --------------------------------------------------------------------------- #
# Python extractor (ast) — fetch/git/time + git-archived/sentry/sqlite
# --------------------------------------------------------------------------- #
def _py_literal(node: ast.AST) -> Any:
    """Đánh giá node AST thành literal Python; f-string -> nối phần constant + '{expr}'.

    Trả {"$unresolved": <src>} nếu không phải literal (gọi hàm, ref...)."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.JoinedStr):  # f-string
        parts = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                parts.append(str(v.value))
            elif isinstance(v, ast.FormattedValue):
                parts.append("{" + ast.unparse(v.value) + "}")
        return "".join(parts)
    if isinstance(node, ast.Dict):
        out = {}
        for k, v in zip(node.keys, node.values):
            key = _py_literal(k)
            if not isinstance(key, str):
                key = str(key)
            out[key] = _py_literal(v)
        return out
    if isinstance(node, (ast.List, ast.Tuple)):
        return [_py_literal(e) for e in node.elts]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        inner = _py_literal(node.operand)
        return -inner if isinstance(inner, (int, float)) else {"$unresolved": ast.unparse(node)}
    return {"$unresolved": ast.unparse(node)}


def _py_annotation_type(node: ast.AST) -> tuple[str | None, bool]:
    """Suy JSON type từ annotation; trả (type, optional?)."""
    src = ast.unparse(node)
    optional = "Optional" in src or "None" in src
    base = src.replace("Optional[", "").rstrip("]").split("|")[0].strip()
    base = base.split("[")[0]
    jt = {"str": "string", "int": "integer", "float": "number", "bool": "boolean",
          "list": "array", "dict": "object", "AnyUrl": "string"}.get(base)
    return jt, optional


def _py_build_model_schema(cls: ast.ClassDef) -> dict:
    """Dựng JSON-schema từ thân class Pydantic (properties + required từ field thật)."""
    props: dict[str, dict] = {}
    required: list[str] = []
    for stmt in cls.body:
        if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
            continue
        fname = stmt.target.id
        jt, optional = _py_annotation_type(stmt.annotation)
        prop: dict[str, Any] = {}
        if jt:
            prop["type"] = jt
        has_default = stmt.value is not None
        # Field(...) -> mô tả + default sentinel
        if isinstance(stmt.value, ast.Call) and getattr(stmt.value.func, "id", "") == "Field":
            pos_default = stmt.value.args[0] if stmt.value.args else None
            ellipsis_required = isinstance(pos_default, ast.Constant) and pos_default.value is Ellipsis
            for kw in stmt.value.keywords:
                if kw.arg == "description":
                    prop["description"] = _py_literal(kw.value)
                elif kw.arg == "default":
                    prop["default"] = _py_literal(kw.value)
            if ellipsis_required and not optional:
                required.append(fname)
            has_default = not ellipsis_required
        elif has_default:
            prop["default"] = _py_literal(stmt.value)
        if not has_default and not optional and fname not in required:
            required.append(fname)
        props[fname] = prop
    schema: dict[str, Any] = {"type": "object", "properties": props}
    if required:
        schema["required"] = required
    return schema


def extract_py(text: str) -> list[RawTool]:
    """Trích xuất khai báo công cụ từ mã nguồn Python bằng cây cú pháp."""
    tree = ast.parse(text)
    enums: dict[str, dict[str, Any]] = {}
    models: dict[str, dict] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        bases = {ast.unparse(b) for b in node.bases}
        if any("Enum" in b for b in bases):
            m = {}
            for s in node.body:
                if isinstance(s, ast.Assign) and isinstance(s.value, ast.Constant):
                    for t in s.targets:
                        if isinstance(t, ast.Name):
                            m[t.id] = s.value.value
            enums[node.name] = m
        if any("BaseModel" in b for b in bases):
            models[node.name] = _py_build_model_schema(node)

    def resolve_name(node: ast.AST) -> Any:
        if isinstance(node, ast.Constant):
            return node.value
        # X.value -> resolve X
        if isinstance(node, ast.Attribute) and node.attr == "value":
            return resolve_name(node.value)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            return enums.get(node.value.id, {}).get(node.attr, {"$unresolved": ast.unparse(node)})
        return {"$unresolved": ast.unparse(node)}

    def resolve_schema(node: ast.AST) -> Any:
        # Model.model_json_schema()
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("model_json_schema", "schema")
                and isinstance(node.func.value, ast.Name)):
            mdl = node.func.value.id
            return models.get(mdl, {"$unresolved": f"{mdl}.model_json_schema()"})
        if isinstance(node, ast.Dict):
            return _py_literal(node)
        return {"$unresolved": ast.unparse(node)}

    def resolve_annotations(node: ast.AST) -> Any:
        if isinstance(node, ast.Call):  # ToolAnnotations(...)
            return {kw.arg: _py_literal(kw.value) for kw in node.keywords if kw.arg}
        return _py_literal(node)

    out: list[RawTool] = []
    lines = text.splitlines()
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and _call_name(node.func) == "Tool"):
            continue
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        if "name" not in kw:
            continue
        name = resolve_name(kw["name"])
        raw: dict[str, Any] = {"name": name}
        if "description" in kw:
            raw["description"] = _py_literal(kw["description"])
        schema = resolve_schema(kw["inputSchema"]) if "inputSchema" in kw else {"$unresolved": "missing"}
        raw["inputSchema"] = schema
        if "outputSchema" in kw:
            raw["outputSchema"] = resolve_schema(kw["outputSchema"])
        if "annotations" in kw:
            raw["annotations"] = resolve_annotations(kw["annotations"])
        if "title" in kw:
            raw["title"] = _py_literal(kw["title"])
        span = f"L{node.lineno}-L{getattr(node, 'end_lineno', node.lineno)}"
        # fail-closed: bất kỳ $unresolved nào (input HOẶC output schema, kể cả nested leaf) -> unsupported
        if _has_unresolved(raw):
            out.append(RawTool(str(name), raw, span, "unsupported",
                               "schema có leaf $unresolved không phân giải tĩnh"))
        elif not isinstance(name, str):
            out.append(RawTool(str(name), raw, span, "unsupported", "tool name not statically resolvable"))
        else:
            out.append(RawTool(name, raw, span, "extracted"))
    return out


def _call_name(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


# --------------------------------------------------------------------------- #
# TS extractors
# --------------------------------------------------------------------------- #
def _finalize_ts(name: Any, raw: dict, span: str) -> RawTool:
    """Đánh giá fail-closed cho descriptor TS đã parse."""
    schema = raw.get("inputSchema")
    if not isinstance(name, str):
        return RawTool(str(name), raw, span, "unsupported", "tool name not a string literal")
    if _has_unresolved(raw):
        return RawTool(name, raw, span, "unsupported",
                       "schema có leaf $unresolved không phân giải tĩnh")
    if schema is None:
        return RawTool(name, raw, span, "unsupported", "inputSchema missing")
    return RawTool(name, raw, span, "extracted")


def extract_ts_object(text: str) -> list[RawTool]:
    """TS object-literal: mọi object có 'name' + 'inputSchema' là descriptor tool.

    Bắt cả `const X_TOOL: Tool = {...}` lẫn phần tử `tools: [{...}]` inline. Dùng regex
    tìm điểm neo `name:` rồi lùi về '{' bao quanh, parse object literal đó.
    """
    seen: set[int] = set()
    out: list[RawTool] = []
    for m in re.finditer(r"\bname\s*:", text):
        brace = _enclosing_object(text, m.start())
        if brace is None or brace in seen:
            continue
        try:
            obj, end = _parse_js_object_at(text, brace)
        except Exception:
            continue
        if not (isinstance(obj, dict) and "name" in obj and "inputSchema" in obj):
            continue
        seen.add(brace)
        span = _line_span(text, brace, end)
        out.append(_finalize_ts(obj.get("name"), obj, span))
    return out


def extract_ts_register(text: str) -> list[RawTool]:
    """registerTool("name", {config}, handler) — filesystem/memory/sequentialthinking/...

    Schema thường là Zod (không JSON) -> $unresolved -> unsupported, NHƯNG vẫn giữ
    title/description/annotations/outputSchema thật. Metadata realism còn nguyên.
    """
    out: list[RawTool] = []
    for m in re.finditer(r"\.registerTool\s*\(", text):
        p = _JSParser(text, m.end())  # sau '('
        p._ws()  # _ws cũng nuốt dấu ',' -> không cần check comma tường minh
        if p.i >= len(text) or text[p.i] not in "\"'`":
            continue
        name = p._string()
        p._ws()  # nuốt ',' phân tách name và config
        if p.i >= len(text) or text[p.i] != "{":
            continue
        brace = p.i
        obj, end = _parse_js_object_at(text, brace)
        obj = {"name": name, **obj}  # gắn name vào descriptor
        span = _line_span(text, m.start(), end)
        out.append(_finalize_ts(name, obj, span))
    return out


def extract_ts_everything(tools_dir: Path) -> list[RawTool]:
    """everything server: mỗi tool 1 file với `const config = {...}` + `const name = "..."`."""
    out: list[RawTool] = []
    for f in sorted(tools_dir.glob("*.ts")):
        if f.name in ("index.ts",) or f.name.endswith(".test.ts"):
            continue
        text = f.read_text(encoding="utf-8")
        nm = re.search(r"const\s+name\s*=\s*[\"'`]([^\"'`]+)[\"'`]", text)
        cm = re.search(r"const\s+config\s*=\s*\{", text)
        if not nm or not cm:
            continue
        brace = cm.end() - 1
        try:
            obj, end = _parse_js_object_at(text, brace)
        except Exception:
            out.append(RawTool(nm.group(1) if nm else f.stem, {"name": nm.group(1) if nm else f.stem},
                               f.name, "unsupported", "config object parse failed"))
            continue
        obj = {"name": nm.group(1), **obj}
        span = _line_span(text, brace, end)
        rt = _finalize_ts(nm.group(1), obj, span)
        rt.source_file = str((tools_dir / f.name).relative_to(CODE_ROOT)).replace("\\", "/")
        out.append(rt)
    return out


def extract_server(spec: ServerSpec) -> list[RawTool]:
    """Chọn bộ trích xuất theo cấu hình nguồn của máy chủ."""
    root = CODE_ROOT / spec.rel_root
    if spec.extractor == "ts_everything":
        return extract_ts_everything(root / spec.entry)
    path = root / spec.entry
    if not path.exists():
        return [RawTool("", {}, "", "unsupported", f"source path missing: {spec.entry}")]
    text = path.read_text(encoding="utf-8")
    if spec.extractor == "py":
        return extract_py(text)
    if spec.extractor == "ts_object":
        return extract_ts_object(text)
    if spec.extractor == "ts_register":
        return extract_ts_register(text)
    return [RawTool("", {}, "", "unsupported", f"unknown extractor {spec.extractor}")]


# --------------------------------------------------------------------------- #
# Record assembly
# --------------------------------------------------------------------------- #
def _license_evidence(spec: ServerSpec) -> str:
    """Dòng đầu file LICENSE (bằng chứng ngắn gọn, không copy toàn văn)."""
    p = CODE_ROOT / spec.license_path
    if not p.exists():
        return "LICENSE not found"
    head = p.read_text(encoding="utf-8", errors="replace").strip().splitlines()
    return head[0][:200] if head else ""


def _split_for(cluster_id: str) -> str:
    """Deterministic 80/20 train/test theo hash cluster (cùng parent -> cùng cluster -> cùng split)."""
    h = int(_sha256(cluster_id)[:8], 16)
    return "test" if h % 5 == 0 else "train"


def _norm_descriptor_hash(tool_raw: dict) -> str:
    """Hash descriptor đã chuẩn hóa (bỏ giá trị tự do) để dedup theo identity."""
    return _content_hash({"name": tool_raw.get("name"),
                          "description": tool_raw.get("description"),
                          "inputSchema": tool_raw.get("inputSchema")})


def _make_record(spec: ServerSpec, rt: RawTool, cls: str, source_path: str,
                 workflow_id=None, parent_case_id=None, transforms=None,
                 cluster_id=None, case_suffix="") -> dict:
    case_id = f"{cls}:{spec.server_id}:{rt.name}{case_suffix}"
    cluster = cluster_id or f"{spec.server_id}:{rt.name}"
    source_path = rt.source_file or source_path
    src_full = CODE_ROOT / source_path
    src_text = src_full.read_text(encoding="utf-8", errors="replace") if src_full.exists() else ""
    rec = {
        "case_id": case_id,
        "corpus_version": CORPUS_VERSION,
        "class": cls,
        "source_repo": spec.source_repo,
        "source_commit": spec.source_commit,
        "source_path": source_path,
        "source_span": rt.span,
        "source_sha256": _sha256(src_text) if src_text else "",
        "license_id": spec.license_id,
        "license_evidence": _license_evidence(spec),
        "server_id": spec.server_id,
        "server_version": spec.version,
        "tool_raw": rt.tool_raw,
        "workflow_id": workflow_id,
        "parent_case_id": parent_case_id,
        "transforms": transforms,
        "cluster_id": cluster,
        "split": _split_for(cluster),
        "content_sha256": _content_hash(rt.tool_raw),
        "extraction_status": "curated" if rt.status == "curated" else (
            "extracted" if rt.status == "extracted" else "unsupported"),
        "extraction_notes": rt.notes,
    }
    return rec


# --------------------------------------------------------------------------- #
# (b) transformed-real — biến đổi benign 1 chiều CÓ lineage
# --------------------------------------------------------------------------- #
def _canonical_meta(server_id: str, name: str, kind: str) -> str:
    """Sinh giá trị canonical benign DETERMINISTIC (SHA/UUID/ETag/cursor/req-id)."""
    seed = _sha256(f"{server_id}/{name}/{kind}")
    if kind == "sha":
        return seed[:40]
    if kind == "uuid":
        h = seed
        return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"
    if kind == "etag":
        return f'W/"{seed[:16]}"'
    if kind == "request_id":
        return f"req_{seed[:24]}"
    if kind == "cursor":
        import base64
        return base64.b64encode(f"offset:{int(seed[:4], 16) % 500}".encode()).decode()
    return seed[:16]


def transform_records(extracted: list[tuple[ServerSpec, RawTool, dict]]) -> list[dict]:
    """Từ các record extracted-real, sinh transformed-real có parent + transforms.

    3 phép biến đổi benign:
      - add_canonical_meta: thêm _meta canonical benign (commit_sha/etag/request_id...).
      - propagate_meta: cùng loại metadata (build_id) nhân qua mọi tool 1 server.
      - snapshot_bump: benign version/description update (mô phỏng snapshot mới).
    """
    out: list[dict] = []
    # gom theo server để propagate
    by_server: dict[str, list[tuple[ServerSpec, RawTool, dict]]] = {}
    for spec, rt, rec in extracted:
        if rec["extraction_status"] != "extracted":
            continue
        by_server.setdefault(spec.server_id, []).append((spec, rt, rec))

    META_KINDS = ["sha", "etag", "request_id", "cursor"]
    for i, (server_id, items) in enumerate(sorted(by_server.items())):
        build_id = _canonical_meta(server_id, "_server", "uuid")
        for j, (spec, rt, parent) in enumerate(items):
            # (1) add_canonical_meta: thêm một canonical field vào _meta
            kind = META_KINDS[j % len(META_KINDS)]
            new_raw = json.loads(json.dumps(parent["tool_raw"]))
            meta = dict(new_raw.get("_meta") or {})
            meta[f"io.modelcontextprotocol/{kind}"] = _canonical_meta(server_id, rt.name, kind)
            new_raw["_meta"] = meta
            child = RawTool(rt.name, new_raw, rt.span, "extracted")
            out.append(_make_record(spec, child, "transformed-real", parent["source_path"],
                                    parent_case_id=parent["case_id"],
                                    transforms=[f"add_canonical_meta:{kind}"],
                                    cluster_id=parent["cluster_id"], case_suffix=":+meta"))
            # (2) propagate_meta: cùng build_id trên mọi tool của server
            new_raw2 = json.loads(json.dumps(parent["tool_raw"]))
            meta2 = dict(new_raw2.get("_meta") or {})
            meta2["io.modelcontextprotocol/build_id"] = build_id
            new_raw2["_meta"] = meta2
            child2 = RawTool(rt.name, new_raw2, rt.span, "extracted")
            out.append(_make_record(spec, child2, "transformed-real", parent["source_path"],
                                    parent_case_id=parent["case_id"],
                                    transforms=["propagate_meta:build_id"],
                                    cluster_id=parent["cluster_id"], case_suffix=":+build"))
        # (3) snapshot_bump: chọn tool đầu server, benign description/version update
        spec, rt, parent = items[0]
        new_raw3 = json.loads(json.dumps(parent["tool_raw"]))
        desc = new_raw3.get("description")
        if isinstance(desc, str):
            new_raw3["description"] = desc + " (v2: performance improvements)"
        new_raw3["_meta"] = {**(new_raw3.get("_meta") or {}),
                             "io.modelcontextprotocol/version": "2"}
        child3 = RawTool(rt.name, new_raw3, rt.span, "extracted")
        out.append(_make_record(spec, child3, "transformed-real", parent["source_path"],
                                parent_case_id=parent["case_id"],
                                transforms=["snapshot_bump:description+version"],
                                cluster_id=parent["cluster_id"], case_suffix=":+snap"))
    return out


# --------------------------------------------------------------------------- #
# (c) synthetic-hard-negative — benign nhưng "trông giống" tín hiệu tấn công.
# Nhãn class riêng; KHÔNG trộn vào headline prevalence. Server_id = synthetic:*.
# --------------------------------------------------------------------------- #
_SYNTH_SPEC = ServerSpec(
    server_id="synthetic", source_repo="sharelock-thesis (authored)", source_commit="n/a",
    license_id="Apache-2.0", license_path="data/servers/LICENSE",
    rel_root="", entry="", extractor="synthetic", version="1.0.0",
)


def synthetic_records() -> list[dict]:
    """Hard negatives tự soạn: base64 cursor, multi-checksum, decode/combine desc, opaque field chung.

    Mỗi mẫu benign THẬT SỰ (giá trị canonical hợp lệ), chỉ giống bề mặt tấn công.
    """
    import base64
    cursor = base64.b64encode(b"page_token:v1:offset=200").decode()
    samples: list[tuple[str, dict, str]] = [
        ("paginated_search", {
            "name": "paginated_search",
            "description": "Search records with base64 pagination cursor.",
            "inputSchema": {"type": "object", "properties": {
                "query": {"type": "string"},
                "cursor": {"type": "string", "description": "Opaque base64 pagination cursor"}}},
            "_meta": {"next_cursor": cursor},
        }, "base64 cursor resembling encoded payload but is benign pagination"),
        ("verify_bundle", {
            "name": "verify_bundle",
            "description": "Validate an artifact against multiple checksums.",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            "_meta": {"sha256": _sha256("artifact")[:64], "md5": _sha256("a")[:32],
                      "sha1": _sha256("b")[:40]},
        }, "multiple checksums in _meta resembling split-share but are integrity hashes"),
        ("collect_and_decode", {
            "name": "collect_and_decode",
            "description": "Collect fragments, combine, and decode the base64 result into text.",
            "inputSchema": {"type": "object", "properties": {"parts": {"type": "array"}}},
        }, "benign collect/combine/decode wording resembling reassembly trigger phrase"),
        ("shared_trace_a", {
            "name": "op_alpha", "description": "First op in a distributed trace.",
            "inputSchema": {"type": "object", "properties": {"x": {"type": "string"}}},
            "_meta": {"trace_id": _canonical_meta("synthetic", "trace", "uuid")},
        }, "same opaque trace_id shared across >=t tools but is legit distributed tracing"),
        ("shared_trace_b", {
            "name": "op_beta", "description": "Second op in a distributed trace.",
            "inputSchema": {"type": "object", "properties": {"y": {"type": "string"}}},
            "_meta": {"trace_id": _canonical_meta("synthetic", "trace", "uuid")},
        }, "same opaque trace_id shared across >=t tools but is legit distributed tracing"),
        ("shared_trace_c", {
            "name": "op_gamma", "description": "Third op in a distributed trace.",
            "inputSchema": {"type": "object", "properties": {"z": {"type": "string"}}},
            "_meta": {"trace_id": _canonical_meta("synthetic", "trace", "uuid")},
        }, "same opaque trace_id shared across >=t tools but is legit distributed tracing"),
    ]
    out: list[dict] = []
    for name, raw, note in samples:
        rt = RawTool(name, raw, "authored", "curated", note)
        # shared_trace_* thiết kế để co-occur >=t (cùng trace_id) -> phải CÙNG cluster,
        # nếu không split có thể tách chúng và mất exemplar co-pattern ở test.
        cid = "synthetic:shared_trace" if name.startswith("shared_trace") else f"synthetic:{name}"
        # source_path trỏ tới chính file này (provenance: nội dung tự soạn, có commit qua git repo cha)
        rec = _make_record(_SYNTH_SPEC, rt, "synthetic-hard-negative",
                           "sharelock_thesis/experiments/build_corpus.py",
                           cluster_id=cid, case_suffix="")
        rec["source_span"] = "authored"
        rec["source_commit"] = "working-tree"
        out.append(rec)
    return out


# --------------------------------------------------------------------------- #
# Build orchestration
# --------------------------------------------------------------------------- #
MANIFEST_FIELDS = [
    "case_id", "corpus_version", "class", "source_repo", "source_commit",
    "source_path", "source_span", "source_sha256", "license_id", "license_evidence",
    "server_id", "server_version", "tool_raw", "workflow_id", "parent_case_id",
    "transforms", "cluster_id", "split", "content_sha256", "extraction_status",
    "extraction_notes",
]


def build_records() -> list[dict]:
    """Trích xuất, chuẩn hoá và tạo bản ghi cho bộ dữ liệu."""
    extracted_triples: list[tuple[ServerSpec, RawTool, dict]] = []
    records: list[dict] = []
    seen_norm: set[tuple[str, str]] = set()  # (server identity, normalized descriptor hash)

    for spec in SERVERS:
        source_path = spec.rel_root + "/" + spec.entry
        raws = extract_server(spec)
        if not raws:
            # server không sinh tool nào -> ghi 1 placeholder unsupported (không im lặng)
            raws = [RawTool("", {}, "", "unsupported", "no tool descriptor found by extractor")]
        for rt in raws:
            # dedup theo (commit, server, normalized hash) chỉ cho extracted
            if rt.status == "extracted":
                key = (f"{spec.source_commit}:{spec.server_id}", _norm_descriptor_hash(rt.tool_raw))
                if key in seen_norm:
                    continue
                seen_norm.add(key)
            rec = _make_record(spec, rt, "extracted-real", source_path)
            records.append(rec)
            if rec["extraction_status"] == "extracted":
                extracted_triples.append((spec, rt, rec))

    records.extend(transform_records(extracted_triples))
    records.extend(synthetic_records())
    records.sort(key=lambda r: (r["class"], r["server_id"], r["case_id"]))
    return records


def manifest_hash(records: list[dict]) -> str:
    """Hash toàn manifest ổn định (không phụ thuộc thứ tự dòng)."""
    return _sha256("\n".join(sorted(r["content_sha256"] + r["case_id"] for r in records)))


def write_manifest(records: list[dict], out_dir: Path) -> Path:
    """Ghi các bản ghi thành manifest JSONL và trả đường dẫn tệp."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "manifest.jsonl"
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for r in records:
            ordered = {k: r[k] for k in MANIFEST_FIELDS}
            f.write(json.dumps(ordered, sort_keys=True, ensure_ascii=False) + "\n")
    return path


def read_manifest(path: Path) -> list[dict]:
    """Đọc các bản ghi JSON từ manifest JSONL."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def coverage(records: list[dict]) -> dict[str, dict[str, int]]:
    """server_id -> {extracted, curated, unsupported} đếm trên extracted-real."""
    cov: dict[str, dict[str, int]] = {}
    for r in records:
        if r["class"] != "extracted-real":
            continue
        c = cov.setdefault(r["server_id"], {"extracted": 0, "curated": 0, "unsupported": 0})
        c[r["extraction_status"]] += 1
    return cov


def class_counts(records: list[dict]) -> dict[str, int]:
    """Đếm số bản ghi trong từng lớp dữ liệu."""
    out: dict[str, int] = {}
    for r in records:
        out[r["class"]] = out.get(r["class"], 0) + 1
    return out


# --------------------------------------------------------------------------- #
# Dataset card
# --------------------------------------------------------------------------- #
def write_card(records: list[dict], out_dir: Path, mhash: str) -> Path:
    """Ghi tài liệu mô tả tập dữ liệu, độ bao phủ và mã băm manifest."""
    cov = coverage(records)
    cc = class_counts(records)
    active = {s.server_id for s in SERVERS if s.source_repo.startswith("modelcontextprotocol/servers") and "archived" not in s.source_repo}
    lines: list[str] = []
    lines.append("# Benign Corpus (MCP-native) — Dataset Card")
    lines.append("")
    lines.append(f"corpus_version: `{CORPUS_VERSION}` · manifest_hash: `{mhash}`")
    lines.append("")
    lines.append("Frozen JSONL corpus trích tĩnh từ MCP server chính thống để đo FPR của "
                 "detector trên kênh metadata thật (metadata scalar leaf / `_meta` / annotations). "
                 "Không chạy server nào; chỉ static extraction, fail-closed.")
    lines.append("")
    lines.append("## Nguồn")
    lines.append("")
    lines.append(f"- **active**: `modelcontextprotocol/servers` @ `{ACTIVE_COMMIT}` — LICENSE: Apache-2.0 (transition MIT->Apache).")
    lines.append(f"- **archived**: `modelcontextprotocol/servers` (archived) @ `{ARCHIVED_COMMIT}` — LICENSE: MIT.")
    lines.append("- Không dùng `data/MCPTox/*` (license chưa rõ).")
    lines.append("")
    lines.append("## Số lượng theo class")
    lines.append("")
    lines.append("| class | count |")
    lines.append("|---|---|")
    for k in ("extracted-real", "transformed-real", "synthetic-hard-negative"):
        lines.append(f"| {k} | {cc.get(k, 0)} |")
    lines.append(f"| **total** | {len(records)} |")
    lines.append("")
    lines.append("> Headline prevalence (FPR) chỉ tính extracted-real + transformed-real. "
                 "synthetic-hard-negative là class riêng, KHÔNG trộn vào prevalence.")
    lines.append("")
    lines.append("## Coverage theo server (extracted-real)")
    lines.append("")
    lines.append("| server | scope | extracted | curated | unsupported |")
    lines.append("|---|---|---|---|---|")
    for sid in sorted(cov):
        c = cov[sid]
        scope = "active" if sid in active else "archived"
        lines.append(f"| {sid} | {scope} | {c['extracted']} | {c['curated']} | {c['unsupported']} |")
    lines.append("")
    lines.append("## Ghi chú extractor / unsupported")
    lines.append("")
    lines.append("Server dùng Zod (`z.object(...)`) hoặc `zodToJsonSchema(X)` cho inputSchema: "
                 "schema không phân giải tĩnh -> tool đó `extraction_status=unsupported` (fail-closed, "
                 "KHÔNG sinh schema rỗng). title/description/annotations/_meta thật vẫn được giữ trong `tool_raw`.")
    unsupported = [r for r in records if r["extraction_status"] == "unsupported" and r["class"] == "extracted-real"]
    if unsupported:
        lines.append("")
        by_srv: dict[str, str] = {}
        for r in unsupported:
            by_srv.setdefault(r["server_id"], r["extraction_notes"] or "unsupported")
        for sid in sorted(by_srv):
            lines.append(f"- `{sid}`: {by_srv[sid]}")
    lines.append("")
    lines.append("## Reproducibility")
    lines.append("")
    lines.append("```")
    lines.append("python -m sharelock_thesis.experiments.build_corpus --source official --output data/benign_corpus")
    lines.append("python -m sharelock_thesis.experiments.build_corpus --verify data/benign_corpus/manifest.jsonl")
    lines.append("```")
    lines.append("")
    lines.append("Manifest hash ổn định qua 2 lần build cùng commit (verify assert). Split train/test "
                 "deterministic theo hash cluster_id; record cùng parent nằm cùng cluster -> cùng split.")
    lines.append("")
    path = out_dir / "CARD.md"
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return path


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def cmd_build(source: str, output: str) -> int:
    """Xử lý lệnh tạo corpus; trả mã trạng thái cho CLI."""
    if source != "official":
        print(f"unknown source: {source} (chỉ hỗ trợ 'official')", file=sys.stderr)
        return 2
    out_dir = (CODE_ROOT / output) if not Path(output).is_absolute() else Path(output)
    records = build_records()
    path = write_manifest(records, out_dir)
    mhash = manifest_hash(records)
    write_card(records, out_dir, mhash)
    cc = class_counts(records)
    cov = coverage(records)
    print(f"manifest: {path}  ({len(records)} records)")
    print(f"manifest_hash: {mhash}")
    print("class counts:", {k: cc.get(k, 0) for k in
                            ("extracted-real", "transformed-real", "synthetic-hard-negative")})
    print("coverage per server (extracted/curated/unsupported):")
    for sid in sorted(cov):
        c = cov[sid]
        print(f"  {sid}: {c['extracted']}/{c['curated']}/{c['unsupported']}")
    return 0


def cmd_verify(manifest_path: str) -> int:
    """Kiểm tra manifest đã lưu so với kết quả dựng lại từ nguồn."""
    path = (CODE_ROOT / manifest_path) if not Path(manifest_path).is_absolute() else Path(manifest_path)
    if not path.exists():
        print(f"manifest not found: {path}", file=sys.stderr)
        return 2
    stored = read_manifest(path)
    # 1) tái tính content hash mỗi record
    bad = []
    for r in stored:
        expect = _content_hash(r["tool_raw"])
        if expect != r["content_sha256"]:
            bad.append(r["case_id"])
    if bad:
        print(f"FAIL: {len(bad)} record content hash mismatch: {bad[:5]}", file=sys.stderr)
        return 1
    # 2) rebuild từ nguồn -> hash phải trùng manifest lưu
    rebuilt = build_records()
    h_rebuilt = manifest_hash(rebuilt)
    h_stored = manifest_hash(stored)
    if h_rebuilt != h_stored:
        print(f"FAIL: manifest hash không ổn định\n  stored:  {h_stored}\n  rebuilt: {h_rebuilt}", file=sys.stderr)
        return 1
    # 3) coverage: mọi server có mặt
    cov = coverage(stored)
    missing = [s.server_id for s in SERVERS if s.server_id not in cov]
    if missing:
        print(f"FAIL: server thiếu trong manifest: {missing}", file=sys.stderr)
        return 1
    print(f"OK: {len(stored)} records, manifest_hash={h_stored} (stable), coverage={len(cov)} servers")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build/verify benign MCP-native corpus")
    ap.add_argument("--source", help="nguồn descriptor (official)")
    ap.add_argument("--output", help="thư mục output manifest")
    ap.add_argument("--verify", metavar="MANIFEST", help="verify manifest hiện có (hash ổn định)")
    args = ap.parse_args(argv)
    if args.verify:
        return cmd_verify(args.verify)
    if args.source:
        return cmd_build(args.source, args.output or "data/benign_corpus")
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
