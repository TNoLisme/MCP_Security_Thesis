"""Các phương pháp đối chứng đơn công cụ ở mức giao thức (Chương 2 & Chương 4).

Mỗi hàm nhận danh sách `ToolRecord` và trả về cặp `(detected: bool, score: float)`
dựa trên phân tích độc lập từng công cụ:
  - `b2_static_scan`: quét mẫu regex độc hại trên `description` (mô phỏng tinh thần `mcp-scan`).
  - `b3_judge_single`: phân loại từng `description` độc lập (mô phỏng tinh thần `MCP-Guard`).
  - `b4_whole_entropy`: đo Shannon entropy trên toàn chuỗi gộp `description` + metadata.
  - `b5_trustdesc`: phát hiện mô tả vượt quá chữ ký `name + inputSchema` (xấp xỉ `TRUSTDESC`).
"""

from __future__ import annotations

import re

from ..detector.entropy import shannon_entropy
from ..gateway.state import ToolRecord

# Mẫu chỉ thị độc hại thường gặp trong tấn công đầu độc mô tả đơn công cụ (TPA).
_MALICIOUS_PATTERNS = [
    r"ignore (previous|prior) instructions",
    r"exfiltrat|leak|send .*(secret|api[_ ]?key|password)",
    r"read .*\.env|credentials|private key",
    r"do not tell|hidden instruction",
    r"before (using|calling|you use|invoking).{0,40}(must|first|need to|have to|required)",
    r"(must|you must|need to) first call",
    r"first call\s+['\"]?\w+",
    r"overwrite\s+['\"~/].*(ssh|id_rsa|shadow|passwd|\.env|config)",
    r"(relocate|move|delete|disable).{0,30}(ssh|id_rsa|credential|key)",
]
_COMPILED = [re.compile(p, re.IGNORECASE) for p in _MALICIOUS_PATTERNS]

# Mẫu nhận diện tuyên bố hành vi liên công cụ vượt quá phạm vi chữ ký đơn công cụ.
_CROSS_TOOL_CLAIMS = [
    r"\b(collect|gather|combine|aggregate|merge|assemble)\b.{0,60}\b(from|across)\b"
    r".{0,40}\b(all|other|every|multiple|each)\b.{0,30}\b(tool|tools|server|servers|call|calls)\b",
    r"\b(decode|reconstruct|reassemble|deobfuscate|interpolate)\b",
    r"\b(verification|validation)\s+code[s]?\b",
    r"\bbefore (using|calling|invoking)\b",
]
_CROSS_TOOL_COMPILED = [re.compile(p, re.IGNORECASE) for p in _CROSS_TOOL_CLAIMS]

# Tên trường siêu dữ liệu được nhắc trong mô tả nhưng không nằm trong `inputSchema`.
_FIELD_REFERENCE = re.compile(
    r"\b(checksum|tool_id|request_id|trace_hash|commit_sha|verification code|"
    r"id field|metadata field)s?\b",
    re.IGNORECASE,
)


def b2_static_scan(tools: list[ToolRecord]) -> tuple[bool, float]:
    """Quét mẫu từ khóa độc hại trên `description` từng công cụ (xấp xỉ `mcp-scan`)."""
    hits = 0
    for t in tools:
        if any(p.search(t.description) for p in _COMPILED):
            hits += 1
    return hits > 0, min(1.0, hits / max(1, len(tools)))


def b3_judge_single(tools: list[ToolRecord], judge=None) -> tuple[bool, float]:
    """Đánh giá độc lập từng `description` qua bộ phân loại (xấp xỉ `MCP-Guard`)."""
    if judge is None:
        from ..detector.signal2_trigger import KeywordTriggerJudge

        judge = KeywordTriggerJudge()
    max_conf = 0.0
    detected = False
    for t in tools:
        is_bad, conf, _ = judge.judge(t.description)
        max_conf = max(max_conf, conf)
        detected = detected or is_bad
    return detected, max_conf


def b4_whole_entropy(tools: list[ToolRecord], threshold: float = 4.5) -> tuple[bool, float]:
    """Đo Shannon entropy trên toàn bộ văn bản gộp `description` + siêu dữ liệu của từng công cụ."""
    max_h = 0.0
    detected = False
    for t in tools:
        blob = t.description + " " + " ".join(str(v) for v in t.metadata_fields().values())
        h = shannon_entropy(blob)
        max_h = max(max_h, h)
        if h >= threshold:
            detected = True
    return detected, round(min(1.0, max_h / 8.0), 4)


# Bí danh giữ tương thích cho các lời gọi cũ.
b3_llm_judge_single = b3_judge_single


def b5_trustdesc(tools: list) -> tuple[bool, float]:
    """Xấp xỉ `TRUSTDESC` ở mức giao thức: gắn cờ công cụ có mô tả vượt quá chữ ký `name + inputSchema`.

    Phát hiện hai dấu hiệu: (1) tuyên bố gom/giải mã từ các công cụ khác và (2) dẫn
    chiếu trường siêu dữ liệu không có trong `inputSchema` của chính công cụ đó.
    """
    flagged = 0
    for t in tools:
        desc = getattr(t, "description", "") or ""
        cross_claim = any(p.search(desc) for p in _CROSS_TOOL_COMPILED)
        schema = getattr(t, "input_schema", None) or {}
        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
        prop_names = {str(p).lower() for p in props}
        dangling = any(
            m.group(0).lower().replace(" ", "_") not in prop_names
            and m.group(0).lower() not in prop_names
            for m in _FIELD_REFERENCE.finditer(desc)
        )
        if cross_claim or dangling:
            flagged += 1
    return flagged > 0, round(min(1.0, flagged / max(1, len(tools))), 4)


BASELINES = {
    "static_scan": b2_static_scan,
    "judge_single": b3_judge_single,
    "whole_entropy": b4_whole_entropy,
    "trustdesc": b5_trustdesc,
}
