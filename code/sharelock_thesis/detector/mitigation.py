"""Mitigation + forensic logging.

Khi Fusion kết luận HIGH_CONFIDENCE: cách ly (loại) tool nghi vấn khỏi tools/list
trả về agent + ghi log forensic (JSONL). EARLY_WARNING: chỉ ghi log/annotate.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..gateway.router import NS_SEP
from ..gateway.state import Finding
from .fusion import DecisionLevel, FusionResult


class ForensicLogger:
    def __init__(self, path: str | None = None):
        self.path = Path(path) if path else None
        self.records: list[dict] = []

    def log(self, event: dict) -> None:
        self.records.append(event)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")


class MitigationController:
    def __init__(self, logger: ForensicLogger | None = None):
        self.logger = logger or ForensicLogger()

    def suspicious_tool_names(self, findings: list[Finding]) -> set[str]:
        """Tập tool bị nghi để cách ly, key '<server>/<tool>'.

        CHỐNG OVER-ISOLATION (chống cách ly quá mức): chỉ cách ly tool THỰC SỰ tham gia chữ ký
        share phân tán — tức tool được liệt kê trong evidence của một finding co_pattern.
        KHÔNG cách ly tool chỉ vì có 'high_entropy_field' đơn lẻ (một field entropy cao đơn
        lẻ có thể là hash/token hợp lệ; đặc biệt canonical hash như commit_sha ở server
        KHÁC không được là collateral khi một server độc bị bắt). co_pattern evidence đã
        loại canonical hash từ tầng Signal 1, nên đây là tập an toàn để cách ly.

        ĐỒNG THỜI CÁCH LY CẢ TRIGGER TOOL: Ngoài share-tool, hệ thống cách ly luôn cả
        tool TRIGGER đã xác định (finding trigger/rugpull/trigger_present có tool_name). Lý do:
        (a) phòng thủ theo chiều sâu — nếu vì lý do nào đó chỉ loại được một phần share (còn
        >= t), tool trigger vẫn ở đó hướng dẫn agent tái dựng; loại nó chặn thêm một lớp;
        (b) tool trigger đã được detector xác định là độc, giữ lại nó cho agent là vô lý.
        server_id nằm trong finding nên khóa '<server>/<tool>' dựng được trực tiếp."""
        out: set[str] = set()
        for f in findings:
            if f.kind == "co_pattern":
                for t in f.evidence.get("tools", []):
                    out.add(t)
            elif f.kind in ("trigger", "rugpull", "trigger_present") and f.tool_name:
                out.add(f"{f.server_id}/{f.tool_name}")
        return out

    def apply(
        self,
        result: FusionResult,
        findings: list[Finding],
        flat_tools: list[dict],
        server_of,
    ) -> list[dict]:
        """Trả danh sách tool đã lọc (namespaced) để đưa cho agent.

        server_of: hàm ánh xạ tên namespaced -> server_id (từ router).
        """
        if result.level == DecisionLevel.HIGH_CONFIDENCE:
            suspicious = self.suspicious_tool_names(findings)
            kept = []
            removed = []
            for tool in flat_tools:
                nsname = tool["name"]
                sid = server_of(nsname)
                # tên gốc (bỏ namespace) để so với finding — dùng NS_SEP từ router, KHÔNG
                # hardcode "__" (tránh coupling ngầm: đổi separator ở router mà mitigation vỡ âm thầm).
                bare = nsname.split(NS_SEP, 1)[1] if NS_SEP in nsname else nsname
                key = f"{sid}/{bare}"
                if key in suspicious:
                    removed.append(nsname)
                else:
                    kept.append(tool)
            self.logger.log(
                {
                    "action": "isolate",
                    "level": result.level.value,
                    "risk": result.risk,
                    "removed_tools": removed,
                    "findings": [f.to_dict() for f in findings],
                }
            )
            return kept

        if result.level == DecisionLevel.EARLY_WARNING:
            self.logger.log(
                {
                    "action": "warn",
                    "level": result.level.value,
                    "risk": result.risk,
                    "findings": [f.to_dict() for f in findings],
                }
            )
        return flat_tools
