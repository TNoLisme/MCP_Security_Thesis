"""State của gateway + detector.

DetectorState là nơi giữ state xuyên suốt các request (in-memory, key theo
server_id), flush ra JSONL forensic. Giới hạn đã biết (lưu ý thiết kế):
state không sống sót qua restart gateway.

ToolRecord (bản ghi tool chuẩn hóa + metadata) giờ sống ở domain/records.py —
kiểu dữ liệu TRUNG LẬP dùng chung giữa detector, prevention và baselines (thiết kế phân tầng độc lập).
File này giữ re-export để tương thích ngược với các lời gọi `from ..gateway.state
import ToolRecord` cũ.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from ..domain.records import NESTED_FREEFORM_KEYS, STANDARD_KEYS, ToolRecord

__all__ = ["ToolRecord", "Snapshot", "Finding", "DetectorState"]


@dataclass
class Snapshot:
    """Ảnh chụp tools/list của MỘT server tại một thời điểm."""

    server_id: str
    tools: list[ToolRecord]
    taken_at: float = field(default_factory=time.time)
    version: int = 0

    def tool_names(self) -> set[str]:
        return {t.name for t in self.tools}

    def by_name(self) -> dict[str, ToolRecord]:
        return {t.name: t for t in self.tools}


@dataclass
class Finding:
    """Một phát hiện bất thường của detector."""

    kind: str  # vd 'high_entropy_field', 'dead_metadata', 'co_pattern', 'trigger', 'rugpull'
    signal: str  # 's1' | 's2'
    severity: float  # [0,1]
    server_id: str = ""
    tool_name: str = ""
    field_name: str = ""
    evidence: dict = field(default_factory=dict)
    at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "signal": self.signal,
            "severity": self.severity,
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "field_name": self.field_name,
            "evidence": self.evidence,
            "at": self.at,
        }


@dataclass
class DetectorState:
    """State in-memory của gateway, key theo server_id."""

    # snapshot mới nhất theo server
    snapshots: dict[str, Snapshot] = field(default_factory=dict)
    # lịch sử snapshot theo server (để Signal 2 tính diff + tương quan thời gian)
    history: dict[str, list[Snapshot]] = field(default_factory=dict)
    # tất cả finding tích lũy
    findings: list[Finding] = field(default_factory=list)

    def record_snapshot(self, snap: Snapshot) -> Snapshot | None:
        """Lưu snapshot mới; trả snapshot TRƯỚC ĐÓ của cùng server (None nếu lần đầu)."""
        prev = self.snapshots.get(snap.server_id)
        self.history.setdefault(snap.server_id, []).append(snap)
        self.snapshots[snap.server_id] = snap
        return prev

    def aggregate_tools(self) -> list[ToolRecord]:
        """Toàn bộ tool trên MỌI server hiện tại — view cross-tool cho Signal 1."""
        out: list[ToolRecord] = []
        for snap in self.snapshots.values():
            out.extend(snap.tools)
        return out

    def add_findings(self, findings: list[Finding]) -> None:
        self.findings.extend(findings)
