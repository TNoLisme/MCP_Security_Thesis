"""So sánh (diff) hai snapshot tools/list — nền cho Signal 2 (Update-Diff)."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..gateway.state import Snapshot, ToolRecord

__all__ = ["ToolDiff", "diff_snapshots"]


@dataclass
class ToolDiff:
    added: list[ToolRecord] = field(default_factory=list)
    removed: list[ToolRecord] = field(default_factory=list)
    modified: list[tuple[ToolRecord, ToolRecord]] = field(default_factory=list)  # (old, new)

    def is_empty(self) -> bool:
        return not (self.added or self.removed or self.modified)


def _tool_digest(t: ToolRecord) -> tuple:
    """Chữ ký nội dung tool để phát hiện 'modified' (mô tả/schema/metadata đổi).

    Dùng json.dumps(sort_keys=True) để ổn định trước việc đảo thứ tự khóa dict (tránh
    'modified' giả do serialize khác thứ tự).
    """
    import json

    return (
        t.description,
        json.dumps(t.input_schema, sort_keys=True, ensure_ascii=False),
        json.dumps(t.metadata_fields(), sort_keys=True, ensure_ascii=False),
    )


def diff_snapshots(old: Snapshot | None, new: Snapshot) -> ToolDiff:
    """Diff hai snapshot của CÙNG server. old=None -> mọi tool là 'added'."""
    d = ToolDiff()
    new_by = new.by_name()
    if old is None:
        d.added = list(new.tools)
        return d
    old_by = old.by_name()

    for name, ntool in new_by.items():
        if name not in old_by:
            d.added.append(ntool)
        elif _tool_digest(ntool) != _tool_digest(old_by[name]):
            d.modified.append((old_by[name], ntool))
    for name, otool in old_by.items():
        if name not in new_by:
            d.removed.append(otool)
    return d
