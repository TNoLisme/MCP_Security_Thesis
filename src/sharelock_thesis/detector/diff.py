"""Bộ so sánh biến động giữa hai ảnh chụp `tools/list` (`diff_snapshots`).

VAI TRÒ TRONG KIẾN TRÚC (Chương 3 - thành phần 2 "Lớp giám sát phát hiện liên công cụ"):
    Đây là "con mắt thời gian" của cổng. Rug-pull (kỹ thuật công cụ độc hại: công bố
    mô tả vô hại để được tin, sau đó đổi mô tả thành độc hại) chỉ phát hiện được bằng
    cách so sánh hai ảnh chụp. Module này trả lời đúng một câu: "giữa lần chụp trước
    và lần chụp này, cái gì thêm / bớt / bị sửa?"

ĐẦU VÀO:
    - old: `Snapshot | None` - ảnh chụp trước (None ở lần quan sát đầu).
    - new: `Snapshot`        - ảnh chụp hiện tại.

ĐẦU RA:
    `ToolDiff` gồm ba danh sách:
      - added   : công cụ mới xuất hiện (chưa từng có trong ảnh chụp trước).
      - removed : công cụ biến mất khỏi danh sách công bố.
      - modified: [(bản cũ, bản mới)] - công cụ còn tên nhưng nội dung đã đổi.

GIẢ ĐỊNH LIÊN QUAN:
    Hỗ trợ A1 ở khía cạnh "nội dung agent thấy phải là nội dung đã được kiểm tra":
    nếu nội dung đổi giữa hai lượt, `$ref` cũ trỏ tới giá trị cũ và phải bị vô hiệu.
    Ngoài ra `is_empty()` được `gateway._ingest_snapshots` dùng để chỉ tăng `version`
    khi có thay đổi thực sự.

VÌ SAO SẮP XẾP KHOÁ JSON (`sort_keys=True`):
    Loại bỏ khác biệt về thứ tự khoá khi so sánh, tránh phát hiện thay đổi giả.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..gateway.state import Snapshot, ToolRecord

__all__ = ["ToolDiff", "diff_snapshots"]


@dataclass
class ToolDiff:
    """Kết quả so sánh danh sách công cụ giữa hai ảnh chụp liên tiếp.

    Thuộc tính:
        added   : Công cụ có trong `new` nhưng không có trong `old`.
        removed : Công cụ có trong `old` nhưng không có trong `new`.
        modified: Cặp (bản cũ, bản mới) của công cụ cùng tên nhưng nội dung đã đổi.

    Vì sao `modified` lưu CẢ HAI bản: Tín hiệu 2 cần biết "đổi từ cái gì sang cái
    gì" để đánh giá mức leo thang. Ví dụ mô tả cũ vô hại + mô tả mới chứa mệnh lệnh
    -> rug-pull; còn nếu cả hai đều vô hại -> chỉ là cập nhật bình thường.
    """

    added: list[ToolRecord] = field(default_factory=list)
    removed: list[ToolRecord] = field(default_factory=list)
    modified: list[tuple[ToolRecord, ToolRecord]] = field(default_factory=list)

    def is_empty(self) -> bool:
        """Trả về True nếu không có công cụ nào được thêm, xoá hoặc sửa.

        Được `gateway._ingest_snapshots` dùng để quyết định có tăng `version` hay
        không (xem docstring module).
        """
        return not (self.added or self.removed or self.modified)


def _tool_digest(t: ToolRecord) -> tuple:
    """Tạo chữ ký nội dung ỔN ĐỊNH của một công cụ để so sánh.

    Chữ ký gồm ba thành phần, mỗi thành phần đại diện cho một kênh tấn công:
        - `description`   : kênh văn bản tự do - nơi hay bị chèn mệnh lệnh.
        - `input_schema`  : kênh cấu trúc tham số - nơi hay bị chèn trường ẩn.
        - `metadata_fields()`: các khoá mở rộng (`_meta`, `annotations`, ...) - nơi
                            hay bị giấu dữ liệu base64.

    Tham số:
        t: Bản ghi công cụ đã chuẩn hoá.

    Giá trị trả về:
        tuple (description, json(input_schema), json(metadata)) - so sánh bằng `==`
        là đủ để phát hiện thay đổi nội dung.

    Vì sao `sort_keys=True, ensure_ascii=False`: thứ tự khoá không đổi nghĩa;
    `ensure_ascii=False` giữ nguyên ký tự Unicode để hai chuỗi tiếng Việt giống nhau
    luôn cho cùng JSON (tránh escape khác nhau giữa Python versions).
    """
    return (
        t.description,
        json.dumps(t.input_schema, sort_keys=True, ensure_ascii=False),
        json.dumps(t.metadata_fields(), sort_keys=True, ensure_ascii=False),
    )


def diff_snapshots(old: Snapshot | None, new: Snapshot) -> ToolDiff:
    """So sánh hai ảnh chụp `old` và `new` của CÙNG một máy chủ MCP.

    Tham số:
        old: Ảnh chụp trước đó; `None` nếu đây là lần quan sát đầu tiên.
        new: Ảnh chụp mới nhất.

    Giá trị trả về:
        `ToolDiff` phân loại công cụ thêm mới, sửa đổi hoặc bị gỡ.

    Ghi chú: hàm giả định `old.server_id == new.server_id`. So sánh chéo máy chủ
    không có ý nghĩa vì tên công cụ chỉ duy nhất trong phạm vi một máy chủ.
    """
    d = ToolDiff()

    # Tra cứu O(1) theo tên cho ảnh chụp mới.
    new_by = new.by_name()

    # Bước 0: Lần quan sát đầu tiên -> mọi công cụ đều là "mới thêm".
    # Không coi là biến động nguy hiểm (không có gì bị đổi), nhưng vẫn cần biết
    # để ghi ảnh chụp gốc.
    if old is None:
        d.added = list(new.tools)
        return d

    # Tra cứu theo tên cho ảnh chụp cũ.
    old_by = old.by_name()

    # Bước 1: Duyệt ảnh chụp MỚI để tìm công cụ mới xuất hiện hoặc bị sửa.
    for name, ntool in new_by.items():
        if name not in old_by:
            # Tên chưa từng có -> công cụ mới.
            d.added.append(ntool)
        elif _tool_digest(ntool) != _tool_digest(old_by[name]):
            # Cùng tên nhưng chữ ký khác -> bị sửa (ứng viên rug-pull).
            d.modified.append((old_by[name], ntool))

    # Bước 2: Duyệt ảnh chụp CŨ để tìm công cụ bị gỡ khỏi danh sách công bố.
    # Bắt buộc phải duyệt riêng vì vòng trên chỉ thấy những tên còn tồn tại.
    for name, otool in old_by.items():
        if name not in new_by:
            d.removed.append(otool)
    return d
