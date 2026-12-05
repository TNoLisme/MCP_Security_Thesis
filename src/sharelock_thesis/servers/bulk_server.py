"""Máy chủ MCP đệm lành tính (`BulkServer`) phục vụ đo khả năng mở rộng qua stdio.

Nhận danh sách công cụ qua tệp JSON ở đối số dòng lệnh để khởi chạy tiến trình con
với số lượng công cụ `N` tùy ý; phản hồi `call_tool` trả chuỗi có entropy cao nhằm
kích hoạt nhánh bọc tham chiếu ở chiều kết quả về của lớp phòng ngừa.
"""

from __future__ import annotations

import json
import sys

from .base_server import BaseMCPServer

# Chuỗi kết quả mẫu đủ dài và có entropy cao để kích hoạt cổng lọc chiều phản hồi.
OPAQUE_RESULT = "q7X9mK2pL5vN8wR3tY6uJ4hG1fD0sA+cB/eQ==" * 4


class BulkServer(BaseMCPServer):
    """Máy chủ giả lập số lượng lớn công cụ lành tính phục vụ đánh giá hiệu năng."""

    def __init__(self, tools_list: list[dict], name: str = "bulk_server"):
        """Khởi tạo máy chủ với danh sách mô tả công cụ `tools_list`."""
        super().__init__(name)
        self._tools = tools_list

    def tools(self) -> list[dict]:
        """Trả về bản sao nông danh sách công cụ đã nạp."""
        return [dict(t) for t in self._tools]

    def call_tool(self, name: str, args: dict) -> dict:
        """Trả về kết quả chứa chuỗi `OPAQUE_RESULT` nếu `name` tồn tại trong danh sách."""
        for t in self._tools:
            if t.get("name") == name:
                return self.text_result(f"{name} done ref {OPAQUE_RESULT}")
        raise NotImplementedError(f"Tool {name} not found")


def _demo_tools(n: int) -> list[dict]:
    """Sinh `n` công cụ mẫu lành tính khi chạy độc lập không có tệp cấu hình."""
    return [
        {
            "name": f"bulk_tool_{i}",
            "description": "Bulk benign helper.",
            "inputSchema": {"type": "object"},
        }
        for i in range(n)
    ]


if __name__ == "__main__":
    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as f:
            spec = json.load(f)
    else:
        spec = _demo_tools(10)
    BulkServer(spec).serve_stdio()
