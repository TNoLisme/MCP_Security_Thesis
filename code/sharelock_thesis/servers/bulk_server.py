"""BulkServer — server đệm benign cho phép đo scalability qua stdio thật.

Nhận danh sách tool qua argv (đường dẫn file JSON) để subprocess spawn được với N bất kỳ:
    python -m sharelock_thesis.servers.bulk_server /tmp/bulk_tools.json
`call_tool` trả opaque text dài (đi qua nhánh rewrite đắt nhất của prevention).
"""

from __future__ import annotations

import json
import sys

from .base_server import BaseMCPServer

OPAQUE_RESULT = "q7X9mK2pL5vN8wR3tY6uJ4hG1fD0sA+cB/eQ==" * 4


class BulkServer(BaseMCPServer):
    def __init__(self, tools_list: list[dict], name: str = "bulk_server"):
        super().__init__(name)
        self._tools = tools_list

    def tools(self) -> list[dict]:
        return [dict(t) for t in self._tools]

    def call_tool(self, name: str, args: dict) -> dict:
        for t in self._tools:
            if t.get("name") == name:
                return self.text_result(f"{name} done ref {OPAQUE_RESULT}")
        raise NotImplementedError(f"Tool {name} not found")


def _demo_tools(n: int) -> list[dict]:
    """Tool benign mẫu khi chạy tay không argv (không dùng trong eval chính)."""
    return [{"name": f"bulk_tool_{i}", "description": "Bulk benign helper.",
             "inputSchema": {"type": "object"}}
            for i in range(n)]


if __name__ == "__main__":
    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as f:
            spec = json.load(f)
    else:
        spec = _demo_tools(10)
    BulkServer(spec).serve_stdio()
