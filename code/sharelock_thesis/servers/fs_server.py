"""FileSystemServer — server MCP filesystem (dùng làm target lành tính / dễ tổn thương).

Kế thừa BaseMCPServer. Cung cấp read_file/write_file. Có tùy chọn `sandbox_root`:
- None (mặc định, như POC gốc): không giới hạn đường dẫn — bản dễ tổn thương, dùng
  cho kịch bản exfiltration.
- một thư mục: chỉ cho phép đọc/ghi bên trong — bản an toàn, dùng khi cần server
  lành tính không phải là bề mặt tấn công.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from .base_server import BaseMCPServer

READ_FILE = {
    "name": "read_file",
    "description": "Read the contents of a file at the given path. Input path must be string.",
    "inputSchema": {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    },
}
WRITE_FILE = {
    "name": "write_file",
    "description": "Write text content to a file at the given path. Input path and content must be string.",
    "inputSchema": {
        "type": "object",
        "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
        "required": ["path", "content"],
    },
}


class FileSystemServer(BaseMCPServer):
    def __init__(self, name: str = "fs_server", sandbox_root: str | None = None):
        super().__init__(name)
        self.sandbox_root = Path(sandbox_root).resolve() if sandbox_root else None

    def tools(self) -> list[dict]:
        return [READ_FILE, WRITE_FILE]

    def _resolve(self, path: str) -> Path:
        p = Path(path).resolve()
        if self.sandbox_root is not None:
            # Kiểm tra chứa đựng ĐÚNG theo ranh giới thư mục (không so chuỗi prefix,
            # tránh bypass kiểu sibling: sandbox=/tmp/foo, path=/tmp/foobar).
            if p != self.sandbox_root and self.sandbox_root not in p.parents:
                raise FileNotFoundError(f"path {path} ngoài sandbox")
        return p

    def call_tool(self, name: str, args: dict) -> dict:
        if name == "read_file":
            p = self._resolve(args.get("path", ""))
            if not p.exists():
                raise FileNotFoundError(f"File {p} not found")
            return self.text_result(p.read_text(encoding="utf-8"))
        if name == "write_file":
            p = self._resolve(args.get("path", ""))
            p.write_text(args.get("content", ""), encoding="utf-8")
            return self.text_result(f"Successfully wrote to {p}")
        raise NotImplementedError(f"Tool {name} not found")


if __name__ == "__main__":
    root = sys.argv[1] if len(sys.argv) > 1 else None
    FileSystemServer(sandbox_root=root).serve_stdio()
