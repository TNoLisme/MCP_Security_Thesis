"""Máy chủ MCP hệ thống tệp (`FileSystemServer`) dùng làm đích tác vụ trong thử nghiệm.

Cung cấp hai công cụ `read_file` và `write_file`, hỗ trợ tham số `sandbox_root`:
  - `sandbox_root=None`: không giới hạn đường dẫn (dùng cho kịch bản kiểm thử sink).
  - `sandbox_root=<dir>`: giới hạn đọc/ghi nằm gọn trong thư mục sandbox bằng đối
    chiếu cha thư mục chuẩn hóa (ngăn thoát thư mục theo tiền tố tên giống nhau).
"""

from __future__ import annotations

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
    """Máy chủ MCP cung cấp thao tác đọc/ghi tệp có kiểm tra ranh giới sandbox tùy chọn."""

    def __init__(self, name: str = "fs_server", sandbox_root: str | None = None):
        """Khởi tạo máy chủ tệp với thư mục giới hạn `sandbox_root` (nếu có)."""
        super().__init__(name)
        self.sandbox_root = Path(sandbox_root).resolve() if sandbox_root else None

    def tools(self) -> list[dict]:
        """Công bố hai công cụ `read_file` và `write_file`."""
        return [READ_FILE, WRITE_FILE]

    def _resolve(self, path: str) -> Path:
        p = Path(path).resolve()
        if self.sandbox_root is not None:
            # Kiểm tra ranh giới thư mục theo Path.parents thay vì so khớp chuỗi tiền tố.
            if p != self.sandbox_root and self.sandbox_root not in p.parents:
                raise FileNotFoundError(f"path {path} ngoài sandbox")
        return p

    def call_tool(self, name: str, args: dict) -> dict:
        """Thực thi `read_file` hoặc `write_file` trong phạm vi cho phép."""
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
