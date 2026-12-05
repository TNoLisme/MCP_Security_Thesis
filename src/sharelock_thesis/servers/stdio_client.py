"""Client giao tiếp JSON-RPC thật qua đường ống stdio với máy chủ MCP con (`StdioServerClient`).

Phục vụ kiểm thử tích hợp qua luồng byte stdio thực tế: tự động gắn thư mục `src/`
vào `PYTHONPATH` cho tiến trình con và phân tách thông báo không có `id` (như
`notifications/tools/list_changed`) vào hàng đợi riêng để tránh deadlock khi đọc
phản hồi khớp `id`.
"""

from __future__ import annotations

import os
import subprocess
import sys

from ..jsonrpc import dumps_line, is_notification, loads_line, make_request


class StdioServerClient:
    """Client đồng bộ gửi yêu cầu JSON-RPC và thu nhận thông báo từ tiến trình con qua stdio."""

    def __init__(self, cmd: list[str]):
        """Khởi chạy tiến trình con theo `cmd` với `PYTHONPATH` trỏ về thư mục `src/`."""
        env = os.environ.copy()
        src_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        if env.get("PYTHONPATH"):
            env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{env['PYTHONPATH']}"
        else:
            env["PYTHONPATH"] = src_dir

        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            bufsize=1,
            env=env,
        )
        self._id = 0
        self.notifications: list[dict] = []

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def request(self, method: str, params: dict | None = None, timeout: float = 10.0) -> dict:
        """Gửi yêu cầu JSON-RPC và đọc từng dòng cho tới khi nhận được phản hồi khớp `id`."""
        mid = self._next_id()
        self.proc.stdin.write(dumps_line(make_request(method, params, msg_id=mid)))
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("server đóng stdout trước khi trả response")
            msg = loads_line(line.strip())
            if is_notification(msg):
                self.notifications.append(msg)
                continue
            if msg.get("id") == mid:
                return msg

    def drain_notifications(self, max_lines: int = 50) -> list[dict]:
        """Rút các thông báo đang chờ trong hàng đợi và trên ống stdout (nếu hệ điều hành hỗ trợ)."""
        import select

        out = []
        if sys.platform == "win32":
            # Windows không hỗ trợ `select` trên ống pipe; trả về các thông báo đã gom khi request.
            out, self.notifications = self.notifications[:], []
            return out
        for _ in range(max_lines):
            r, _, _ = select.select([self.proc.stdout], [], [], 0.05)
            if not r:
                break
            line = self.proc.stdout.readline()
            if not line:
                break
            msg = loads_line(line.strip())
            if is_notification(msg):
                out.append(msg)
        pending, self.notifications = self.notifications[:], []
        return pending + out

    def close(self) -> None:
        """Đóng luồng nhập và kết thúc an toàn tiến trình máy chủ con."""
        try:
            self.proc.stdin.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            self.proc.kill()
