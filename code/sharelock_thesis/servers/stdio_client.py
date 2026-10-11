"""StdioServerClient — nói JSON-RPC THẬT với một MCP server chạy dưới subprocess.

Đây là đường MITM byte-stream thật (khác InProcessBackend gọi hàm trực tiếp). Dùng để
xác nhận serve_stdio() của server hoạt động đúng khi ghép với client qua ống stdio,
kể cả việc đọc notification tools/list_changed không-id mà KHÔNG deadlock.

Đọc non-blocking notification bằng cách: mỗi lần gửi request có id, đọc các dòng cho
tới khi gặp response khớp id; mọi dòng notification (không id) gặp trên đường được xếp
vào hàng đợi thay vì nhầm là response — đây chính là cách tránh bẫy deadlock stdio.
"""

from __future__ import annotations

import os

import subprocess
import sys

from ..jsonrpc import dumps_line, is_notification, loads_line, make_request


class StdioServerClient:
    def __init__(self, cmd: list[str]):
        env = os.environ.copy()
        code_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        if "PYTHONPATH" in env and env["PYTHONPATH"]:
            env["PYTHONPATH"] = f"{code_dir}{os.pathsep}{env['PYTHONPATH']}"
        else:
            env["PYTHONPATH"] = code_dir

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
        """Gửi request, đọc tới khi gặp response khớp id; notification gặp giữa chừng
        được xếp vào self.notifications (không nhầm là response -> không deadlock)."""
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
        """Đọc thêm các notification đang chờ (non-blocking-ish qua poll ngắn)."""
        import select

        out = []
        if sys.platform == "win32":
            # Windows: không dùng select trên pipe; dựa vào notification đã gom khi request.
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
        try:
            self.proc.stdin.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            self.proc.kill()
