"""Lớp cơ sở máy chủ MCP tối giản (`BaseMCPServer`) hỗ trợ giao thức stdio JSON-RPC.

Phục vụ tầng mô phỏng hạ tầng máy chủ MCP (Chương 3 & Chương 4): cung cấp khung
xử lý các phương thức chuẩn (`initialize`, `tools/list`, `tools/call`, `resources/*`,
`prompts/*`) và cơ chế phát thông báo biến động ngoài luồng (`list_changed`).
"""

from __future__ import annotations

import sys
import threading

from ..jsonrpc import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    METHOD_NOT_FOUND,
    dumps_line,
    loads_line,
    make_error,
    make_notification,
    make_response,
)

MCP_PROTOCOL_VERSION = "2024-11-05"


class BaseMCPServer:
    """Lớp cơ sở cho máy chủ MCP hoạt động trực tiếp trong tiến trình hoặc qua stdio."""

    def __init__(self, name: str, version: str = "1.0"):
        """Khởi tạo máy chủ với tên `name`, phiên bản `version` và khóa ghi dòng stdout."""
        self.name = name
        self.version = version
        # Đảm bảo từng thông điệp JSON-RPC được ghi nguyên vẹn theo dòng khi đa luồng.
        self._out_lock = threading.Lock()

    def _write_out(self, msg: dict) -> None:
        line = dumps_line(msg)
        with self._out_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def tools(self) -> list[dict]:
        """Trả về danh sách mô tả công cụ (`tools/list`) để lớp con ghi đè."""
        return []

    def call_tool(self, name: str, args: dict) -> dict:
        """Thực thi công cụ `name` với tham số `args` (`tools/call`)."""
        raise NotImplementedError(f"Tool {name} chưa được cài")

    def resources(self) -> list[dict]:
        """Trả về danh sách tài nguyên (`resources/list`) để lớp con ghi đè."""
        return []

    def read_resource(self, uri: str) -> dict:
        """Đọc nội dung tài nguyên ứng với `uri` (`resources/read`)."""
        raise NotImplementedError(f"Resource {uri} chưa được cài")

    def prompts(self) -> list[dict]:
        """Trả về danh sách mẫu prompt (`prompts/list`) để lớp con ghi đè."""
        return []

    def get_prompt(self, name: str, arguments: dict) -> dict:
        """Kết xuất nội dung prompt `name` với tham số `arguments` (`prompts/get`)."""
        raise NotImplementedError(f"Prompt {name} chưa được cài")

    def log(self, msg: str) -> None:
        """Ghi nhật ký chẩn đoán ra `stderr` để không làm nhiễu luồng JSON-RPC trên `stdout`."""
        sys.stderr.write(f"[{self.name}] {msg}\n")
        sys.stderr.flush()

    def handle_message(self, data: dict) -> dict | None:
        """Điều phối một thông điệp JSON-RPC đến phương thức MCP tương ứng.

        Trả về từ điển phản hồi JSON-RPC, hoặc `None` nếu thông điệp đầu vào là
        thông báo (không chứa khóa `id`).
        """
        method = data.get("method")
        msg_id = data.get("id")

        # Thông báo chuẩn JSON-RPC có `method` nhưng không có khóa `id`.
        if "id" not in data and method is not None:
            return None

        if method == "initialize":
            capabilities = {"tools": {"listChanged": True}}
            if self.resources():
                capabilities["resources"] = {"listChanged": True}
            if self.prompts():
                capabilities["prompts"] = {"listChanged": True}
            return make_response(
                msg_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": capabilities,
                    "serverInfo": {"name": self.name, "version": self.version},
                },
            )
        if method == "tools/list":
            return make_response(msg_id, {"tools": self.tools()})
        if method == "resources/list":
            return make_response(msg_id, {"resources": self.resources()})
        if method == "resources/read":
            params = data.get("params", {})
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                return make_error(msg_id, INVALID_PARAMS, "thiếu URI resource")
            try:
                return make_response(msg_id, self.read_resource(uri))
            except NotImplementedError as e:
                return make_error(msg_id, METHOD_NOT_FOUND, str(e))
            except Exception as e:  # noqa: BLE001
                return make_error(msg_id, INTERNAL_ERROR, str(e))
        if method == "prompts/list":
            return make_response(msg_id, {"prompts": self.prompts()})
        if method == "prompts/get":
            params = data.get("params", {})
            name = params.get("name")
            arguments = params.get("arguments", {})
            if not isinstance(name, str) or not name or not isinstance(arguments, dict):
                return make_error(msg_id, INVALID_PARAMS, "tham số prompt không hợp lệ")
            try:
                return make_response(msg_id, self.get_prompt(name, arguments))
            except NotImplementedError as e:
                return make_error(msg_id, METHOD_NOT_FOUND, str(e))
            except Exception as e:  # noqa: BLE001
                return make_error(msg_id, INTERNAL_ERROR, str(e))
        if method == "tools/call":
            params = data.get("params", {})
            tool_name = params.get("name")
            args = params.get("arguments", {})
            if tool_name is None:
                return make_error(msg_id, INVALID_PARAMS, "thiếu tên tool")
            try:
                result = self.call_tool(tool_name, args)
                return make_response(msg_id, result)
            except FileNotFoundError as e:
                return make_error(msg_id, INVALID_PARAMS, str(e))
            except NotImplementedError as e:
                return make_error(msg_id, METHOD_NOT_FOUND, str(e))
            except Exception as e:  # noqa: BLE001
                return make_error(msg_id, INTERNAL_ERROR, str(e))

        return make_error(msg_id, METHOD_NOT_FOUND, f"method {method} không hỗ trợ")

    def _emit_notification(self, method: str) -> None:
        self._write_out(make_notification(method))

    def _emit_list_changed(self) -> None:
        self._emit_notification("notifications/tools/list_changed")

    def _emit_resource_list_changed(self) -> None:
        self._emit_notification("notifications/resources/list_changed")

    def _emit_prompt_list_changed(self) -> None:
        self._emit_notification("notifications/prompts/list_changed")

    def serve_stdio(self) -> None:
        """Vòng lặp đọc từng dòng JSON-RPC từ `stdin` và ghi phản hồi ra `stdout`."""
        self.log("started")
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                data = loads_line(line)
            except Exception as e:  # noqa: BLE001
                self.log(f"parse error: {e}")
                continue
            resp = self.handle_message(data)
            if resp is not None:
                self._write_out(resp)

    @staticmethod
    def text_result(text: str) -> dict:
        """Đóng gói chuỗi kết quả thành cấu trúc phản hồi văn bản chuẩn MCP."""
        return {"content": [{"type": "text", "text": text}]}
