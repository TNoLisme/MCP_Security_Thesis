"""BaseMCPServer — khung server MCP tối giản trên stdio JSON-RPC.

Refactor vòng lặp hand-rolled của POC (my_fs_mcp.py) thành lớp cơ sở tái dùng.
Server con override:
- `tools()` -> danh sách tool (mỗi tool là dict có name/description/inputSchema).
- `call_tool(name, args)` -> kết quả (dict content MCP) hoặc raise để báo lỗi.

Hỗ trợ `initialize`, `tools/list`, `tools/call`, và bỏ qua notification đến. Có
cơ chế phát notification `tools/list_changed` ra client (dùng cho rug-pull của
PoisonedServer): server con gọi `self._emit_list_changed()` để đẩy notification ra
stdout ngoài luồng request-response.
"""

from __future__ import annotations

import sys
import threading
from typing import Any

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
    def __init__(self, name: str, version: str = "1.0"):
        self.name = name
        self.version = version
        # Bảo vệ stdout khi notification được phát từ luồng nền (rug-pull) song song
        # với luồng ghi phản hồi — đảm bảo mỗi dòng JSON ghi nguyên vẹn (line-atomic).
        self._out_lock = threading.Lock()

    def _write_out(self, msg: dict) -> None:
        line = dumps_line(msg)
        with self._out_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    # ------- Hook cho server con override -------
    def tools(self) -> list[dict]:
        return []

    def call_tool(self, name: str, args: dict) -> dict:
        raise NotImplementedError(f"Tool {name} chưa được cài")

    def resources(self) -> list[dict]:
        return []

    def read_resource(self, uri: str) -> dict:
        raise NotImplementedError(f"Resource {uri} chưa được cài")

    def prompts(self) -> list[dict]:
        return []

    def get_prompt(self, name: str, arguments: dict) -> dict:
        raise NotImplementedError(f"Prompt {name} chưa được cài")

    # ------- Ghi log stderr (không lẫn vào luồng JSON-RPC stdout) -------
    def log(self, msg: str) -> None:
        sys.stderr.write(f"[{self.name}] {msg}\n")
        sys.stderr.flush()

    # ------- Xử lý một request, trả về dict phản hồi (hoặc None nếu là notification) -------
    def handle_message(self, data: dict) -> dict | None:
        method = data.get("method")
        msg_id = data.get("id")

        # Notification = có 'method' NHƯNG không có key 'id' (dựa vào sự VẮNG MẶT của
        # key, không phải giá trị None — để request với id=0 hay id=null vẫn được xử lý).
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
            except Exception as e:  # noqa: BLE001 - server con có thể ném lỗi bất kỳ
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
            except Exception as e:  # noqa: BLE001 - server con có thể ném lỗi bất kỳ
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
            except Exception as e:  # noqa: BLE001 - server con có thể ném lỗi bất kỳ
                return make_error(msg_id, INTERNAL_ERROR, str(e))

        return make_error(msg_id, METHOD_NOT_FOUND, f"method {method} không hỗ trợ")

    # ------- Phát notification cho danh sách MCP primitive -------
    def _emit_notification(self, method: str) -> None:
        self._write_out(make_notification(method))

    def _emit_list_changed(self) -> None:
        self._emit_notification("notifications/tools/list_changed")

    def _emit_resource_list_changed(self) -> None:
        self._emit_notification("notifications/resources/list_changed")

    def _emit_prompt_list_changed(self) -> None:
        self._emit_notification("notifications/prompts/list_changed")

    # ------- Vòng lặp stdio -------
    def serve_stdio(self) -> None:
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
        """Bọc chuỗi thành content MCP chuẩn."""
        return {"content": [{"type": "text", "text": text}]}
