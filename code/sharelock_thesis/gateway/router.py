"""ServerRouter — quạt (fan-out) một agent qua NHIỀU MCP server tại một điểm quan sát.

Đây là thay đổi cấu trúc lớn nhất so với POC single-server. Router:
- Giữ nhiều backend server (mặc định IN-PROCESS: các object BaseMCPServer gọi trực
  tiếp handle_message — tránh hoàn toàn bẫy deadlock stdio khi server đẩy
  notification tools/list_changed ngoài luồng; đây là đường chuẩn cho thí nghiệm).
- Namespacing tên tool: `serverid__tool` để tránh trùng tên giữa các server.
- `aggregate_tools_list()` -> {server_id: [tool dict]} — view cross-tool.
- `poll_notifications()` -> danh sách notification chưa xử lý (vd list_changed).
- `route_tool_call(namespaced_name, args)` -> kết quả từ đúng server.

Chế độ subprocess/stdio được để mở rộng sau (SubprocessBackend) nhưng thí nghiệm
chính dùng in-process cho tất định và tốc độ.
"""

from __future__ import annotations

from ..servers.base_server import BaseMCPServer

NS_SEP = "__"


class InProcessBackend:
    """Bọc một BaseMCPServer để router gọi trực tiếp + hứng notification của nó."""

    def __init__(self, server_id: str, server: BaseMCPServer):
        self.server_id = server_id
        self.server = server
        self._notifications: list[dict] = []
        # chuyển hướng notification của server vào hàng đợi thay vì ghi stdout
        server._write_out = self._capture  # type: ignore[method-assign]

    def _capture(self, msg: dict) -> None:
        # chỉ giữ notification (không id); response có id thì bỏ qua ở chế độ in-process.
        # GIẢ ĐỊNH: chế độ in-process là ĐƠN LUỒNG — rug-pull chạy đồng bộ trong cùng
        # luồng gọi, nên _capture/drain không cần khóa. Nếu sau này thêm bộ phát
        # notification chạy nền, phải bọc _capture và drain_notifications bằng Lock.
        if "id" not in msg and "method" in msg:
            self._notifications.append(msg)

    def list_tools(self) -> list[dict]:
        return self.server.tools()

    def list_resources(self) -> list[dict]:
        return self.server.resources()

    def read_resource(self, uri: str) -> dict:
        resp = self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": uri}}
        )
        return resp.get("result", resp) if isinstance(resp, dict) else {}

    def list_prompts(self) -> list[dict]:
        return self.server.prompts()

    def get_prompt(self, name: str, arguments: dict) -> dict:
        resp = self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "prompts/get",
             "params": {"name": name, "arguments": arguments}}
        )
        return resp.get("result", resp) if isinstance(resp, dict) else {}

    def call(self, tool: str, args: dict) -> dict:
        resp = self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": tool, "arguments": args}}
        )
        return resp or {}

    def drain_notifications(self) -> list[dict]:
        out = self._notifications[:]
        self._notifications.clear()
        return out


class StdioBackend:
    """Backend nói JSON-RPC THẬT với một MCP server chạy dưới subprocess (byte stream).

    Cùng giao diện với `InProcessBackend` (`list_tools`/`call`/`drain_notifications`) nên
    `ServerRouter` — và do đó cả `DetectorGateway` — dùng được KHÔNG cần sửa gì. Đây là
    thứ đóng khoảng cách "logic detector chỉ chạy in-process" nêu ở threat-to-validity:
    với backend này, toàn bộ pipeline Signal 1 + Signal 2 + Fusion + mitigation chạy trên
    đúng luồng byte stdio mà một triển khai production dùng, kể cả việc notification
    `tools/list_changed` đến ngoài luồng request-response.

    Sở hữu tiến trình con: gọi `close()` khi xong (hoặc dùng router qua context ngoài).
    """

    def __init__(self, server_id: str, cmd: list[str], initialize: bool = True):
        from ..servers.stdio_client import StdioServerClient

        self.server_id = server_id
        self.client = StdioServerClient(cmd)
        if initialize:
            self.client.request("initialize")

    def list_tools(self) -> list[dict]:
        return self.client.request("tools/list")["result"]["tools"]

    def list_resources(self) -> list[dict]:
        return self.client.request("resources/list")["result"].get("resources", [])

    def read_resource(self, uri: str) -> dict:
        resp = self.client.request("resources/read", {"uri": uri})
        return resp.get("result", resp)

    def list_prompts(self) -> list[dict]:
        return self.client.request("prompts/list")["result"].get("prompts", [])

    def get_prompt(self, name: str, arguments: dict) -> dict:
        resp = self.client.request("prompts/get", {"name": name, "arguments": arguments})
        return resp.get("result", resp)

    def call(self, tool: str, args: dict) -> dict:
        resp = self.client.request("tools/call", {"name": tool, "arguments": args})
        return resp.get("result", resp)

    def drain_notifications(self) -> list[dict]:
        return self.client.drain_notifications()

    def close(self) -> None:
        self.client.close()


def _is_backend(obj: object) -> bool:
    """True nếu obj đã là một backend hoàn chỉnh (không cần bọc InProcessBackend)."""
    return all(
        callable(getattr(obj, m, None))
        for m in ("list_tools", "call", "drain_notifications")
    )


class ServerRouter:
    def __init__(self, backends: dict[str, BaseMCPServer]):
        """backends: {server_id: BaseMCPServer instance} — sẽ được bọc InProcessBackend.

        CŨNG chấp nhận backend ĐÃ DỰNG SẴN (bất kỳ object có `list_tools()`, `call()`,
        `drain_notifications()`), ví dụ `StdioBackend`. Nhờ đó CHÍNH `DetectorGateway`
        chạy được trên đường byte stdio thật mà không phải sửa gì trong gateway — đóng
        khoảng cách in-process vs stdio nêu ở threat-to-validity của luận văn."""
        for sid in backends:
            if NS_SEP in sid:
                raise ValueError(
                    f"server_id không được chứa '{NS_SEP}' (gây trùng namespace): {sid!r}"
                )
        self.backends: dict[str, InProcessBackend] = {
            sid: (srv if _is_backend(srv) else InProcessBackend(sid, srv))
            for sid, srv in backends.items()
        }

    def aggregate_tools_list(self) -> dict[str, list[dict]]:
        """{server_id: [tool dict]} — hợp nhất tools/list của mọi server."""
        return {sid: b.list_tools() for sid, b in self.backends.items()}

    def aggregate_resources_list(self) -> dict[str, list[dict]]:
        """{server_id: [resource dict]} — giữ origin để route resources/read."""
        return {sid: b.list_resources() for sid, b in self.backends.items()}

    def aggregate_prompts_list(self) -> dict[str, list[dict]]:
        """{server_id: [prompt dict]} — giữ origin để route prompts/get."""
        return {sid: b.list_prompts() for sid, b in self.backends.items()}

    def read_resource(self, server_id: str, uri: str) -> dict:
        if server_id not in self.backends:
            raise KeyError(f"server {server_id} không tồn tại")
        return self.backends[server_id].read_resource(uri)

    def get_prompt(self, server_id: str, name: str, arguments: dict) -> dict:
        if server_id not in self.backends:
            raise KeyError(f"server {server_id} không tồn tại")
        return self.backends[server_id].get_prompt(name, arguments)

    @staticmethod
    def namespace_from_aggregate(agg: dict[str, list[dict]]) -> list[dict]:
        """Danh sách phẳng cho agent, tên tool đã namespace, XÂY TỪ một `agg` đã có sẵn
        (KHÔNG gọi lại `server.tools()`). Dùng cùng một lần gọi tools() với snapshot mà
        detector phân tích — xem `flat_tools_namespaced` vì sao việc gọi tools() 2 lần/
        request là một lỗ hổng thật."""
        flat: list[dict] = []
        for sid, raw_tools in agg.items():
            for tool in raw_tools:
                t = dict(tool)
                t["name"] = f"{sid}{NS_SEP}{tool['name']}"
                flat.append(t)
        return flat

    def flat_tools_namespaced(self) -> list[dict]:
        """Danh sách phẳng cho agent, tên tool đã namespace để không trùng.

        CẢNH BÁO (đã vá ở DetectorGateway, giữ hàm này chỉ để tương thích ngược/dùng
        ngoài gateway): hàm này gọi LẠI `server.tools()` — nếu gọi cùng `aggregate_tools_list()`
        trong một request logic, một server KHÔNG idempotent (trả nội dung khác nhau
        giữa 2 lần gọi liên tiếp, ví dụ dựa vào biến đếm nội bộ) có thể cho AGENT thấy
        share/trigger thật ở lần gọi này nhưng cho DETECTOR thấy bản sạch ở lần gọi khác
        (hoặc ngược lại) — detector không bao giờ phân tích đúng thứ agent nhận. Vì vậy
        `DetectorGateway.on_tools_list()` KHÔNG gọi hàm này nữa; nó gọi `aggregate_tools_list()`
        MỘT LẦN rồi dùng `namespace_from_aggregate()` trên chính kết quả đó để đảm bảo agent
        và detector luôn thấy CÙNG một snapshot. Hàm này vẫn đúng/an toàn khi gọi độc lập
        (không kèm gọi aggregate_tools_list() khác trong cùng request)."""
        return self.namespace_from_aggregate(self.aggregate_tools_list())

    def poll_notifications(self) -> list[tuple[str, dict]]:
        """Gom notification (vd tools/list_changed) từ mọi backend. Không blocking."""
        out: list[tuple[str, dict]] = []
        for sid, b in self.backends.items():
            for note in b.drain_notifications():
                out.append((sid, note))
        return out

    def route_tool_call(self, namespaced_name: str, args: dict) -> dict:
        """Định tuyến lời gọi tool đã namespace về đúng server."""
        if NS_SEP not in namespaced_name:
            raise ValueError(f"tên tool phải có namespace: {namespaced_name}")
        sid, tool = namespaced_name.split(NS_SEP, 1)
        if sid not in self.backends:
            raise KeyError(f"server {sid} không tồn tại")
        return self.backends[sid].call(tool, args)

    def server_of(self, namespaced_name: str) -> str:
        return namespaced_name.split(NS_SEP, 1)[0]
