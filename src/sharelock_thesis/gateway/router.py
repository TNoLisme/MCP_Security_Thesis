"""Định tuyến chuẩn hoá đa máy chủ (`ServerRouter`).

THUỘC: Chương 3, thành phần 1 (router chuẩn hoá & lịch sử ảnh chụp).
ĐẦU VÀO: dict {server_id: backend}, backend là `BaseMCPServer` chạy cùng tiến
trình hoặc `StdioBackend` nói JSON-RPC qua stdio.
ĐẦU RA: `aggregate_tools_list()`, `flat_tools_namespaced()`, `route_tool_call()`,
         `poll_notifications()`.

Router gắn tiền tố `<server_id>__<tool_name>` để agent thấy một danh sách công
cụ phẳng, và định tuyến ngược lời gọi về đúng máy chủ nguồn.

GIẢ ĐỊNH LIÊN QUAN:
    A1 - Gateway là nơi agent nhìn thấy danh sách công cụ; nếu agent gọi thẳng
         máy chủ thì việc bọc `$ref` có thể bị vô hiệu.
    A5 - Router chuyển tiếp cả resources và prompts, không chỉ tools, để tầng
         phòng ngừa bọc được các kênh còn lại.

VÌ SAO DÙNG TIỀN TỐ `"__"`: dễ đọc trong log và tách được bằng `split(NS_SEP, 1)`.
Điều kiện là `server_id` không chứa `"__"`; `ServerRouter.__init__` kiểm tra ràng
buộc này.

ĐIỂM CHỈNH KHI LIVE CODE:
    - Đổi ký tự phân tách: sửa `NS_SEP`, rà `prevention/enforcer.py`
      (`RESOLVER_TOOL = "gateway__metadata"`) và chạy `pytest tests/test_gateway_and_stdio.py`.
"""

from __future__ import annotations

from ..servers.base_server import BaseMCPServer

# Ký tự phân tách không gian tên giữa `server_id` và `tool_name`.
# Chọn hai dấu gạch dưới vì hiếm khi xuất hiện trong server_id thật, dễ đọc trong
# log, và không xung đột với cú pháp JSON-RPC.
NS_SEP = "__"


class InProcessBackend:
    """Bộ bọc gọi thẳng `BaseMCPServer` trong cùng tiến trình và gom thông báo.

    Vì sao cần lớp bọc này thay vì gọi server trực tiếp: máy chủ trong tiến trình
    ghi thông báo ra `_write_out` (vốn là stdout). Nếu để nguyên, các thông báo
    JSON-RPC ngoài luồng sẽ lẫn vào output của chương trình. Bộ bọc chuyển hướng
    `_write_out` sang một hàng đợi trong bộ nhớ, nhờ đó Tín hiệu 2 vẫn "nghe" được
    `tools/list_changed` mà không cần đường ống thật.

    Thuộc tính:
        server_id     : Định danh máy chủ (trùng khoá trong ServerRouter).
        server        : Thực thể `BaseMCPServer` bên dưới.
        _notifications: Hàng đợi các thông báo JSON-RPC chưa được rút.
    """

    def __init__(self, server_id: str, server: BaseMCPServer):
        """Khởi tạo backend nội bộ và chuyển hướng kênh xuất thông báo về hàng đợi.

        Tham số:
            server_id: Định danh máy chủ.
            server   : Thực thể máy chủ chạy trong tiến trình.
        """
        self.server_id = server_id
        self.server = server
        self._notifications: list[dict] = []

        # Ghi đè phương thức ghi output của server bằng `_capture`.
        # Từ đây, mọi thông báo server "phát ra ngoài" đều rơi vào hàng đợi nội bộ
        # thay vì stdout - nhờ vậy không làm hỏng định dạng JSON-RPC của Gateway.
        server._write_out = self._capture  # type: ignore[method-assign]

    def _capture(self, msg: dict) -> None:
        """Hàm thay thế `_write_out`: chỉ giữ lại thông báo, bỏ qua phản hồi.

        Tham số:
            msg: Một phong bì JSON-RPC do server phát ra.

        Quy tắc phân loại (theo đặc tả JSON-RPC 2.0):
            - Có `id`    -> là RESPONSE (trả lời một yêu cầu) => không phải thông báo.
            - Không `id` và có `method` -> là NOTIFICATION (server chủ động báo).
        Chỉ notification mới được đưa vào hàng đợi vì đó là đầu vào của Tín hiệu 2.
        """
        if "id" not in msg and "method" in msg:
            self._notifications.append(msg)

    def list_tools(self) -> list[dict]:
        """Lấy danh sách mô tả công cụ hiện hành từ máy chủ.

        Giá trị trả về:
            list[dict] mô tả công cụ theo schema MCP (mỗi phần tử có `name`,
            `description`, `inputSchema`, ...).
        """
        return self.server.tools()

    def list_resources(self) -> list[dict]:
        """Lấy danh sách tài nguyên (Resources) do máy chủ công bố.

        Resources là một kênh dữ liệu thứ hai (ngoài tools) mà kẻ tấn công có thể
        lợi dụng để giấu mảnh payload, nên Gateway phải thấy được.
        """
        return self.server.resources()

    def read_resource(self, uri: str) -> dict:
        """Gọi `resources/read` trực tiếp tới máy chủ cho một URI cụ thể.

        Tham số:
            uri: Định danh tài nguyên cần đọc.

        Giá trị trả về:
            dict là trường `result` của phản hồi JSON-RPC (hoặc chính phản hồi nếu
            không có `result`).
        """
        # Dựng một yêu cầu JSON-RPC tối thiểu. `id` cố định = 1 vì đây là gọi
        # đồng bộ trong tiến trình, không cần ghép cặp yêu cầu/phản hồi.
        resp = self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": uri}}
        )
        # Ưu tiên `result`; nếu server trả về cấu trúc khác thì trả nguyên phong bì.
        return resp.get("result", resp) if isinstance(resp, dict) else {}

    def list_prompts(self) -> list[dict]:
        """Lấy danh sách mẫu Prompt do máy chủ công bố.

        Prompt là kênh thứ ba chứa văn bản tự do - cũng nằm trong phạm vi bao phủ
        của tầng prevention (A5).
        """
        return self.server.prompts()

    def get_prompt(self, name: str, arguments: dict) -> dict:
        """Gọi `prompts/get` trực tiếp tới máy chủ với tham số đầu vào.

        Tham số:
            name     : Tên prompt cần kết xuất.
            arguments: Tham số truyền cho prompt (đã được kiểm tra ở tầng trên).

        Giá trị trả về:
            dict `result` của phản hồi JSON-RPC.
        """
        resp = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "prompts/get",
                "params": {"name": name, "arguments": arguments},
            }
        )
        return resp.get("result", resp) if isinstance(resp, dict) else {}

    def call(self, tool: str, args: dict) -> dict:
        """Gọi `tools/call` trực tiếp tới máy chủ và trả về nguyên phong bì JSON-RPC.

        Tham số:
            tool: Tên công cụ NGUYÊN BẢN (chưa gắn tiền tố không gian tên).
            args: Đối số của lời gọi.

        Giá trị trả về:
            dict phong bì JSON-RPC (có thể chứa `result` hoặc `error`).

        Vì sao trả nguyên phong bì chứ không chỉ `result`: tầng prevention cần phân
        biệt lỗi giao thức (`error`) với kết quả thành công, và cần bọc `$ref` vào
        đúng vị trí `result` khi cho phép.
        """
        resp = self.server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool, "arguments": args},
            }
        )
        # `or {}` để không bao giờ trả None cho người gọi.
        return resp or {}

    def drain_notifications(self) -> list[dict]:
        """Rút TOÀN BỘ thông báo đang chờ và làm rỗng hàng đợi.

        Giá trị trả về:
            Bản sao danh sách thông báo tích luỹ từ lần rút trước.

        Vì sao phải làm rỗng: nếu không, thông báo cũ sẽ bị xử lý lặp lại ở mỗi
        lượt poll, khiến Tín hiệu 2 đếm sai số lần biến động và bắn cảnh báo giả.
        """
        out = self._notifications[:]  # sao chép để người gọi giữ được dữ liệu
        self._notifications.clear()   # rồi xoá hàng đợi gốc
        return out


class StdioBackend:
    """Backend giao tiếp JSON-RPC THẬT qua luồng byte stdio với tiến trình máy chủ con.

    Khác với `InProcessBackend`, lớp này dùng cho đối sánh với máy chủ MCP bên
    ngoài (ví dụ `mcp-bastion`) hoặc kiểm thử qua ranh giới tiến trình. Toàn bộ
    trao đổi đi qua ống stdin/stdout theo đúng đặc tả MCP, nên nó cũng là bằng
    chứng rằng Gateway hoạt động ở mức giao thức, không chỉ ở mức hàm Python.

    Thuộc tính:
        server_id: Định danh máy chủ.
        client   : `StdioServerClient` quản lý tiến trình con và ghép yêu cầu/phản hồi.
    """

    def __init__(self, server_id: str, cmd: list[str], initialize: bool = True):
        """Khởi chạy tiến trình máy chủ MCP qua stdio và bắt tay `initialize`.

        Tham số:
            server_id : Định danh máy chủ.
            cmd       : Lệnh khởi chạy tiến trình con (ví dụ ["node", "server.js"]).
            initialize: Có gửi yêu cầu `initialize` ngay hay không. Đặt False khi
                        tiến trình đã được bắt tay ở nơi khác hoặc khi test muốn
                        kiểm soát thứ tự thông điệp.
        """
        # Import cục bộ để tránh phụ thuộc vòng và tránh nạp subprocess khi chỉ
        # dùng backend trong tiến trình.
        from ..servers.stdio_client import StdioServerClient

        self.server_id = server_id
        self.client = StdioServerClient(cmd)
        if initialize:
            # Bắt tay MCP: trao đổi phiên bản giao thức và năng lực hai bên.
            self.client.request("initialize")

    def list_tools(self) -> list[dict]:
        """Gửi `tools/list` qua stdio và trả về danh sách công cụ.

        Cấu trúc phản hồi theo đặc tả: {"result": {"tools": [...]}}.
        """
        return self.client.request("tools/list")["result"]["tools"]

    def list_resources(self) -> list[dict]:
        """Gửi `resources/list` qua stdio và trả về danh sách tài nguyên.

        Dùng `.get("resources", [])` vì máy chủ không hỗ trợ resources có thể bỏ
        hẳn khoá này khỏi `result`.
        """
        return self.client.request("resources/list")["result"].get("resources", [])

    def read_resource(self, uri: str) -> dict:
        """Gửi `resources/read` qua stdio cho URI chỉ định."""
        resp = self.client.request("resources/read", {"uri": uri})
        return resp.get("result", resp)

    def list_prompts(self) -> list[dict]:
        """Gửi `prompts/list` qua stdio và trả về danh sách prompt."""
        return self.client.request("prompts/list")["result"].get("prompts", [])

    def get_prompt(self, name: str, arguments: dict) -> dict:
        """Gửi `prompts/get` qua stdio với tham số tương ứng."""
        resp = self.client.request("prompts/get", {"name": name, "arguments": arguments})
        return resp.get("result", resp)

    def call(self, tool: str, args: dict) -> dict:
        """Gửi `tools/call` qua stdio và trả về nội dung phản hồi."""
        resp = self.client.request("tools/call", {"name": tool, "arguments": args})
        return resp.get("result", resp)

    def drain_notifications(self) -> list[dict]:
        """Rút các thông báo JSON-RPC phát sinh ngoài luồng từ máy chủ con."""
        return self.client.drain_notifications()

    def close(self) -> None:
        """Đóng kết nối stdio và kết thúc tiến trình con.

        Phải gọi khi xong việc, nếu không tiến trình con sẽ treo và giữ ống mở,
        làm pytest không thoát được (nguyên nhân 2 test stdio bị skip trên Windows).
        """
        self.client.close()


def _is_backend(obj: object) -> bool:
    """Kiểm tra đối tượng đã cài đặt đủ giao diện backend tối thiểu hay chưa.

    Vì sao cần duck-typing thay vì `isinstance`: cho phép truyền vào bất kỳ đối
    tượng nào có ba phương thức cần thiết (kể cả mock trong test), không bắt buộc
    phải kế thừa từ một lớp cụ thể.

    Tham số:
        obj: Đối tượng cần kiểm tra.

    Giá trị trả về:
        True nếu có đủ `list_tools`, `call`, `drain_notifications` và đều gọi được.
    """
    return all(
        callable(getattr(obj, m, None))
        for m in ("list_tools", "call", "drain_notifications")
    )


class ServerRouter:
    """Bộ định tuyến hợp nhất nhiều máy chủ MCP tại MỘT điểm quan sát duy nhất.

    Thuộc tính:
        backends: {server_id: backend}. Mọi giá trị đều tuân theo giao diện
                  `list_tools / call / drain_notifications` (+ tuỳ chọn resources,
                  prompts) để phần còn lại của Gateway không cần biết backend là
                  trong tiến trình hay qua stdio.
    """

    def __init__(self, backends: dict[str, BaseMCPServer]):
        """Khởi tạo bộ định tuyến từ ánh xạ {server_id: server_hoặc_backend}.

        Tham số:
            backends: Ánh xạ máy chủ, giá trị có thể là `BaseMCPServer` (sẽ được
                      bọc thành `InProcessBackend`) hoặc backend đã đủ giao diện.

        Ngoại lệ:
            ValueError: Nếu `server_id` chứa dấu phân tách `NS_SEP`, vì khi đó
            `route_tool_call` sẽ tách sai và gửi lời gọi nhầm máy chủ.
        """
        # Bước 1: Kiểm tra ràng buộc không gian tên TRƯỚC khi nhận bất kỳ máy chủ.
        for sid in backends:
            if NS_SEP in sid:
                raise ValueError(
                    f"server_id không được chứa '{NS_SEP}' (gây trùng namespace): {sid!r}"
                )

        # Bước 2: Chuẩn hoá mọi giá trị thành backend đúng giao diện.
        # Nếu đã là backend (mock, StdioBackend) thì giữ nguyên; nếu là
        # BaseMCPServer thuần thì bọc bằng InProcessBackend để bắt thông báo.
        self.backends: dict[str, InProcessBackend] = {
            sid: (srv if _is_backend(srv) else InProcessBackend(sid, srv))
            for sid, srv in backends.items()
        }

    def aggregate_tools_list(self) -> dict[str, list[dict]]:
        """Thu thập danh sách công cụ NGUYÊN BẢN từ mọi máy chủ.

        Giá trị trả về:
            dict {server_id: [mô tả công cụ]}. Tên công cụ ở đây CHƯA có tiền tố,
            vì tầng phát hiện cần thấy mô tả đúng như máy chủ công bố.
        """
        return {sid: b.list_tools() for sid, b in self.backends.items()}

    def aggregate_resources_list(self) -> dict[str, list[dict]]:
        """Thu thập danh sách tài nguyên từ mọi máy chủ theo `server_id`."""
        return {sid: b.list_resources() for sid, b in self.backends.items()}

    def aggregate_prompts_list(self) -> dict[str, list[dict]]:
        """Thu thập danh sách prompt từ mọi máy chủ theo `server_id`."""
        return {sid: b.list_prompts() for sid, b in self.backends.items()}

    def read_resource(self, server_id: str, uri: str) -> dict:
        """Đọc tài nguyên từ máy chủ nguồn `server_id` theo `uri`.

        Ngoại lệ:
            KeyError: Nếu `server_id` không có trong bộ định tuyến.
        """
        if server_id not in self.backends:
            raise KeyError(f"server {server_id} không tồn tại")
        return self.backends[server_id].read_resource(uri)

    def get_prompt(self, server_id: str, name: str, arguments: dict) -> dict:
        """Lấy nội dung prompt đã kết xuất từ máy chủ nguồn `server_id`.

        Ngoại lệ:
            KeyError: Nếu `server_id` không tồn tại.
        """
        if server_id not in self.backends:
            raise KeyError(f"server {server_id} không tồn tại")
        return self.backends[server_id].get_prompt(name, arguments)

    @staticmethod
    def namespace_from_aggregate(agg: dict[str, list[dict]]) -> list[dict]:
        """Dựng danh sách công cụ phẳng có tiền tố `<server_id>__<tool>` từ `agg`.

        Tham số:
            agg: Kết quả của `aggregate_tools_list()`.

        Giá trị trả về:
            list[dict] phẳng, mỗi phần tử là BẢN SAO của mô tả gốc với `name`
            đã được gắn tiền tố.

        Vì sao là `@staticmethod`: hàm này là phép biến đổi thuần, không đọc
        trạng thái của router. Nhờ vậy gateway có thể dùng lại trên một `agg`
        đã lấy sẵn - bảo đảm tác tử và bộ phát hiện quan sát CÙNG một ảnh chụp,
        không gọi `tools/list` hai lần (tránh TOCTOU: máy chủ đổi nội dung giữa
        hai lần gọi).

        Vì sao `dict(tool)` (sao chép nông): không được sửa `name` trên dict gốc
        của máy chủ, nếu không lần gọi sau sẽ thấy tên đã bị nhân đôi tiền tố.
        """
        flat: list[dict] = []
        for sid, raw_tools in agg.items():
            for tool in raw_tools:
                # Sao chép nông để giữ nguyên dict gốc trong `agg`.
                t = dict(tool)
                # Gắn không gian tên: đây là dạng tên DUY NHẤT mà agent được thấy.
                t["name"] = f"{sid}{NS_SEP}{tool['name']}"
                flat.append(t)
        return flat

    def flat_tools_namespaced(self) -> list[dict]:
        """Thu thập và gắn không gian tên cho toàn bộ công cụ khi gọi độc lập.

        Lưu ý: hàm này tự gọi `tools/list`. Trong luồng `on_tools_list` của gateway,
        nên dùng `namespace_from_aggregate(agg)` với `agg` đã lấy sẵn để tránh
        gọi máy chủ hai lần.
        """
        return self.namespace_from_aggregate(self.aggregate_tools_list())

    def poll_notifications(self) -> list[tuple[str, dict]]:
        """Gom toàn bộ thông báo đang chờ từ mọi máy chủ.

        Giá trị trả về:
            list[(server_id, thông báo JSON-RPC)]. Cặp `server_id` cần thiết vì
            Tín hiệu 2 phải biết thông báo đến từ máy chủ nào để tra đúng ảnh chụp
            trước đó khi so sánh công cụ bị đổi.

        Thông báo điển hình: `notifications/tools/list_changed` - dấu hiệu máy chủ
        vừa thay đổi danh sách công cụ, là mầm của rug-pull.
        """
        out: list[tuple[str, dict]] = []
        for sid, b in self.backends.items():
            for note in b.drain_notifications():
                out.append((sid, note))
        return out

    def route_tool_call(self, namespaced_name: str, args: dict) -> dict:
        """Định tuyến lời gọi `tools/call` có tiền tố không gian tên về đúng máy chủ.

        Tham số:
            namespaced_name: Tên công cụ dạng `<server_id>__<tool_name>`.
            args           : Đối số của lời gọi.

        Giá trị trả về:
            Phong bì JSON-RPC do máy chủ nguồn trả về.

        Ngoại lệ:
            ValueError: Tên công cụ thiếu tiền tố không gian tên.
            KeyError  : `server_id` không tồn tại trong bộ định tuyến.
        """
        # Bước 1: Bắt buộc phải có tiền tố, nếu không không biết gửi cho ai.
        if NS_SEP not in namespaced_name:
            raise ValueError(f"tên tool phải có namespace: {namespaced_name}")

        # Bước 2: Tách đúng MỘT lần (`maxsplit=1`) để phần còn lại giữ nguyên tên
        # công cụ, kể cả khi tên công cụ có chứa chuỗi "__".
        sid, tool = namespaced_name.split(NS_SEP, 1)

        # Bước 3: Xác nhận máy chủ đích tồn tại trước khi gọi.
        if sid not in self.backends:
            raise KeyError(f"server {sid} không tồn tại")

        # Bước 4: Chuyển tiếp lời gọi với tên công cụ NGUYÊN BẢN (đã bỏ tiền tố).
        return self.backends[sid].call(tool, args)

    def server_of(self, namespaced_name: str) -> str:
        """Tách và trả về `server_id` từ tên công cụ đã gắn không gian tên.

        Dùng để tra ngược máy chủ nguồn khi chỉ có tên công cụ (ví dụ khi cần
        ghi phát hiện hoặc kiểm tra chính sách theo máy chủ).

        Tham số:
            namespaced_name: Tên công cụ dạng `<server_id>__<tool_name>`.

        Giá trị trả về:
            Chuỗi `server_id`. Nếu tên không có tiền tố, trả về chính chuỗi đó
            (phần trước dấu phân tách đầu tiên).
        """
        return namespaced_name.split(NS_SEP, 1)[0]
