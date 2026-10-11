# -*- coding: utf-8 -*-
"""Hiện thực giao thức JSON-RPC 2.0 theo chuẩn phân tách dòng (line-delimited) trên luồng stdio.

Module này cung cấp các hàm tạo và phân tích cú pháp thông điệp JSON-RPC 2.0 theo đặc tả
của giao thức Model Context Protocol (MCP). Mỗi thông điệp trao đổi giữa MCP Client, Gateway
và MCP Server là một chuỗi JSON hợp lệ được kết thúc bằng ký tự xuống dòng ('\n').

Các thành phần chính:
- Mã lỗi chuẩn theo đặc tả JSON-RPC 2.0 (PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND,...).
- Các hàm dựng thông điệp: make_request, make_response, make_error, make_notification.
- Các hàm chuyển đổi chuỗi: dumps_line (tuần tự hóa kèm ký tự '\n') và loads_line.
"""

from __future__ import annotations

import json
from typing import Any

__all__ = [
    "JSONRPC_VERSION",
    "PARSE_ERROR",
    "INVALID_REQUEST",
    "METHOD_NOT_FOUND",
    "INVALID_PARAMS",
    "INTERNAL_ERROR",
    "make_request",
    "make_response",
    "make_error",
    "make_notification",
    "is_notification",
    "dumps_line",
    "loads_line",
]

# Phiên bản chuẩn của giao thức JSON-RPC
JSONRPC_VERSION = "2.0"

# Sentinel dùng để phân biệt giữa trường hợp "không truyền id" và "id = None / 0"
# (Cả hai trường hợp id = None hoặc id = 0 đều là định danh hợp lệ trong JSON-RPC).
_UNSET = object()

# Bảng mã lỗi chuẩn hóa theo đặc tả JSON-RPC 2.0
PARSE_ERROR = -32700       # Lỗi cú pháp khi máy chủ nhận JSON không hợp lệ
INVALID_REQUEST = -32600   # Cấu trúc JSON gửi lên không đúng định dạng Request
METHOD_NOT_FOUND = -32601  # Phương thức yêu cầu không tồn tại hoặc chưa được hỗ trợ
INVALID_PARAMS = -32602    # Tham số truyền vào phương thức không hợp lệ
INTERNAL_ERROR = -32603    # Lỗi nội bộ trong quá trình xử lý của máy chủ


def make_request(method: str, params: dict | None = None, msg_id: Any = _UNSET) -> dict:
    """Khởi tạo một yêu cầu (Request) JSON-RPC 2.0.

    Tham số:
        method: Tên phương thức RPC cần gọi (ví dụ: 'tools/list', 'tools/call').
        params: Từ điển chứa các tham số truyền cho phương thức (tùy chọn).
        msg_id: Mã định danh của yêu cầu. Nếu để mặc định (_UNSET), hàm sẽ tạo thông điệp
                thông báo (notification) không yêu cầu phản hồi. Nếu truyền giá trị cụ thể
                (kể cả 0 hoặc None), msg_id sẽ được bảo lưu chính xác.

    Trả về:
        Từ điển biểu diễn đối tượng Request JSON-RPC 2.0 hợp lệ.
    """
    req: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "method": method}
    if params is not None:
        req["params"] = params
    if msg_id is not _UNSET:
        req["id"] = msg_id
    return req


def make_response(msg_id: Any, result: Any) -> dict:
    """Khởi tạo một phản hồi thành công (Success Response) JSON-RPC 2.0.

    Tham số:
        msg_id: Mã định danh của yêu cầu tương ứng cần phản hồi.
        result: Dữ liệu kết quả trả về từ phương thức đã thực thi.

    Trả về:
        Từ điển biểu diễn đối tượng Response thành công.
    """
    return {"jsonrpc": JSONRPC_VERSION, "id": msg_id, "result": result}


def make_error(msg_id: Any, code: int, message: str, data: Any = None) -> dict:
    """Khởi tạo một phản hồi lỗi (Error Response) JSON-RPC 2.0.

    Tham số:
        msg_id: Mã định danh của yêu cầu tương ứng (có thể là None nếu không phân tích được id).
        code: Mã số nguyên biểu thị loại lỗi (ví dụ: INVALID_PARAMS, INTERNAL_ERROR).
        message: Chuỗi thông báo mô tả ngắn gọn về lỗi đã xảy ra.
        data: Thông tin chi tiết bổ sung về ngữ cảnh lỗi (tùy chọn).

    Trả về:
        Từ điển biểu diễn đối tượng Error Response chuẩn JSON-RPC 2.0.
    """
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": JSONRPC_VERSION, "id": msg_id, "error": err}


def make_notification(method: str, params: dict | None = None) -> dict:
    """Khởi tạo một thông điệp thông báo một chiều (Notification).

    Notification là một yêu cầu đặc biệt KHÔNG chứa trường 'id'. Máy chủ nhận thông điệp
    này để cập nhật trạng thái mà không bao giờ gửi phản hồi ngược lại cho phía gọi.
    Trong MCP, notification được dùng phổ biến cho sự kiện `notifications/tools/list_changed`
    (điểm có thể xảy ra tấn công thay đổi danh sách công cụ bất ngờ - rug-pull attack).

    Tham số:
        method: Tên sự kiện thông báo.
        params: Dữ liệu đính kèm sự kiện (tùy chọn).

    Trả về:
        Từ điển biểu diễn thông điệp Notification hợp lệ.
    """
    note: dict[str, Any] = {"jsonrpc": JSONRPC_VERSION, "method": method}
    if params is not None:
        note["params"] = params
    return note


def is_notification(msg: dict) -> bool:
    """Kiểm tra xem một thông điệp có phải là Notification hay không.

    Theo chuẩn JSON-RPC 2.0, một thông điệp là Notification khi và chỉ khi
    nó có chứa khóa 'method' nhưng KHÔNG chứa khóa 'id'.
    """
    return "method" in msg and "id" not in msg


def dumps_line(msg: dict) -> str:
    """Tuần tự hóa đối tượng thông điệp thành chuỗi JSON một dòng kết thúc bằng '\n'.

    Sử dụng ensure_ascii=False để giữ nguyên các ký tự Unicode/tiếng Việt nguyên vẹn,
    đáp ứng yêu cầu truyền tải trực tiếp qua đường ống stdio.
    """
    return json.dumps(msg, ensure_ascii=False) + "\n"


def loads_line(line: str) -> dict:
    """Giải tuần tự hóa một dòng chuỗi JSON thành từ điển thông điệp.

    Ném ra ngoại lệ json.JSONDecodeError nếu cấu trúc dòng không phải JSON hợp lệ.
    """
    return json.loads(line)
