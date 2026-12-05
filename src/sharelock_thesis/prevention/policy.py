"""Bản đồ 7 vùng kênh bảo vệ và hai chính sách phát hành (`Policy`).

THUỘC: Chương 3, thành phần 3 - lớp phòng ngừa liên kết ngữ cảnh trễ.
ĐẦU VÀO: `ToolRecord` (chiều `tools/list`) hoặc dict kết quả (chiều `tools/call`), kèm `Policy`.
ĐẦU RA: danh sách `ProtectedLeaf` (mỗi phần tử là một đơn vị giải phóng để sổ cái đếm).

PHẠM VI 7 VÙNG:
    - Chiều `tools/list` (5 vùng): `description`/`title` cấp đỉnh, khoá mở rộng cấp đỉnh,
      lá vô hướng trong `_meta`/`annotations`, và lá giá trị mẫu trong `inputSchema`/`outputSchema`.
    - Chiều `tools/call` (2 vùng): lá có cấu trúc trong phản hồi và văn bản `content[].text`.
    - Cổng lọc độ dài/entropy (`_result_gate`: >= 16 ký tự và >= 3.5 bit/ký tự) chỉ áp dụng
      cho chiều kết quả nhằm bỏ qua thông báo trạng thái ngắn. `SELECTIVE` miễn trừ UUID
      và hex 32/40/64 ở cả hai chiều.

GIẢ ĐỊNH LIÊN QUAN:
    A5 (bao phủ đủ 7 vùng), A6 (mỗi đơn vị giải phóng chứa tối đa một mảnh Shamir),
    A8 (`STRICT` kết hợp `CUMULATIVE` và `tau < t` là điều kiện của Định lý 1).
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Iterator

from ..domain.records import (
    NESTED_FREEFORM_KEYS,
    STANDARD_KEYS,
    ToolRecord,
    iter_schema_data_value_leaves,
)

# ==============================================================================
# Hằng số ngưỡng lọc cho chiều phản hồi `tools/call` (vùng kênh thứ 7)
# ==============================================================================
RESULT_MIN_LEN = 16  # Độ dài chuỗi tối thiểu để áp dụng bọc tham chiếu ở kết quả trả về
RESULT_MIN_ENTROPY = 3.5  # Ngưỡng entropy Shannon tối thiểu (bit/ký tự) cho phản hồi công cụ

# Tập khoá văn bản mô tả cấp đỉnh được đưa vào kênh bảo vệ.
TOP_TEXT_PROTECTED_KEYS = ("description", "title")


class Policy(str, Enum):
    """Chính sách lựa chọn các lá dữ liệu cần thay bằng tham chiếu đục `$ref`.

    Kế thừa `str` để serialize thẳng thành 'strict' / 'selective' khi ghi artifact.

    Hai lựa chọn và đánh đổi:
        STRICT    - Bọc MỌI lá vô hướng thuộc kênh bảo vệ, kể cả chuỗi trông như
                    SHA/UUID. Đây là chính sách DUY NHẤT thoả điều kiện bảo chứng
                    của Định lý 1 (mọi đơn vị đều bị đếm).
        SELECTIVE - Miễn bọc chuỗi giống mã băm chuẩn hoặc UUID để tăng tiện dụng
                    (agent thấy nguyên checksum, ETag...), nhưng CHẤP NHẬN đưa biến
                    thể ngụy trang mã băm ra ngoài phạm vi bảo chứng.
    """

    STRICT = "strict"
    SELECTIVE = "selective"


@dataclass(frozen=True)
class ProtectedLeaf:
    """Một đơn vị giải phóng ứng viên thuộc kênh bảo vệ tại vị trí `pointer`.

    Thuộc tính:
        server_id: Máy chủ nguồn.
        tool_name: Tên công cụ (nguyên bản, không tiền tố).
        pointer  : Con trỏ JSON RFC 6901 tới vị trí lá trong mô tả (ví dụ
                   `/inputSchema/properties/token/default`). Cần con trỏ (không
                   dùng đường dẫn object) để có thể ghi lại giá trị khi giải mã.
        value    : Giá trị vô hướng dạng chuỗi tại vị trí đó.

    Vì sao `frozen=True`: đây là value object - khoá sổ cái được tính từ nội dung.
    Nếu cho phép sửa, `root_id()` có thể đổi sau khi đã ghi sổ, làm hỏng tính nhất
    quán của phép đếm (vi phạm A3/A6).
    """

    server_id: str
    tool_name: str
    pointer: str
    value: str

    def root_id(self) -> str:
        """Tính mã định danh gốc `root_id = SHA-256(server_id, tool_name, pointer, value)`.

        Cùng (server, tool, pointer, value) -> cùng `root_id` để KHỬ TRÙNG LẶP trên
        sổ cái. Khi giá trị tại cùng vị trí thay đổi, `root_id` mới được sinh ra và
        được tính là một đơn vị mới (hành vi có chủ đích: nội dung mới = thông tin mới).

        Giá trị trả về:
            Chuỗi hex SHA-256 (64 ký tự).

        Dấu NUL được chèn sau mỗi thành phần, kể cả thành phần cuối; cách ghép này
        phân tách rõ các thành phần đầu khi chúng không chứa NUL.
        """
        h = hashlib.sha256()
        for part in (self.server_id, self.tool_name, self.pointer, self.value):
            h.update(part.encode("utf-8"))
            # Ngăn cách các thành phần trước khi băm.
            h.update(b"\x00")
        return h.hexdigest()

    def value_fingerprint(self) -> str:
        """Trả về 16 ký tự đầu của SHA-256(value) - dấu vân tay giá trị phục vụ đối soát.

        Vì sao chỉ 16 hex (64 bit): đủ để đối chiếu nhật ký mà không lộ nội dung.
        Đây KHÔNG phải khoá sổ cái (khoá là `root_id`), nên không cần chống đụng độ
        tuyệt đối - chỉ cần phân biệt được trong thực tế.
        """
        return hashlib.sha256(self.value.encode("utf-8")).hexdigest()[:16]


def _rfc6901_escape(token: str) -> str:
    """Mã hoá ký tự `~` và `/` trong khoá theo chuẩn con trỏ JSON RFC 6901.

    Thứ tự QUAN TRỌNG: phải thay `~` trước `/`, nếu không `~1` do bước sau sinh ra
    sẽ bị bước đầu biến thành `~01` (sai). Đây là lỗi kinh điển của RFC 6901.

    Tham số:
        token: Một khoá/thành phần đường dẫn.

    Giá trị trả về:
        Token đã escape.
    """
    return token.replace("~", "~0").replace("/", "~1")


def _schema_leaf_pointer(tokens: list, root: str = "inputSchema") -> str:
    """Dựng con trỏ JSON RFC 6901 từ gốc schema (`inputSchema` hoặc `outputSchema`).

    Tham số:
        tokens: Danh sách thành phần đường dẫn do `iter_schema_data_value_leaves` trả.
        root  : Khoá gốc của schema.

    Giá trị trả về:
        Ví dụ `/inputSchema/properties/token/default`.

    Lưu ý: chỉ số list (int) KHÔNG escape (chỉ là số); khoá chuỗi thì escape.
    """
    parts = [root]
    for t in tokens:
        parts.append(str(t) if isinstance(t, int) else _rfc6901_escape(str(t)))
    return "/" + "/".join(parts)


def _iter_scalar_leaves(prefix: str, obj: Any) -> Iterator[tuple[str, str]]:
    """Duyệt đệ quy mọi lá VÔ HƯỚNG kèm con trỏ RFC 6901 tương ứng.

    Chỉ duyệt `str`, `int`, `float`; loại `bool` dù Python xem nó là kiểu `int`.

    Tham số:
        prefix: Con trỏ tích luỹ tới nút hiện tại (bắt đầu từ "" hoặc "/inputSchema").
        obj   : Nút hiện tại.

    Sinh ra:
        (pointer, giá_trị_dạng_chuỗi) cho mỗi lá.
    """
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_scalar_leaves(f"{prefix}/{_rfc6901_escape(str(k))}", v)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            # Chỉ số mảng là int -> không escape.
            yield from _iter_scalar_leaves(f"{prefix}/{i}", v)
    elif isinstance(obj, str):
        yield prefix, obj
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        # Số được chuyển sang chuỗi để đồng nhất với kênh `value: str`.
        yield prefix, str(obj)


def _shannon_entropy(s: str) -> float:
    """Tính Shannon entropy để giữ lớp phòng ngừa ĐỘC LẬP với lớp phát hiện.

    Cố ý cài lại thay vì import `detector.entropy`: xem lý do kiến trúc ở module
    docstring. Hàm toán học giống hệt: H = -sum p*log2(p).

    Tham số:
        s: Chuỗi cần đo.

    Giá trị trả về:
        Entropy bit/ký tự; 0.0 nếu rỗng.
    """
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    h = 0.0
    for c in counts.values():
        p = c / n
        h -= p * math.log2(p)
    return h


def _result_gate(value: str) -> bool:
    """Cổng lọc cho chiều kết quả `tools/call`: chỉ bọc chuỗi ĐỦ DÀI và entropy CAO.

    Tham số:
        value: Giá trị lá trong kết quả.

    Giá trị trả về:
        True nếu `len >= RESULT_MIN_LEN` VÀ `H >= RESULT_MIN_ENTROPY`.

    Điều kiện AND loại hai nhóm phản hồi: chuỗi ngắn (thông báo vận hành) và
    chuỗi lặp (đầu ra đều đặn).

    Giới hạn cần nêu khi bảo vệ: đây là giả định vận hành nhằm giữ ngân sách `tau`
    cho phản hồi thực sự đáng ngờ, không phải bảo chứng tuyệt đối. Một giá trị ngắn
    hoặc entropy thấp sẽ đi qua mà không bị tính vào sổ cái; Chương 3 đã ghi nhận
    đánh đổi này ("cổng lọc giữ nguyên các thông báo trạng thái ngắn...").
    """
    return len(value) >= RESULT_MIN_LEN and _shannon_entropy(value) >= RESULT_MIN_ENTROPY


def _is_canonical_hashlike(value: str) -> bool:
    """Kiểm tra TRUNG LẬP xem chuỗi có dạng UUID hoặc hex digest độ dài chuẩn không.

    Dùng cho `Policy.SELECTIVE` để miễn bọc.

    Tham số:
        value: Chuỗi cần kiểm tra (được strip trước khi xét).

    Giá trị trả về:
        True nếu là UUID 8-4-4-4-12 toàn hex, hoặc hex thuần dài 32/40/64.

    Lưu ý: chỉ nhận 32/40/64 (MD5/SHA-1/SHA-256). SHA-512 (128) KHÔNG được miễn trừ
    - chi tiết có chủ đích để giữ danh sách miễn trừ hẹp.
    """
    v = value.strip()

    # Nhánh UUID: độ dài 36, đúng 4 dấu '-', các nhóm đúng 8-4-4-4-12, toàn hex.
    if len(v) == 36 and v.count("-") == 4:
        parts = v.split("-")
        if [len(p) for p in parts] == [8, 4, 4, 12] and all(
            c in "0123456789abcdefABCDEF" for p in parts for c in p
        ):
            return True

    # Nhánh hex digest: chỉ các độ dài 32/40/64.
    if len(v) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in v):
        return True
    return False


def _append_schema_leaves(
    record: ToolRecord,
    root_key: str,
    add_leaf: Callable[[str, str], None],
) -> None:
    """Trích lá dữ liệu (`default`, `const`, `enum`, `examples`) từ một schema.

    Chỉ lấy các khoá MANG GIÁ TRỊ DỮ LIỆU, không lấy mô tả kiểu (`type`,
    `description` của property đã được xử lý ở vùng khác). Lý do: giá trị `default`
    và `const` là nơi kẻ tấn công hay giấu payload vì chúng hiếm khi bị kiểm tra.

    Tham số:
        record  : Bản ghi công cụ.
        root_key: "inputSchema" hoặc "outputSchema".
        add_leaf: Callback (pointer, value) để đẩy lá vào danh sách kết quả.
    """
    schema = record.raw.get(root_key)
    if not isinstance(schema, dict):
        return
    # `iter_schema_data_value_leaves` (domain/records.py) đã biết đúng những khoá
    # nào là "dữ liệu" (default/const/enum/examples) - tránh tự đoán lại ở đây.
    for tokens, val in iter_schema_data_value_leaves(schema):
        value = val if isinstance(val, str) else str(val)
        add_leaf(_schema_leaf_pointer(tokens, root=root_key), value)


def protected_leaves(record: ToolRecord, policy: Policy) -> list[ProtectedLeaf]:
    """Liệt kê toàn bộ đơn vị giải phóng thuộc kênh bảo vệ của MỘT công cụ.

    Xét năm vùng trên kênh `tools/list`; `SELECTIVE` miễn các giá trị đúng khuôn.

    Tham số:
        record: Bản ghi công cụ chuẩn hoá.
        policy: `Policy.STRICT` hoặc `Policy.SELECTIVE`.

    Giá trị trả về:
        Danh sách `ProtectedLeaf` cần được thay bằng handle `$ref`.
    """
    leaves: list[ProtectedLeaf] = []

    def _maybe_add(pointer: str, value: str) -> None:
        """Điểm DUY NHẤT quyết định STRICT vs SELECTIVE cho kênh tools/list."""
        # SELECTIVE: bỏ qua giá trị trông như mã băm/UUID (đánh đổi tiện dụng/bảo chứng).
        if policy is Policy.SELECTIVE and _is_canonical_hashlike(value):
            return
        leaves.append(ProtectedLeaf(record.server_id, record.name, pointer, value))

    # Bước 1: Vùng 1 - mô tả và tiêu đề cấp đỉnh.
    for top_key in TOP_TEXT_PROTECTED_KEYS:
        val = record.raw.get(top_key)
        if isinstance(val, str):
            _maybe_add(f"/{top_key}", val)

    # Bước 2: Vùng 2 - khoá mở rộng cấp đỉnh nằm NGOÀI tập chuẩn giao thức MCP.
    # Đây là vùng hay bị bỏ sót nhất khi triển khai: vendor có thể thêm bất kỳ khoá
    # nào (x-vendor-token, customField...). Ta lấy TẤT CẢ lá vô hướng bên trong.
    for k, v in record.raw.items():
        if k in STANDARD_KEYS:
            continue  # khoá chuẩn đã được xử lý ở Bước 1/3/4
        for ptr, val in _iter_scalar_leaves(f"/{_rfc6901_escape(str(k))}", v):
            _maybe_add(ptr, val)

    # Bước 3: Vùng 3 - lá vô hướng lồng trong `_meta` và `annotations`.
    for container_key in NESTED_FREEFORM_KEYS:
        container = record.raw.get(container_key)
        if isinstance(container, dict):
            for ptr, val in _iter_scalar_leaves(f"/{container_key}", container):
                _maybe_add(ptr, val)

    # Bước 4: Vùng 4 & 5 - lá giá trị dữ liệu trong inputSchema và outputSchema.
    _append_schema_leaves(record, "inputSchema", _maybe_add)
    _append_schema_leaves(record, "outputSchema", _maybe_add)

    return leaves


def result_protected_leaves(
    result: dict,
    server_id: str,
    tool_name: str,
    policy: Policy,
) -> list[ProtectedLeaf]:
    """Liệt kê các đơn vị giải phóng cần bọc trên phản hồi `tools/call` (vùng kênh 7).

    Tham số:
        result   : Phản hồi `tools/call` (result dict).
        server_id: Máy chủ nguồn (cần cho `root_id`).
        tool_name: Tên công cụ (cần cho `root_id`).
        policy   : Chính sách.

    Giá trị trả về:
        Danh sách `ProtectedLeaf` cần bọc.

    Vì sao áp dụng `_result_gate` ở đây nhưng KHÔNG ở `protected_leaves`: Chương 3
    quy định cổng lọc độ dài/entropy chỉ thuộc chiều phản hồi `tools/call`. Chiều đi
    là metadata do máy chủ tự công bố (không có thông báo vận hành hợp pháp cần giữ
    nguyên), nên được bọc không điều kiện theo cả hai chính sách.
    """
    leaves: list[ProtectedLeaf] = []

    def _maybe_add(pointer: str, value: str) -> None:
        """Điểm quyết định cho chiều kết quả: cổng lọc + chính sách."""
        # Bước 1: Cổng lọc bắt buộc (đủ dài + entropy cao).
        if not _result_gate(value):
            return
        # Bước 2: SELECTIVE miễn trừ hash-like.
        if policy is Policy.SELECTIVE and _is_canonical_hashlike(value):
            return
        leaves.append(ProtectedLeaf(server_id, tool_name, pointer, value))

    # Phản hồi không phải dict -> không có lá nào để bọc.
    if not isinstance(result, dict):
        return leaves

    # Duyệt toàn bộ lá vô hướng của kết quả. Con trỏ rỗng nghĩa là chính `result`
    # là scalar (hiếm) -> dùng "/" để giữ định dạng con trỏ hợp lệ.
    for ptr, val in _iter_scalar_leaves("", result):
        _maybe_add(ptr if ptr else "/", val)

    return leaves
