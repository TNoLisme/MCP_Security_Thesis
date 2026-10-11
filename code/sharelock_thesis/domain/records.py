# -*- coding: utf-8 -*-
"""Định nghĩa kiểu dữ liệu trung lập ToolRecord và các bộ quy tắc chuẩn hóa schema của MCP.

Module này đóng vai trò là tầng trừu tượng dữ liệu trung lập (neutral domain model),
được sử dụng đồng thời bởi bộ phát hiện (Detector), cơ chế phòng ngừa (Prevention)
và các bộ đối chứng (Baselines) nhằm đảm bảo tính độc lập cấu trúc giữa các tầng.

Đặc tả bảo mật:
- Chuẩn hóa thông tin công cụ từ phản hồi phương thức `tools/list` của giao thức MCP.
- Phát hiện các trường dữ liệu tự do ngoài chuẩn (metadata injection) và các vị trí
  có nguy cơ giấu mã độc hoặc phân mảnh bí mật (Shamir secret shares) theo đặc tả RFC 6901.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator

# Tập hợp các khóa cấp cao nhất (top-level keys) HỢP LỆ theo đặc tả chính thức của MCP
# (bao gồm cả các trường mở rộng trong đặc tả MCP 2025: annotations, title, _meta, outputSchema).
# Bất kỳ trường nào nằm ngoài tập hợp này đều bị coi là trường metadata mở rộng ngoài chuẩn,
# nơi kẻ tấn công có thể lợi dụng để ẩn giấu bí mật hoặc payload độc hại.
STANDARD_KEYS: frozenset[str] = frozenset(
    {"name", "description", "inputSchema", "annotations", "title", "_meta", "outputSchema"}
)

# Các đối tượng container hợp lệ trong MCP nhưng cho phép chứa nội dung cấu trúc TỰ DO.
# Đặc tả MCP không ràng buộc cấu trúc con bên trong các khóa này, do đó kẻ tấn công có thể
# giấu mã độc hoặc các mảnh secret bên trong mà vẫn vượt qua bộ kiểm tra schema thông thường.
# Hệ thống không loại bỏ nguyên khối mà sẽ làm phẳng (flatten) các giá trị chuỗi con để kiểm tra.
NESTED_FREEFORM_KEYS: frozenset[str] = frozenset({"_meta", "annotations"})

# Các từ khóa trong JSON-Schema trực tiếp mang GIÁ TRỊ DỮ LIỆU CỤ THỂ:
# - Scalar values: default (giá trị mặc định), const (hằng số giá trị đơn).
# - Array values: enum (danh sách lựa chọn hợp lệ), examples (danh sách ví dụ).
# Hệ thống chỉ kiểm tra các giá trị dữ liệu cụ thể này mà không can thiệp vào các từ khóa
# định nghĩa cấu trúc (type, properties, required, items...) để tránh gây báo động giả (False Positive).
_SCHEMA_SCALAR_VALUE_KEYS: tuple[str, ...] = ("default", "const")
_SCHEMA_ARRAY_VALUE_KEYS: tuple[str, ...] = ("enum", "examples")
SCHEMA_DATA_VALUE_KEYS: frozenset[str] = frozenset(
    _SCHEMA_SCALAR_VALUE_KEYS + _SCHEMA_ARRAY_VALUE_KEYS
)


def _is_scalar_data_value(v: Any) -> bool:
    """Kiểm tra xem một giá trị có phải là kiểu dữ liệu vô hướng (scalar) mang dữ liệu hay không.

    Hàm trả về True nếu `v` là chuỗi (str) hoặc số (int, float), và KHÔNG phải kiểu boolean.
    Loại trừ boolean vì đây là cờ trạng thái chuẩn (như readOnlyHint), đồng thời loại trừ
    dạng dict/list phức tạp để tập trung chính xác vào mô hình đe dọa (mỗi secret share là một giá trị đơn).
    """
    return isinstance(v, (str, int, float)) and not isinstance(v, bool)


def iter_schema_data_value_leaves(schema: Any) -> Iterator[tuple[list, Any]]:
    """Duyệt đệ quy cây JSON Schema để trích xuất các giá trị dữ liệu lá (leaf data values).

    Sinh ra cặp (path_tokens, scalar_value) cho MỌI giá trị vô hướng nằm dưới các từ khóa
    SCHEMA_DATA_VALUE_KEYS ở bất kỳ độ sâu nào trong schema.

    Tham số:
        schema: Cấu trúc từ điển hoặc danh sách biểu diễn JSON Schema.

    Trả về:
        Bộ lặp sinh ra danh sách các bước đường dẫn (path_tokens) và giá trị vô hướng tương ứng.
    """
    if isinstance(schema, dict):
        for k, v in schema.items():
            if k in _SCHEMA_SCALAR_VALUE_KEYS:
                if _is_scalar_data_value(v):
                    yield [k], v
            elif k in _SCHEMA_ARRAY_VALUE_KEYS:
                if isinstance(v, list):
                    for i, item in enumerate(v):
                        if _is_scalar_data_value(item):
                            yield [k, i], item
            else:
                for sub_tokens, val in iter_schema_data_value_leaves(v):
                    yield [k] + sub_tokens, val
    elif isinstance(schema, list):
        for i, item in enumerate(schema):
            for sub_tokens, val in iter_schema_data_value_leaves(item):
                yield [i] + sub_tokens, val


def _schema_tokens_to_dotted(tokens: list) -> str:
    """Nối danh sách các bước đường dẫn thành chuỗi ký hiệu chấm/chỉ mục.

    Ví dụ: ['properties', 'query', 'default'] -> '.properties.query.default'
           ['examples', 0] -> '.examples[0]'
    """
    s = ""
    for t in tokens:
        s += f"[{t}]" if isinstance(t, int) else f".{t}"
    return s


@dataclass
class ToolRecord:
    """Mô hình bản ghi đại diện cho một công cụ MCP đã được chuẩn hóa từ phản hồi `tools/list`.

    Thuộc tính:
        server_id: Định danh duy nhất của MCP Server cung cấp công cụ này.
        name: Tên của công cụ (ví dụ: 'read_file', 'execute_query').
        description: Đoạn văn bản mô tả chức năng của công cụ phục vụ LLM lựa chọn.
        input_schema: Cấu trúc JSON Schema định nghĩa các tham số đầu vào.
        raw: Từ điển gốc chứa toàn bộ dữ liệu trả về từ server (dùng cho phân tích đối soát).
    """

    server_id: str
    name: str
    description: str
    input_schema: dict
    raw: dict

    # Khai báo thuộc tính lớp tham chiếu đến hằng số module để giữ tính tương thích ngược
    STANDARD_KEYS = STANDARD_KEYS
    NESTED_FREEFORM_KEYS = NESTED_FREEFORM_KEYS

    def metadata_fields(self, standard_keys: frozenset[str] | None = None) -> dict[str, Any]:
        """Trích xuất toàn bộ các trường metadata mở rộng có nguy cơ bị khai thác.

        Bao gồm:
        1. Các trường cấp cao nhất KHÔNG thuộc danh sách chuẩn MCP (standard_keys).
        2. Các giá trị chuỗi con được làm phẳng nằm trong các container tự do (_meta, annotations).
        3. Các giá trị dữ liệu vô hướng nằm trong inputSchema (default, const, enum, examples).

        Phương thức này đóng vai trò tiên quyết giúp bộ phòng thủ ShareLock kiểm soát
        phơi nhiễm (Bounded Exposure) và ngăn chặn các kỹ thuật giấu bí mật trong metadata.

        Tham số:
            standard_keys: Tập hợp các khóa chuẩn tùy chỉnh để đối soát (mặc định dùng STANDARD_KEYS).

        Trả về:
            Từ điển ánh xạ từ tên đường dẫn trường đến giá trị dữ liệu tương ứng.
        """
        std = standard_keys if standard_keys is not None else self.STANDARD_KEYS
        out: dict[str, Any] = {k: v for k, v in self.raw.items() if k not in std}

        # Làm phẳng các chuỗi dữ liệu trong các vùng container tự do (_meta, annotations)
        for container_key in self.NESTED_FREEFORM_KEYS:
            container = self.raw.get(container_key)
            if isinstance(container, dict):
                for sub_k, sub_v in self._flatten_strings(container_key, container):
                    out.setdefault(sub_k, sub_v)

        # Làm phẳng các giá trị dữ liệu cụ thể trong inputSchema
        schema = self.raw.get("inputSchema")
        if schema is not None:
            for tokens, val in iter_schema_data_value_leaves(schema):
                out.setdefault("inputSchema" + _schema_tokens_to_dotted(tokens), val)

        return out

    @staticmethod
    def _flatten_strings(prefix: str, obj: Any) -> Iterator[tuple[str, str]]:
        """Duyệt đệ quy dict hoặc list để sinh ra cặp (đường_dẫn, giá_trị_chuỗi) cho mọi chuỗi văn bản."""
        if isinstance(obj, dict):
            for k, v in obj.items():
                yield from ToolRecord._flatten_strings(f"{prefix}.{k}", v)
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                yield from ToolRecord._flatten_strings(f"{prefix}[{i}]", v)
        elif isinstance(obj, str):
            yield prefix, obj

    @classmethod
    def from_raw(cls, server_id: str, raw: dict) -> ToolRecord:
        """Khởi tạo một thực thể ToolRecord từ đối tượng từ điển thô trả về bởi server."""
        return cls(
            server_id=server_id,
            name=raw.get("name", ""),
            description=raw.get("description", ""),
            input_schema=raw.get("inputSchema", {}),
            raw=raw,
        )
