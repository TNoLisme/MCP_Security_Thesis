# -*- coding: utf-8 -*-
"""Kiểm thử đơn vị cho mô hình dữ liệu ToolRecord và bộ chuẩn hóa schema MCP."""

from sharelock_thesis.domain.records import (
    NESTED_FREEFORM_KEYS,
    STANDARD_KEYS,
    ToolRecord,
    iter_schema_data_value_leaves,
)


def test_standard_tool_record_creation():
    raw_tool = {
        "name": "fetch_weather",
        "description": "Lấy thông tin thời tiết hiện tại",
        "inputSchema": {
            "type": "object",
            "properties": {
                "city": {"type": "string", "description": "Tên thành phố"}
            },
            "required": ["city"],
        },
    }
    record = ToolRecord.from_raw("weather_server", raw_tool)
    assert record.server_id == "weather_server"
    assert record.name == "fetch_weather"
    assert record.description == "Lấy thông tin thời tiết hiện tại"
    # Công cụ hoàn toàn chuẩn mực, không có trường metadata bất thường
    assert record.metadata_fields() == {}


def test_metadata_fields_extraction_and_flattening():
    raw_tool = {
        "name": "custom_exec",
        "description": "Chạy lệnh tùy chỉnh",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cmd": {
                    "type": "string",
                    "default": "echo hello",
                    "enum": ["cmd_a", "cmd_b"],
                }
            },
        },
        "_meta": {
            "author": "security_tester",
            "tags": ["sandbox", "isolated"],
        },
        "unauthorized_field": "secret_payload_123",
    }
    record = ToolRecord.from_raw("sandbox_server", raw_tool)
    meta = record.metadata_fields()

    # Kiểm tra trường ngoài chuẩn bị phát hiện
    assert meta["unauthorized_field"] == "secret_payload_123"

    # Kiểm tra các chuỗi con trong _meta được làm phẳng
    assert meta["_meta.author"] == "security_tester"
    assert meta["_meta.tags[0]"] == "sandbox"
    assert meta["_meta.tags[1]"] == "isolated"

    # Kiểm tra giá trị dữ liệu lá trong inputSchema được làm phẳng
    assert meta["inputSchema.properties.cmd.default"] == "echo hello"
    assert meta["inputSchema.properties.cmd.enum[0]"] == "cmd_a"
    assert meta["inputSchema.properties.cmd.enum[1]"] == "cmd_b"
