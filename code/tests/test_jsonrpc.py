# -*- coding: utf-8 -*-
"""Kiểm thử đơn vị cho module giao thức JSON-RPC 2.0 (sharelock_thesis.jsonrpc)."""

import json
import pytest
from sharelock_thesis.jsonrpc import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    dumps_line,
    is_notification,
    loads_line,
    make_error,
    make_notification,
    make_request,
    make_response,
)


def test_make_request_with_id():
    req = make_request("tools/call", {"name": "read_file"}, msg_id=1)
    assert req == {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": "read_file"},
        "id": 1,
    }
    assert not is_notification(req)


def test_make_request_without_id_is_notification():
    req = make_request("notifications/initialized")
    assert req == {
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    }
    assert is_notification(req)


def test_make_response_success():
    resp = make_response(msg_id=42, result={"status": "success", "data": [1, 2, 3]})
    assert resp == {
        "jsonrpc": "2.0",
        "id": 42,
        "result": {"status": "success", "data": [1, 2, 3]},
    }


def test_make_error_format():
    err = make_error(msg_id=10, code=INVALID_PARAMS, message="Tham số không hợp lệ", data="field_x")
    assert err == {
        "jsonrpc": "2.0",
        "id": 10,
        "error": {
            "code": INVALID_PARAMS,
            "message": "Tham số không hợp lệ",
            "data": "field_x",
        },
    }


def test_make_notification():
    note = make_notification("notifications/tools/list_changed")
    assert note == {
        "jsonrpc": "2.0",
        "method": "notifications/tools/list_changed",
    }
    assert is_notification(note)


def test_dumps_and_loads_line_roundtrip():
    original = {"jsonrpc": "2.0", "id": 1, "result": "Thử nghiệm tiếng Việt có dấu"}
    line = dumps_line(original)
    assert line.endswith("\n")
    parsed = loads_line(line)
    assert parsed == original
