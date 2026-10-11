"""Unit test cho nguyên thủy JSON-RPC."""

from __future__ import annotations

import json

from sharelock_thesis.jsonrpc import (
    JSONRPC_VERSION,
    METHOD_NOT_FOUND,
    dumps_line,
    is_notification,
    loads_line,
    make_error,
    make_notification,
    make_request,
    make_response,
)


def test_make_request_with_and_without_params():
    r = make_request("tools/list", msg_id=1)
    assert r == {"jsonrpc": JSONRPC_VERSION, "method": "tools/list", "id": 1}
    r2 = make_request("tools/call", params={"name": "x"}, msg_id=2)
    assert r2["params"] == {"name": "x"}


def test_make_response_and_error():
    assert make_response(5, {"ok": True}) == {
        "jsonrpc": JSONRPC_VERSION,
        "id": 5,
        "result": {"ok": True},
    }
    e = make_error(5, METHOD_NOT_FOUND, "nope")
    assert e["error"]["code"] == METHOD_NOT_FOUND
    assert e["error"]["message"] == "nope"


def test_notification_has_no_id():
    n = make_notification("notifications/tools/list_changed")
    assert "id" not in n
    assert is_notification(n)
    assert not is_notification(make_request("m", msg_id=1))


def test_dumps_loads_round_trip_unicode():
    msg = make_response(1, {"text": "Xóa file /home 🔒"})
    line = dumps_line(msg)
    assert line.endswith("\n")
    assert loads_line(line.strip()) == msg
    # unicode không bị escape sang \uXXXX
    assert "Xóa" in line


def test_loads_invalid_raises():
    import pytest

    with pytest.raises(json.JSONDecodeError):
        loads_line("{not json")


def test_id_zero_is_preserved():
    # id=0 là id hợp lệ, KHÔNG được bị coi như notification-không-id
    r = make_request("tools/call", msg_id=0)
    assert r["id"] == 0
    assert not is_notification(r)


def test_id_none_explicit_is_preserved():
    r = make_request("m", msg_id=None)
    assert "id" in r and r["id"] is None
    assert not is_notification(r)


def test_default_make_request_is_notification():
    # không truyền msg_id -> notification (không có key id)
    r = make_request("notifications/x")
    assert "id" not in r
    assert is_notification(r)
