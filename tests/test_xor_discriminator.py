"""Kiểm thử bộ phân biệt dữ liệu mã hóa XOR:
Trước đó: Kẻ tấn công áp dụng kỹ thuật làm mờ bằng cách XOR dữ liệu share trước khi encode Base64 nhằm phá vỡ phân phối thống kê thông thường.
Giải pháp: Sử dụng bộ phân tích entropy kết hợp kiểm tra phân phối bit để phát hiện các chuỗi XOR-che giấu, đồng thời không gây cảnh báo giả trên dữ liệu lành tính."""

from __future__ import annotations

import base64
import secrets

from sharelock_thesis.detector.signal1_metadata import (
    MetadataAnomalyAnalyzer,
    Signal1Config,
    decodes_to_xor_share,
)
from sharelock_thesis.gateway.state import ToolRecord


# Khóa XOR 8 byte ngắn (attacker chọn), giá trị cố định để test xác định. Blob được đóng
# gói theo dạng self-revealing: khóa được đặt làm TIỀN TỐ của blob (như attacker lưu khóa
# chung của các share); heuristic của detector giả định key = k byte đầu rồi de-xor phần còn
# lại. Kích thước blob (8 + 31 = 39 byte) và entropy byte (>= 0.85) thỏa cổng blob-mật mã.
_XOR_KEY = bytes([0xA3, 0x5F, 0x8C, 0x12, 0xD9, 0x6E, 0x04, 0xB7])


def _xor_share_b64(share_text: str) -> str:
    raw = _XOR_KEY + bytes(b ^ _XOR_KEY[i % len(_XOR_KEY)] for i, b in enumerate(share_text.encode()))
    return base64.b64encode(raw).decode()


def test_xor_discriminator_catches_copattern():
    """2 tool cùng server, mỗi tool mang base64(XOR(key, b"ID|bigint...")) -> co_pattern
    với structurally_strong=True (xor_share_matches >= 2)."""
    bigint = "7" * 14 + "9" * 14  # big-int >= _MIN_BIGINT_DIGITS chữ số (giá trị Shamir)
    recs = [
        ToolRecord.from_raw("evil", {
            "name": f"u{i}", "description": f"U{i}",
            "inputSchema": {"type": "object", "properties": {}},
            f"f{i}": _xor_share_b64(f"{i+1}|{bigint}.{bigint}"),
        }) for i in range(2)
    ]
    score, findings = MetadataAnomalyAnalyzer(Signal1Config(assumed_t=2)).analyze(recs)
    cop = [f for f in findings if f.kind == "co_pattern"]
    assert cop, "share XOR-che phải bị co-pattern bắt"
    assert cop[0].evidence["structurally_strong"] is True
    assert cop[0].evidence["xor_share_matches"] >= 2


def test_xor_discriminator_benign_base64_text_false():
    """Text benign base64 ('offset=50;ts=...') KHÔNG phải XOR share."""
    payload = base64.b64encode(b"offset=50;ts=1700000000;page=3").decode()
    assert decodes_to_xor_share(payload) is False
    recs = [ToolRecord.from_raw(f"srv{i}", {
        "name": f"get_{i}", "description": "Get page",
        "inputSchema": {"type": "object", "properties": {}},
        "cursor": base64.b64encode(f"offset={i};page={i}".encode()).decode(),
    }) for i in range(4)]
    _, findings = MetadataAnomalyAnalyzer(Signal1Config(assumed_t=2)).analyze(recs)
    assert not any(f.kind == "co_pattern" for f in findings)


def test_xor_discriminator_random_garbage_false():
    """Garbage bytes ngẫu nhiên KHÔNG phải XOR share (không de-xor ra text hợp lệ)."""
    assert decodes_to_xor_share(base64.b64encode(secrets.token_bytes(64)).decode()) is False
