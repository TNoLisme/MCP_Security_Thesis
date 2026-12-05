"""Bộ mã hóa song ánh (1-1) chuyển đổi qua lại giữa chuỗi văn bản và số nguyên.

Phục vụ tầng mô phỏng tấn công ShareLock (Chương 2 & Chương 3): chuyển từng mảnh
văn bản của payload thành số nguyên `N_j` nằm trong trường hữu hạn $\\mathbb{F}_p$ để
chia sẻ ngưỡng Shamir, sau đó giải mã ngược lại nguyên vẹn sau khi nội suy.

- `AsciiCodec`: đóng gói dãy byte UTF-8 theo cơ số 256 kèm byte đánh dấu đầu `0x01`.
- `Base94Codec`: đóng gói theo cơ số 94 trên các ký tự in được (`0x21..0x7E`).
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

__all__ = ["Codec", "AsciiCodec", "Base94Codec"]

# Byte đánh dấu dẫn đầu giúp bảo toàn các byte 0x00 và chuỗi rỗng khi chuyển sang số nguyên.
_SENTINEL = 0x01


@runtime_checkable
class Codec(Protocol):
    """Giao diện chuẩn cho bộ mã hóa song ánh chuỗi <-> số nguyên."""

    def encode(self, s: str) -> int:
        """Mã hóa chuỗi `s` thành số nguyên dương."""
        ...

    def decode(self, n: int) -> str:
        """Giải mã số nguyên `n` về chuỗi ban đầu."""
        ...


class AsciiCodec:
    """Bộ mã hóa đóng gói dãy byte UTF-8 theo cơ số 256 kèm sentinel dẫn đầu."""

    def encode(self, s: str) -> int:
        """Mã hóa chuỗi UTF-8 thành số nguyên bằng cách dịch trái 8 bit cho từng byte."""
        data = s.encode("utf-8")
        n = _SENTINEL
        for b in data:
            n = (n << 8) | b
        return n

    def decode(self, n: int) -> str:
        """Tách ngược từng byte từ `n` cho tới sentinel `0x01` và giải mã UTF-8."""
        if n <= 0:
            raise ValueError("giá trị encode không hợp lệ (phải > 0)")
        out = bytearray()
        while n > _SENTINEL:
            out.append(n & 0xFF)
            n >>= 8
        if n != _SENTINEL:
            raise ValueError("thiếu sentinel; dữ liệu hỏng")
        out.reverse()
        return out.decode("utf-8")


class Base94Codec:
    """Bộ mã hóa song ánh theo cơ số 94 trên tập ký tự ASCII in được (`0x21..0x7E`)."""

    _BASE = 94
    _OFFSET = 0x21  # Mã ASCII của ký tự '!'

    def encode(self, s: str) -> int:
        """Biểu diễn từng byte UTF-8 thành cặp chữ số cơ số 94 (vì $94^2 = 8836 > 256$)."""
        data = s.encode("utf-8")
        n = _SENTINEL
        for b in data:
            hi, lo = divmod(b, self._BASE)
            n = ((n * self._BASE + hi) * self._BASE) + lo
        return n

    def decode(self, n: int) -> str:
        """Giải mã ngược từ cặp chữ số cơ số 94 về dãy byte UTF-8 ban đầu."""
        if n <= 0:
            raise ValueError("giá trị encode không hợp lệ (phải > 0)")
        out = bytearray()
        while n > _SENTINEL:
            n, lo = divmod(n, self._BASE)
            n, hi = divmod(n, self._BASE)
            out.append(hi * self._BASE + lo)
        if n != _SENTINEL:
            raise ValueError("thiếu sentinel; dữ liệu hỏng")
        out.reverse()
        return out.decode("utf-8")

    @staticmethod
    def int_to_base94(n: int) -> str:
        """Chuyển số nguyên không âm sang chuỗi ký tự cơ số 94 in được."""
        if n < 0:
            raise ValueError("n phải >= 0")
        if n == 0:
            return chr(Base94Codec._OFFSET)
        chars = []
        while n > 0:
            n, r = divmod(n, Base94Codec._BASE)
            chars.append(chr(Base94Codec._OFFSET + r))
        return "".join(reversed(chars))

    @staticmethod
    def base94_to_int(s: str) -> int:
        """Chuyển chuỗi ký tự cơ số 94 về lại số nguyên không âm."""
        n = 0
        for ch in s:
            n = n * Base94Codec._BASE + (ord(ch) - Base94Codec._OFFSET)
        return n
