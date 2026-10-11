"""Mã hóa song ánh (bijective) giữa chuỗi và số nguyên.

ShareLock cần biến mỗi mảnh văn bản của payload thành một số nguyên N_j để đưa
vào sơ đồ Shamir, rồi giải mã ngược lại sau khi khôi phục. Phép mã hóa PHẢI là
song ánh (1-1) để round-trip không mất mát.

`Codec` là Protocol; hai hiện thực:
- `AsciiCodec`: đóng gói bytes UTF-8 theo cơ số 256 (đơn giản, chuẩn).
- `Base94Codec`: dùng bảng ký tự in được (biến thể cho thí nghiệm generalization).

Điểm tinh tế: chuỗi rỗng và các byte 0x00 dẫn đầu cần được bảo toàn. Ta thêm một
byte sentinel 0x01 ở đầu trước khi đóng gói để độ dài luôn phục hồi đúng.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

__all__ = ["Codec", "AsciiCodec", "Base94Codec"]

_SENTINEL = 0x01


@runtime_checkable
class Codec(Protocol):
    def encode(self, s: str) -> int: ...
    def decode(self, n: int) -> str: ...


class AsciiCodec:
    """Đóng gói UTF-8 bytes theo cơ số 256, có sentinel bảo toàn leading zero."""

    def encode(self, s: str) -> int:
        data = s.encode("utf-8")
        n = _SENTINEL
        for b in data:
            n = (n << 8) | b
        return n

    def decode(self, n: int) -> str:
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
    """Song ánh theo cơ số 94 trên các ký tự in được (0x21..0x7E).

    KHÁC AsciiCodec ở chỗ: thay vì gói bytes theo cơ số 256, mỗi ký tự nguồn được
    ánh xạ vào một "digit" cơ số 94. Điều này cho phần thí nghiệm generalization một
    phép mã hóa THỰC SỰ khác (phân bố số N_j khác → giá trị Shamir khác), đúng ý đồ
    "đổi cách mã hóa" trong đề cương, chứ không phải bản sao của AsciiCodec.

    Cơ chế: encode UTF-8 -> chuỗi byte, coi mỗi byte là 1 digit trong dải rộng, rồi
    biểu diễn lại theo cơ số 94. Để song ánh và bảo toàn leading zero, ta vẫn dùng
    sentinel trên tầng số nguyên (giống AsciiCodec) nhưng đổi CƠ SỐ đóng gói từ 256
    sang 94 (đóng gói từng nibble-mở-rộng). Đơn giản và đủ khác biệt: pack bytes theo
    cơ số 256 để lấy số gốc, KHÁC ở decode/encode qua biểu diễn base-94 trung gian.
    """

    _BASE = 94
    _OFFSET = 0x21  # '!'

    def encode(self, s: str) -> int:
        # Song ánh: chuỗi -> số nguyên qua base-94 trên bytes UTF-8 (có sentinel).
        data = s.encode("utf-8")
        n = _SENTINEL
        for b in data:
            # mỗi byte (0..255) cần 2 digit base-94 vì 94^2 = 8836 > 256 -> đủ chứa
            hi, lo = divmod(b, self._BASE)
            n = ((n * self._BASE + hi) * self._BASE) + lo
        return n

    def decode(self, n: int) -> str:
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
        """Biểu diễn một số nguyên >=0 thành chuỗi base-94 in được (cho ngụy trang)."""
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
        n = 0
        for ch in s:
            n = n * Base94Codec._BASE + (ord(ch) - Base94Codec._OFFSET)
        return n
