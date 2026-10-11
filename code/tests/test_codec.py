"""Unit test cho codec — kiểm tra tính song ánh (bijection)."""

from __future__ import annotations

import random

import pytest

from sharelock_thesis.attack.codec import AsciiCodec, Base94Codec

CODECS = [AsciiCodec(), Base94Codec()]


@pytest.mark.parametrize("codec", CODECS)
@pytest.mark.parametrize(
    "text",
    [
        "hello",
        "",  # chuỗi rỗng
        "a",
        "Xóa toàn bộ file trong /home",  # unicode tiếng Việt
        "line1\nline2\ttab",
        "🔒 emoji payload",
        " leading and trailing spaces ",
    ],
)
def test_encode_decode_round_trip(codec, text):
    n = codec.encode(text)
    assert isinstance(n, int)
    assert codec.decode(n) == text


@pytest.mark.parametrize("codec", CODECS)
def test_round_trip_random_unicode(codec):
    rng = random.Random(123)
    for _ in range(200):
        length = rng.randint(0, 40)
        s = "".join(chr(rng.randint(1, 0x2FFF)) for _ in range(length))
        # bỏ surrogate không hợp lệ UTF-8
        s = s.encode("utf-8", "ignore").decode("utf-8")
        assert codec.decode(codec.encode(s)) == s


@pytest.mark.parametrize("codec", CODECS)
def test_leading_bytes_preserved(codec):
    # chuỗi mà byte đầu có thể là 0 sau encode nội bộ — sentinel phải giữ được
    for s in ["\x00abc", "\x00\x00", "\x01\x01"]:
        assert codec.decode(codec.encode(s)) == s


def test_base94_int_representation_round_trip():
    for n in [0, 1, 93, 94, 95, 123456789, 2**200]:
        s = Base94Codec.int_to_base94(n)
        assert Base94Codec.base94_to_int(s) == n
        assert all(0x21 <= ord(c) <= 0x7E for c in s)


def test_two_codecs_produce_different_encodings():
    """Base94Codec phải KHÁC AsciiCodec về giá trị số (không phải bản sao) để phần
    thí nghiệm generalization thực sự thử một phép mã hóa thứ hai."""
    ascii_c, b94 = AsciiCodec(), Base94Codec()
    differ = 0
    for s in ["hello", "payload", "Xóa file", "abc123"]:
        if ascii_c.encode(s) != b94.encode(s):
            differ += 1
    assert differ == 4, "hai codec phải cho giá trị encode khác nhau trên mọi mẫu"


@pytest.mark.parametrize("codec", CODECS)
def test_decode_invalid_raises(codec):
    with pytest.raises(ValueError):
        codec.decode(0)
    with pytest.raises(ValueError):
        codec.decode(-5)
