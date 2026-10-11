"""Tính Shannon entropy — nền cho Signal 1 (đo FIELD-LOCAL, không whole-description).

Đo entropy trên toàn bộ văn bản mô tả dễ bị hiện tượng pha loãng entropy (entropy dilution):
payload bị pha loãng vào văn xuôi dài -> entropy ShareLock (~5.22) gần bằng tool
lành tính (~5.02). Cách vượt: đo entropy RIÊNG từng field metadata.

LƯU Ý TRUNG THỰC (lưu ý kỹ thuật): entropy cao MỘT MÌNH không phân biệt
được share với hash/UUID thật (đều ~6 bit/char). Module này chỉ là bộ lọc sơ bộ;
việc phân biệt do dead-metadata + cross-tool co-pattern (signal1_metadata) gánh.
"""

from __future__ import annotations

import math
from collections import Counter

__all__ = ["shannon_entropy", "normalized_entropy"]


def shannon_entropy(s: str) -> float:
    """Shannon entropy (bit/char) của chuỗi. Chuỗi rỗng -> 0."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    h = 0.0
    for c in counts.values():
        p = c / n
        h -= p * math.log2(p)
    return h


def normalized_entropy(s: str) -> float:
    """Entropy chuẩn hóa về [0,1] = H / log2(|alphabet quan sát|).

    Chuẩn hóa theo số ký tự PHÂN BIỆT trong chuỗi để bớt phụ thuộc độ dài: một chuỗi
    ngẫu nhiên trên bảng ký tự của nó sẽ tiến gần 1, chuỗi lặp đơn điệu tiến 0.
    Chuỗi rỗng hoặc 1 ký tự phân biệt -> 0.
    """
    if not s:
        return 0.0
    distinct = len(set(s))
    if distinct <= 1:
        return 0.0
    return shannon_entropy(s) / math.log2(distinct)
