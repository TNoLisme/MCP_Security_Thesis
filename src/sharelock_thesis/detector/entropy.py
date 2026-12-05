"""Tiện ích đo Shannon entropy cho một trường siêu dữ liệu đơn lẻ (Tín hiệu 1).

VAI TRÒ TRONG KIẾN TRÚC (Chương 3 - thành phần 2 "Lớp giám sát phát hiện liên công cụ"):
    Mảnh Shamir được encode thành chuỗi base64/hex có mật độ thông tin rất cao.
    Entropy Shannon là thước đo rẻ nhất để tách "chuỗi ngẫu nhiên" khỏi "văn bản
    tiếng Anh bình thường" trước khi chạy các kiểm tra cấu trúc đắt hơn.

ĐẦU VÀO:   một chuỗi `str` (giá trị của một trường metadata cụ thể).
ĐẦU RA:    - `shannon_entropy(s)`    -> bit/ký tự, khoảng [0, log2(|alphabet|)].
           - `normalized_entropy(s)` -> [0.0, 1.0], so sánh được giữa các trường
             có độ dài/bảng chữ cái khác nhau.

GIẢ ĐỊNH LIÊN QUAN:
    Không tham gia bảo chứng Định lý 1 (định lý chỉ dựa trên hạn mức `tau` và
    Shamir). Entropy chỉ là bộ lọc sơ bộ nhằm giảm dương tính giả cho Tín hiệu 1.

VÌ SAO ĐO THEO TỪNG TRƯỜNG (không đo cả văn bản mô tả):
    Một mô tả công cụ dài 2KB có thể chứa 1 chuỗi base64 200 ký tự. Nếu tính entropy
    trên cả khối, 200 ký tự ngẫu nhiên bị pha loãng bởi 1800 ký tự văn xuôi và điểm
    gần như bằng văn bản thường -> bỏ sót. Vì vậy Tín hiệu 1 tách từng trường rồi
    mới đo.

LƯU Ý KHI LIVE CODE:
    - Ngưỡng H_min = 3.5 nằm ở `signal1_metadata.py::DEFAULT_H_THRESH`, không ở đây.
      Sửa ngưỡng thì sửa ở đó, đừng sửa hàm toán.
"""

from __future__ import annotations

import math
from collections import Counter

__all__ = ["shannon_entropy", "normalized_entropy"]


def shannon_entropy(s: str) -> float:
    """Tính Shannon entropy (bit/ký tự) của chuỗi đầu vào.

    Công thức: H(s) = -sum_c p(c) * log2(p(c)), với p(c) = (số lần xuất hiện của c) / n.

    Entropy mô tả phân bố tần suất ký tự; giá trị cao không chứng minh
    chuỗi ngẫu nhiên hay độc hại. Tín hiệu 1 còn kiểm tra cấu trúc.

    Tham số:
        s: Chuỗi ký tự cần đo.

    Giá trị trả về:
        Entropy theo cơ số 2; trả về `0.0` nếu chuỗi rỗng (log2(0) không xác định).
    """
    if not s:
        return 0.0

    # Bước 1: Đếm số lần xuất hiện và độ dài chuỗi.
    counts = Counter(s)
    n = len(s)

    # Bước 2: Cộng -p*log2(p), với p là tần suất tương đối của mỗi ký tự.
    h = 0.0
    for c in counts.values():
        p = c / n
        h -= p * math.log2(p)
    return h


def normalized_entropy(s: str) -> float:
    """Tính entropy CHUẨN HOÁ về [0.0, 1.0] theo bảng chữ cái quan sát được.

    Công thức: H_norm(s) = H(s) / log2(k), với k là số ký tự phân biệt.
    Giá trị này đo mức độ đồng đều của tần suất ký tự; nó không chứng minh
    chuỗi được sinh ngẫu nhiên. Trả về 0.0 nếu k <= 1.

    Ngưỡng `theta_blob` không dùng hàm này: nó dùng entropy byte chuẩn hoá
    theo log2(min(số byte, 256)) trong `signal1_metadata.py`.

    Tham số:
        s: Chuỗi ký tự cần đo.

    Giá trị trả về:
        Entropy chuẩn hoá trong khoảng [0.0, 1.0].
    """
    if not s:
        return 0.0

    # Bước 1: Đếm số ký tự phân biệt - chính là kích thước bảng chữ cái quan sát được.
    distinct = len(set(s))

    # Bước 2: Bảng chữ cái 1 ký tự -> 0 bit thông tin, tránh chia cho 0.
    if distinct <= 1:
        return 0.0

    # Bước 3: Chuẩn hoá entropy tuyệt đối theo entropy tối đa của bảng chữ cái.
    return shannon_entropy(s) / math.log2(distinct)
