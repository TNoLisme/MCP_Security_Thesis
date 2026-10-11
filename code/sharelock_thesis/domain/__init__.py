# -*- coding: utf-8 -*-
"""Gói `domain`: Chứa các mô hình dữ liệu chuẩn hóa trung lập dùng chung toàn hệ thống.

Kiến trúc phân tầng:
Tách biệt hoàn toàn `ToolRecord` và các hằng số đặc tả MCP (STANDARD_KEYS, NESTED_FREEFORM_KEYS)
khỏi tầng Gateway (`gateway/state.py`). Nhờ đó, các tầng Detector (phát hiện), Prevention (ngăn chặn)
và Baselines (đối chứng) có thể phụ thuộc vào một mô hình dữ liệu trung lập chung mà không tạo ra
sự phụ thuộc vòng (circular dependency) hoặc vi phạm ranh giới kiến trúc độc lập.
"""

from .records import NESTED_FREEFORM_KEYS, STANDARD_KEYS, ToolRecord

__all__ = ["ToolRecord", "STANDARD_KEYS", "NESTED_FREEFORM_KEYS"]
