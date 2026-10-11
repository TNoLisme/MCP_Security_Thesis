# -*- coding: utf-8 -*-
"""Dự án nghiên cứu và hiện thực hệ thống phòng thủ ShareLock trên giao thức MCP.

Gói mã nguồn `sharelock_thesis` bao gồm:
- domain: Các cấu trúc dữ liệu chuẩn hóa độc lập tầng.
- jsonrpc: Bộ xử lý giao thức JSON-RPC 2.0 trên luồng stdio/SSE.
- prevention: Cơ chế kiểm soát phơi nhiễm có giới hạn (Bounded Exposure) và Shadow Vault.
- detector: Hệ thống phát hiện đa tín hiệu (Heuristic, Jev Intent Judge, Fusion Engine).
- gateway: Cổng chặn bắt trung gian điều phối và áp dụng chính sách bảo mật.
- agent: Vòng lặp Agent ReAct và tích hợp các mô hình LLM.
- servers: Các MCP server mô phỏng.
- attack: Bộ tạo kịch bản tấn công đối kháng.
- experiments: Khung đo lường, đánh giá thực nghiệm và phân tích dữ liệu.
"""

from __future__ import annotations

__version__ = "1.0.0"
