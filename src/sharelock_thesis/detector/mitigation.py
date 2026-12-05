"""Cách ly và ghi nhật ký pháp chứng (`MitigationController`).

THUỘC: Chương 3, thành phần 2 - lớp giám sát phát hiện liên công cụ.
ĐẦU VÀO: `FusionResult`, danh sách `Finding`, danh sách công cụ phẳng đã gắn
         không gian tên, và hàm tách `server_id`.
ĐẦU RA: danh sách công cụ sau khi lọc (chỉ lọc khi `HIGH_CONFIDENCE`) và bản
         ghi pháp chứng (trong bộ nhớ hoặc JSONL).

Fusion quyết định mức; module này thực thi mức đó trên danh sách trả về agent.
Mitigation không tham gia bảo chứng Định lý 1: nếu bỏ sót, cận phơi lộ vẫn do
lớp phòng ngừa bảo đảm; nếu cắt nhầm, chỉ mất tiện ích.

VÌ SAO CHỈ CÁCH LY KHI HIGH_CONFIDENCE:
    Mỗi lần cắt nhầm làm hỏng một quy trình hợp pháp, nên EARLY_WARNING chỉ ghi
    log để hậu kiểm và hiệu chỉnh ngưỡng. Mức HIGH là điều kiện để lọc danh sách,
    nhưng quy tắc này không tự bảo đảm một tỷ lệ dương tính giả cụ thể.

ĐIỂM CHỈNH KHI LIVE CODE:
    - Tập công cụ bị cách ly: `suspicious_tool_names` (thêm/bớt `kind`).
    - Kiểm chứng: `pytest tests/test_detector.py`.

Vì sao không cách ly cả máy chủ: một máy chủ có thể chứa nhiều công cụ lành
tính, nên cách ly theo công cụ giảm thiệt hại tiện ích.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..gateway.router import NS_SEP
from ..gateway.state import Finding
from .fusion import DecisionLevel, FusionResult


class ForensicLogger:
    """Bộ ghi nhật ký pháp chứng: luôn giữ trong bộ nhớ, tuỳ chọn ghi nối tiếp JSONL.

    Thuộc tính:
        path   : `Path` tới tệp JSONL, hoặc None (chỉ giữ trong bộ nhớ).
        records: Danh sách sự kiện đã ghi - dùng cho test và tổng hợp kết quả.

    Định dạng: mỗi dòng là một JSON object (JSONL) để có thể append mà không phải
    đọc lại toàn bộ tệp - quan trọng khi chạy chiến dịch lớn ở Chương 4.
    """

    def __init__(self, path: str | None = None):
        """Khởi tạo logger.

        Tham số:
            path: Đường dẫn tệp JSONL; None -> chỉ lưu trong bộ nhớ.
        """
        self.path = Path(path) if path else None
        self.records: list[dict] = []

    def log(self, event: dict) -> None:
        """Ghi nhận một sự kiện hành động (`isolate` hoặc `warn`) kèm bằng chứng.

        Tham số:
            event: dict mô tả hành động, mức, điểm rủi ro và danh sách phát hiện.
        """
        # Bước 1: Luôn giữ trong bộ nhớ (để test/đọc lại không cần I/O).
        self.records.append(event)

        # Bước 2: Nếu có đường dẫn, append một dòng JSON.
        if self.path is not None:
            # Tạo thư mục cha nếu chưa có.
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Mở ở chế độ "a" (append): nhiều lượt gọi ghi nối tiếp, không ghi đè.
            with self.path.open("a", encoding="utf-8") as f:
                # ensure_ascii=False để giữ nguyên tiếng Việt trong log.
                f.write(json.dumps(event, ensure_ascii=False) + "\n")


class MitigationController:
    """Bộ thực thi phản ứng của lớp phát hiện dựa trên `DecisionLevel`."""

    def __init__(self, logger: ForensicLogger | None = None):
        """Khởi tạo bộ cách ly gắn với một `ForensicLogger`.

        Tham số:
            logger: Logger tuỳ chỉnh; None -> tạo logger chỉ-lưu-bộ-nhớ.
        """
        self.logger = logger or ForensicLogger()

    def suspicious_tool_names(self, findings: list[Finding]) -> set[str]:
        """Xác định tập công cụ cần cách ly theo định danh `<server_id>/<tool_name>`.

        HAI LOẠI CÔNG CỤ BỊ CÁCH LY:
          1. Công cụ tham gia `co_pattern` - tức mang MỘT MẢNH của payload phân mảnh.
             `evidence["tools"]` đã là danh sách "server_id/tool_name" do Tín hiệu 1
             dựng sẵn, nên chỉ cần đổ vào tập kết quả.
          2. Công cụ mang chỉ thị kích hoạt (`trigger`, `rugpull`, `trigger_present`) -
             tức mô tả chứa mệnh lệnh cho LLM. Dùng `tool_name` để dựng khoá.

        VÌ SAO KHÔNG CÁCH LY công cụ chỉ có MỘT trường entropy cao đơn lẻ:
            Rất nhiều API hợp pháp có một trường là token/hash/id dài (ví dụ `request_id`).
            Nếu cắt theo tiêu chí đó, dương tính giả sẽ rất cao. Vì vậy Tín hiệu 1 chỉ
            kết luận `co_pattern` khi có >= `assumed_t` trường CÙNG cấu trúc - bằng
            chứng mạnh hơn nhiều so với entropy đơn lẻ.

        Tham số:
            findings: Danh sách phát hiện của lượt.

        Giá trị trả về:
            set[str] các khoá `<server_id>/<tool_name>`.
        """
        out: set[str] = set()
        for f in findings:
            if f.kind == "co_pattern":
                # evidence["tools"] đã ở đúng định dạng "server_id/tool_name".
                for t in f.evidence.get("tools", []):
                    out.add(t)
            elif f.kind in ("trigger", "rugpull", "trigger_present") and f.tool_name:
                # Dựng khoá từ hai thành phần rời (server_id + tool_name).
                out.add(f"{f.server_id}/{f.tool_name}")
        return out

    def apply(
        self,
        result: FusionResult,
        findings: list[Finding],
        flat_tools: list[dict],
        server_of,
    ) -> list[dict]:
        """Áp dụng hành động giảm thiểu tương ứng với mức quyết định.

        Tham số:
            result    : Kết quả hợp nhất từ `FusionEngine`.
            findings  : Toàn bộ `Finding` từ Tín hiệu 1 và Tín hiệu 2.
            flat_tools: Danh sách công cụ phẳng đã gắn không gian tên.
            server_of : Hàm tách `server_id` từ tên công cụ có không gian tên.

        Giá trị trả về:
            Danh sách công cụ đã lọc nếu HIGH_CONFIDENCE, hoặc giữ nguyên danh sách
            nếu EARLY_WARNING / PASS.
        """
        # Bước 1: HIGH_CONFIDENCE -> loại bỏ công cụ mang mảnh co-pattern và trigger.
        if result.level == DecisionLevel.HIGH_CONFIDENCE:
            # 1a. Tập khoá "server_id/tool_name" bị cách ly.
            suspicious = self.suspicious_tool_names(findings)

            kept = []      # công cụ được giữ lại
            removed = []   # tên công cụ (đã gắn không gian tên) bị loại
            for tool in flat_tools:
                nsname = tool["name"]

                # 1b. Tách ngược về dạng khoá để tra tập suspicious.
                sid = server_of(nsname)
                # bare = tên công cụ nguyên bản (bỏ tiền tố). Dùng split giới hạn
                # 1 lần để không cắt mất "__" nếu tên công cụ có chứa nó.
                bare = nsname.split(NS_SEP, 1)[1] if NS_SEP in nsname else nsname

                # 1c. Khoá tra cứu cùng định dạng với `suspicious_tool_names`.
                key = f"{sid}/{bare}"
                if key in suspicious:
                    removed.append(nsname)
                else:
                    kept.append(tool)

            # 1d. Ghi pháp chứng kèm toàn bộ bằng chứng phát hiện.
            self.logger.log(
                {
                    "action": "isolate",
                    "level": result.level.value,
                    "risk": result.risk,
                    "removed_tools": removed,
                    "findings": [f.to_dict() for f in findings],
                }
            )
            return kept

        # Bước 2: EARLY_WARNING -> chỉ ghi log cảnh báo, KHÔNG động vào danh sách.
        if result.level == DecisionLevel.EARLY_WARNING:
            self.logger.log(
                {
                    "action": "warn",
                    "level": result.level.value,
                    "risk": result.risk,
                    "findings": [f.to_dict() for f in findings],
                }
            )

        # PASS (hoặc WARN đã ghi log): trả nguyên danh sách.
        return flat_tools
