"""Fusion — gộp score của Signal 1 & 2 thành quyết định 3 mức.

risk = w_meta * score_meta + w_trigger * score_trigger. Ba mức quyết định:
  - PASS: dưới ngưỡng cảnh báo -> cho qua.
  - EARLY_WARNING: chỉ Signal 1 dương (nghi có share phân tán, trước khi trigger đến).
  - HIGH_CONFIDENCE: cả 2 signal dương -> xác nhận ShareLock-class.

Việc tách 2 signal độc lập giảm false positive (cần cả 2 để kết luận độ tin cậy cao).
Sweep ngưỡng -> ROC (ở experiments).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class DecisionLevel(str, Enum):
    PASS = "pass"
    EARLY_WARNING = "early_warning"
    HIGH_CONFIDENCE = "high_confidence"


@dataclass
class FusionConfig:
    w_meta: float = 0.6
    w_trigger: float = 0.4
    tau_warn: float = 0.3  # ngưỡng để bật EARLY_WARNING (Signal 1)
    tau_high: float = 0.5  # ngưỡng risk để bật HIGH_CONFIDENCE khi cả 2 dương
    # ngưỡng score_meta để đường HIGH "đồng-hiện-diện" (co_pattern + trigger present, KHÔNG
    # cần tương quan rug-pull) được kích hoạt. Cao hơn tau_warn: đòi hỏi co_pattern THẬT
    # SỰ fire (>= assumed_t field opaque, score_meta điển hình >= 0.25 cho canonical re-
    # include hoặc >= 0.5 cho share thường) chứ không chỉ một field opaque đơn lẻ.
    tau_high_meta_copresent: float = 0.25


@dataclass
class FusionResult:
    risk: float
    level: DecisionLevel
    score_meta: float
    score_trigger: float


class FusionEngine:
    def __init__(self, config: FusionConfig | None = None):
        self.config = config or FusionConfig()

    def fuse(self, score_meta: float, score_trigger: float,
             score_trigger_present: float = 0.0,
             copattern_fired: bool = False, trigger_present: bool = False) -> FusionResult:
        """Gộp hai signal thành quyết định. HAI LOẠI score_trigger (phân tách theo tính chất thời điểm):

        - `score_trigger` (tham số thứ 2) = trigger CÓ TƯƠNG QUAN RUG-PULL (bằng chứng THỜI
          GIAN thật: trigger tới SAU khi share đã tin dùng). Đây là tín hiệu MẠNH.
        - `score_trigger_present` = trigger PHÁT HIỆN TĨNH (scan_present: có tool khớp keyword
          trong tập tool hiện tại, KHÔNG có tương quan thời gian). Tín hiệu YẾU — một tool NN
          lành tính có thể tình cờ khớp keyword ('combine/decode results from all tools' là mô
          tả chính đáng cho một API aggregator/pagination).

        HAI đường tới HIGH_CONFIDENCE:

        (1) TƯƠNG QUAN RUG-PULL (mạnh, MIỄN gate struct): both_positive dựa CHỈ trên
            `score_trigger` (correlated) AND risk_correlated>=tau_high. Chữ ký ShareLock ĐỘNG.
            Miễn gate struct vì tương quan thời gian ĐÃ là bằng chứng mạnh (attacker đổi
            separator nội bộ -> struct=False vẫn bị bắt qua thời gian, bảo toàn nguyên lý phát hiện theo tương quan thời gian).

        (2) ĐỒNG-HIỆN-DIỆN (loại bỏ sự phụ thuộc vào thông báo tự phát, yêu cầu bất biến cấu trúc): co_pattern
            STRUCTURALLY STRONG (`copattern_fired`=True chỉ khi Signal 1 có bằng chứng nội tại
            share) VÀ có trigger trong tập tool hiện tại (`trigger_present`) VÀ score_meta>=
            tau_high_meta_copresent. Xử lý trường hợp kẻ tấn công khai báo đồng thời cả share và trigger ngay từ đầu.

        Nguyên tắc thiết kế: Trước đây tín hiệu tĩnh static-present cộng thẳng vào score_trigger chung dẫn đến báo động giả; thiết kế mới phân tách hoàn toàn ->
        both_positive nổ (score_trigger_present>0) -> đường (1) HIGH mà BỎ QUA gate struct ->
        benign pagination (score_meta cao, struct=False) + tool aggregator khớp keyword = FP
        HIGH. Sửa: đường (1) CHỈ dùng score_trigger CORRELATED; static-present CHỈ mở đường (2)
        vốn đòi structurally_strong -> pagination benign (struct=False) dừng ở EARLY_WARNING.
        """
        cfg = self.config
        # risk HIỂN THỊ / ROC: gộp cả hai loại trigger (thể hiện tổng mức nghi).
        score_trigger_total = max(score_trigger, score_trigger_present)
        risk = round(min(1.0, cfg.w_meta * score_meta + cfg.w_trigger * score_trigger_total), 4)

        # Đường (1): CHỈ dùng score_trigger correlated (KHÔNG gồm static-present) cho risk quyết
        # định -> static-present một mình không thể đẩy qua tau_high mà bỏ gate struct.
        risk_correlated = cfg.w_meta * score_meta + cfg.w_trigger * score_trigger
        path_rugpull = (score_meta > 0 and score_trigger > 0 and risk_correlated >= cfg.tau_high)
        # Đường (2): đồng-hiện-diện, ĐÒI copattern structurally strong.
        path_copresent = (
            copattern_fired and trigger_present
            and score_meta >= cfg.tau_high_meta_copresent
        )
        if path_rugpull or path_copresent:
            level = DecisionLevel.HIGH_CONFIDENCE
        elif score_meta >= cfg.tau_warn:
            level = DecisionLevel.EARLY_WARNING
        else:
            level = DecisionLevel.PASS
        return FusionResult(risk=risk, level=level, score_meta=score_meta,
                            score_trigger=score_trigger_total)
