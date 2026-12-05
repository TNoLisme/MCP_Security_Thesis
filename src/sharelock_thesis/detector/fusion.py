"""Hợp nhất hai tín hiệu phát hiện (`FusionEngine`) thành quyết định ba mức.

THUỘC: Chương 3, thành phần 2 - lớp giám sát phát hiện liên công cụ.
ĐẦU VÀO: `score_meta` (Tín hiệu 1), `score_trigger` (Tín hiệu 2 có tương quan
         biến động), `score_trigger_present` (Tín hiệu 2 quét tĩnh),
         `copattern_fired`, `trigger_present`.
ĐẦU RA: `FusionResult(risk, level, score_meta, score_trigger)` với `level` là
         `PASS`, `EARLY_WARNING` hoặc `HIGH_CONFIDENCE`.

Hai tín hiệu đo hai hiện tượng khác nhau (bất thường cấu trúc metadata và dấu
hiệu cưỡng chế hành vi), nên được kết hợp bằng trọng số thay vì so sánh trực
tiếp. Fusion chỉ quyết định cách ly hay không; phát hiện không tham gia bảo
chứng Định lý 1, vì định lý chỉ dựa trên hạn mức `tau` và ngưỡng Shamir.

NGƯỠNG VÀ TRỌNG SỐ (đối chiếu bảng cấu hình tham chiếu ở Chương 3):
    w_meta = 0.6, w_trigger = 0.4
        Tổng bằng 1.0 nên `risk` nằm trong [0, 1] mà không cần chuẩn hoá lại.
        Đây là cấu hình tham chiếu; luận văn chưa quét toàn miền trọng số.
    tau_warn = 0.3
        Ngưỡng bật `EARLY_WARNING`, so trực tiếp trên `score_meta`; mức này
        chỉ ghi log, không cách ly.
    tau_high = 0.5
        Ngưỡng của đường tương quan, so trên tổng có trọng số. Với tổng trọng
        số bằng 1, cặp điểm (0.5; 0.5) vừa chạm ngưỡng này.
    tau_high_meta_copresent = 0.25
        Ngưỡng `score_meta` của đường đồng hiện diện, chỉ có hiệu lực khi đã
        có cả co-pattern mạnh và chỉ thị kích hoạt hiện diện.

ĐIỂM CHỈNH KHI LIVE CODE:
    - Đổi trọng số/ngưỡng: `FusionConfig` hoặc các hằng `DEFAULT_*` bên dưới.
    - Kiểm chứng: `pytest tests/test_detector.py`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

# Các ngưỡng và trọng số mặc định cho bộ hợp nhất hai đường quyết định.
# Xem bảng giải thích chi tiết ở module docstring (vì sao chọn từng giá trị).
DEFAULT_W_META = 0.6
DEFAULT_W_TRIGGER = 0.4
DEFAULT_TAU_WARN = 0.3
DEFAULT_TAU_HIGH = 0.5
DEFAULT_TAU_HIGH_META_COPRESENT = 0.25


class DecisionLevel(str, Enum):
    """Ba mức quyết định của lớp giám sát phát hiện liên công cụ.

    Kế thừa `str` để JSON-serialise thẳng thành chuỗi ('pass' / 'early_warning' /
    'high_confidence') khi ghi artifact, không cần xử lý đặc biệt.

    Ý nghĩa vận hành (xem `mitigation.MitigationController.apply`):
        PASS            : cho qua, không ghi log.
        EARLY_WARNING   : cho qua nhưng ghi log cảnh báo (rẻ, nhiều dương tính giả).
        HIGH_CONFIDENCE : CÁCH LY các công cụ nghi vấn khỏi danh sách trả về agent.
    """

    PASS = "pass"
    EARLY_WARNING = "early_warning"
    HIGH_CONFIDENCE = "high_confidence"


@dataclass
class FusionConfig:
    """Cấu hình trọng số và ngưỡng cho bộ hợp nhất tín hiệu.

    Tách thành dataclass để thực nghiệm ablation có thể tiêm cấu hình khác mà
    không sửa mã nguồn (ví dụ so sánh kết quả khi đổi `tau_high`).

    Thuộc tính:
        w_meta    : Trọng số Tín hiệu 1 (bất thường siêu dữ liệu). Mặc định 0.6.
        w_trigger : Trọng số Tín hiệu 2 (chỉ thị kích hoạt). Mặc định 0.4.
        tau_warn  : Ngưỡng bật EARLY_WARNING, so trên `score_meta` trực tiếp. 0.3.
        tau_high  : Ngưỡng HIGH_CONFIDENCE trên đường rug-pull (so trên `risk_correlated`). 0.5.
        tau_high_meta_copresent: Ngưỡng `score_meta` tối thiểu trên đường đồng hiện
                    diện (copattern mạnh + trigger tĩnh). 0.25.
    """

    w_meta: float = DEFAULT_W_META  # Trọng số của Tín hiệu 1 (bất thường siêu dữ liệu)
    w_trigger: float = DEFAULT_W_TRIGGER  # Trọng số của Tín hiệu 2 (chỉ thị kích hoạt)
    tau_warn: float = DEFAULT_TAU_WARN  # Ngưỡng bật cảnh báo sớm EARLY_WARNING
    tau_high: float = DEFAULT_TAU_HIGH  # Ngưỡng bật HIGH_CONFIDENCE trên đường rug-pull
    # Ngưỡng tối thiểu cho score_meta trên đường đồng hiện diện (co-pattern mạnh + trigger tĩnh).
    tau_high_meta_copresent: float = DEFAULT_TAU_HIGH_META_COPRESENT


@dataclass
class FusionResult:
    """Kết quả hợp nhất từ `FusionEngine.fuse`.

    Thuộc tính:
        risk         : Điểm rủi ro tổng hợp để BÁO CÁO (đã làm tròn 4 chữ số),
                       KHÔNG dùng để quyết định mức. Dùng cho bảng/hình Chương 4.
        level        : `DecisionLevel` - quyết định vận hành thực sự.
        score_meta   : Điểm Tín hiệu 1 đầu vào (giữ lại để truy vết).
        score_trigger: Điểm Tín hiệu 2 đã lấy max giữa tương quan và hiện diện
                       (xem Bước 1 trong `fuse`).
    """

    risk: float
    level: DecisionLevel
    score_meta: float
    score_trigger: float


class FusionEngine:
    """Bộ hợp nhất hai tín hiệu theo hai ĐƯỜNG quyết định độc lập."""

    def __init__(self, config: FusionConfig | None = None):
        """Khởi tạo bộ hợp nhất với `FusionConfig` (mặc định = cấu hình Chương 3).

        Tham số:
            config: Cấu hình tuỳ chỉnh; None -> dùng `FusionConfig()` mặc định.
        """
        self.config = config or FusionConfig()

    def fuse(
        self,
        score_meta: float,
        score_trigger: float,
        score_trigger_present: float = 0.0,
        copattern_fired: bool = False,
        trigger_present: bool = False,
    ) -> FusionResult:
        """Hợp nhất Tín hiệu 1 và Tín hiệu 2 thành mức quyết định cuối cùng.

        HAI ĐƯỜNG TỚI HIGH_CONFIDENCE (vì sao cần hai, không phải một):
          1. Đường tương quan rug-pull (`path_rugpull`):
             `score_meta > 0` VÀ `score_trigger > 0` VÀ `risk_correlated >= tau_high`.
             Đây là điều kiện phát hiện, không tự chứng minh nội dung độc hại.
          2. Đường đồng hiện diện (`path_copresent`):
             `copattern_fired` VÀ `trigger_present` VÀ `score_meta >= tau_high_meta_copresent`.
             Dùng khi tấn công được CÀI SẴN từ đầu (không có biến động để so sánh).
             Bắt buộc cả hai bằng chứng cấu trúc + mệnh lệnh cùng hiện diện.

        Tham số:
            score_meta           : Điểm Tín hiệu 1 trong [0.0, 1.0].
            score_trigger        : Điểm Tín hiệu 2 có tương quan biến động phiên bản.
            score_trigger_present: Điểm Tín hiệu 2 quét tĩnh trên ảnh chụp hiện tại.
            copattern_fired      : True nếu co-pattern đạt điều kiện cấu trúc mạnh.
            trigger_present      : True nếu ảnh chụp hiện tại chứa chỉ thị kích hoạt.

        Giá trị trả về:
            `FusionResult` gồm `risk`, `level`, `score_meta`, `score_trigger`.
        """
        cfg = self.config

        # Bước 1: Điểm rủi ro HIỂN THỊ (chỉ để báo cáo, không để quyết định).
        # Lấy max giữa hai biến thể Tín hiệu 2 vì chúng là hai cách ĐO cùng một hiện
        # tượng (kích hoạt); cộng dồn sẽ đếm trùng một sự việc hai lần.
        #   risk = min(1, w_meta * score_meta + w_trigger * max(s_corr, s_present))
        score_trigger_total = max(score_trigger, score_trigger_present)
        risk = round(min(1.0, cfg.w_meta * score_meta + cfg.w_trigger * score_trigger_total), 4)

        # Bước 2: Đường (1) - chỉ dùng `score_trigger` CÓ TƯƠNG QUAN, không dùng
        # `score_trigger_present`, vì đường này đòi hỏi "đã đổi mô tả sau khi được tin".
        #   risk_correlated = w_meta*s_meta + w_trigger*s_corr
        #   path_rugpull    = s_meta > 0  AND  s_corr > 0  AND  risk_correlated >= tau_high
        risk_correlated = cfg.w_meta * score_meta + cfg.w_trigger * score_trigger
        path_rugpull = score_meta > 0 and score_trigger > 0 and risk_correlated >= cfg.tau_high

        # Bước 3: Yêu cầu co-pattern mạnh, trigger hiện diện và điểm đạt ngưỡng.
        path_copresent = (
            copattern_fired
            and trigger_present
            and score_meta >= cfg.tau_high_meta_copresent
        )

        # Bước 4: Phân loại theo thứ tự ưu tiên HIGH > WARN > PASS.
        # Lưu ý: EARLY_WARNING so trên `score_meta` TRỰC TIẾP (không nhân trọng số),
        # vì đây là ngưỡng tuyệt đối cho "metadata đáng ngờ", không phải điểm tổng hợp.
        if path_rugpull or path_copresent:
            level = DecisionLevel.HIGH_CONFIDENCE
        elif score_meta >= cfg.tau_warn:
            level = DecisionLevel.EARLY_WARNING
        else:
            level = DecisionLevel.PASS

        return FusionResult(
            risk=risk,
            level=level,
            score_meta=score_meta,
            score_trigger=score_trigger_total,
        )
