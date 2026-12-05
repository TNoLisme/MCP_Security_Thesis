"""Lưu trữ trạng thái quan sát của cổng bảo mật: ảnh chụp `tools/list`, phát hiện, lịch sử.

VAI TRÒ TRONG KIẾN TRÚC (Chương 3 - thành phần 1 "Bộ định tuyến chuẩn hoá & lịch sử ảnh chụp"):
    Gateway không đánh giá một lượt `tools/list` một cách rời rạc. Nó phải so sánh
    ảnh chụp hiện tại với ảnh chụp liền trước để bắt các hành vi chỉ lộ ra theo thời
    gian: rug-pull (mô tả công cụ bị đổi sau khi người dùng đã tin), tái xuất hiện
    trường đã bị cách ly, hay tương quan nhiều máy chủ cùng lúc. Module này là
    "bộ nhớ" cho những phép so sánh đó.

ĐẦU VÀO:
    - Danh sách `ToolRecord` đã chuẩn hoá (từ domain/records.py) của từng máy chủ.
    - Các `Finding` do Tín hiệu 1 (detector/signal1_metadata.py) và Tín hiệu 2
      (detector/signal2_trigger.py) sinh ra.

ĐẦU RA:
    - `Snapshot` : ảnh chụp `tools/list` của một `server_id` tại một thời điểm.
    - `DetectorState.snapshots`  : ảnh chụp mới nhất của mỗi máy chủ.
    - `DetectorState.history`    : toàn bộ chuỗi ảnh chụp (dùng để tính biến động).
    - `DetectorState.aggregate_tools()` : góc nhìn liên công cụ (cross-server).
    - `DetectorState.findings`   : nhật ký phát hiện tích luỹ trong phiên.

GIẢ ĐỊNH LIÊN QUAN:
    A1 (bọc `$ref` trước khi tới agent) và A2 (một điểm uỷ quyền duy nhất) đều dựa
    trên việc Gateway thấy được TOÀN BỘ công cụ của MỌI máy chủ trong cùng một
    ảnh chụp. Nếu `aggregate_tools()` bỏ sót máy chủ nào, tương quan liên công cụ
    (copattern) sẽ không phát hiện được kẻ tấn công rải mảnh qua nhiều server.

VÌ SAO LƯU TRONG BỘ NHỚ (in-memory):
    Trạng thái chỉ có ý nghĩa trong một phiên agent. Ghi xuống đĩa tạo thêm bề
    mặt tấn công (sửa file lịch sử để xoá dấu rug-pull) và làm chậm mỗi lượt
    `tools/list`. Đổi sang store bền vững là thay đổi kiến trúc, không phải tham số.

ĐIỂM CHỈNH KHI LIVE CODE:
    - `history` tăng tuyến tính theo số lượt `tools/list`; hiện chưa có cắt tỉa.
    - Kiểm chứng rug-pull: `pytest tests/test_detector.py`.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

# Tái xuất các hằng chuẩn hoá để tầng trên (gateway, detector) chỉ cần import từ đây.
# STANDARD_KEYS     : các khoá "hợp pháp" của một mô tả công cụ MCP.
# NESTED_FREEFORM_KEYS: các khoá con được phép chứa văn bản tự do (nơi hay giấu payload).
from ..domain.records import NESTED_FREEFORM_KEYS, STANDARD_KEYS, ToolRecord

__all__ = ["ToolRecord", "Snapshot", "Finding", "DetectorState", "NESTED_FREEFORM_KEYS", "STANDARD_KEYS"]


@dataclass
class Snapshot:
    """Ảnh chụp `tools/list` của MỘT máy chủ MCP tại một thời điểm quan sát.

    Thuộc tính:
        server_id: Định danh máy chủ nguồn (khoá phân tách trạng thái).
        tools    : Danh sách `ToolRecord` đã chuẩn hoá tại thời điểm chụp.
        taken_at : Mốc thời gian (epoch giây) lúc chụp; mặc định lấy `time.time()`.
                   Dùng để tính "rug-pull trong bao lâu" và sắp xếp sự kiện.
        version  : Số thứ tự ảnh chụp của máy chủ này (0 = lần đầu). Tăng dần giúp
                   so sánh "mới hơn / cũ hơn" mà không phụ thuộc đồng hồ hệ thống
                   (đồng hồ có thể bị chỉnh, version thì không).

    Vì sao dùng `@dataclass` thường (không `frozen=True`): `version` và `taken_at`
    được điền sau khi dựng ảnh chụp trong luồng thu thập, nên cần khả biến. Do đó
    đây không phải ảnh chụp bất biến; danh sách `tools` cũng là tham chiếu tới
    list bên ngoài.
    """

    server_id: str
    tools: list[ToolRecord]
    taken_at: float = field(default_factory=time.time)
    version: int = 0

    def tool_names(self) -> set[str]:
        """Trả về tập TÊN các công cụ trong ảnh chụp (dùng để tính thêm/bớt công cụ).

        Giá trị trả về:
            set[str] tên công cụ, không trùng lặp.
        """
        # Set comprehension: mỗi ToolRecord đóng góp đúng một tên.
        return {t.name for t in self.tools}

    def by_name(self) -> dict[str, ToolRecord]:
        """Ánh xạ tên công cụ -> `ToolRecord` để tra cứu O(1) khi so sánh hai ảnh chụp.

        Giá trị trả về:
            dict[str, ToolRecord]; nếu có hai công cụ trùng tên thì bản ghi sau
            ghi đè bản ghi trước (hành vi giữ nguyên theo hợp đồng hiện tại).
        """
        return {t.name: t for t in self.tools}


@dataclass
class Finding:
    """Một phát hiện bất thường do Tín hiệu 1 (`s1`) hoặc Tín hiệu 2 (`s2`) sinh ra.

    Thuộc tính:
        kind     : Loại phát hiện. Các giá trị đang dùng:
                   'high_entropy_field' (trường entropy cao), 'co_pattern'
                   (nhiều trường cấu trúc giống nhau), 'trigger' (mô tả chứa mẫu
                   câu lệnh), 'rugpull' (mô tả bị đổi sau khi đã công bố).
        signal   : 's1' hoặc 's2' - cho biết tín hiệu nào sinh ra phát hiện. Cần
                   thiết vì hai tín hiệu có trọng số khác nhau trong fusion.
        severity : Điểm nghiêm trọng trong [0.0, 1.0] theo quy ước của từng tín hiệu;
                   lớp tạo `Finding` chịu trách nhiệm bảo đảm miền giá trị.
        server_id: Máy chủ nguồn của phát hiện (rỗng nếu là phát hiện liên công cụ).
        tool_name: Tên công cụ liên quan (rỗng nếu phát hiện ở mức máy chủ).
        field_name: Trường cụ thể bị đánh dấu (ví dụ 'description', 'x-ref').
        evidence : Bằng chứng thô phục vụ pháp chứng: giá trị entropy, số mảnh đếm
                   được, đoạn văn bản khớp regex... Kiểu `dict` tự do vì mỗi loại
                   phát hiện cần bộ bằng chứng khác nhau.
        at       : Thời điểm phát hiện (epoch giây) - dùng khi đối chiếu nhật ký.

    Vì sao `severity` nằm trong [0,1] ngay từ đầu: để fusion chỉ cần một phép nhân
    trọng số và một phép cộng, không phải chuẩn hoá lại theo từng tín hiệu.

    Vì sao lưu cả `signal` lẫn `kind`: `kind` nói "phát hiện cái gì", `signal` nói
    "ai phát hiện". Hai phát hiện cùng `kind` nhưng khác tín hiệu sẽ được fusion
    cộng dồn theo hai trọng số khác nhau.
    """

    kind: str  # Ví dụ: 'high_entropy_field', 'co_pattern', 'trigger', 'rugpull'
    signal: str  # 's1' hoặc 's2'
    severity: float  # Mức độ nghiêm trọng chuẩn hóa trong [0.0, 1.0]
    server_id: str = ""
    tool_name: str = ""
    field_name: str = ""
    evidence: dict = field(default_factory=dict)
    at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        """Chuyển phát hiện sang `dict` thuần để ghi nhật ký JSON / artifact kết quả.

        Giá trị trả về:
            dict với 8 khoá cố định, sẵn sàng cho `json.dumps`.

        Vì sao không dùng `dataclasses.asdict`: `asdict` đệ quy sâu vào `evidence`
        và tạo bản sao; ở đây ta muốn giữ nguyên tham chiếu để tránh chi phí và
        giữ thứ tự khoá ổn định khi so sánh artifact.
        """
        # Liệt kê tường minh từng khoá: thứ tự khoá ổn định -> diff artifact sạch.
        return {
            "kind": self.kind,
            "signal": self.signal,
            "severity": self.severity,
            "server_id": self.server_id,
            "tool_name": self.tool_name,
            "field_name": self.field_name,
            "evidence": self.evidence,
            "at": self.at,
        }


@dataclass
class DetectorState:
    """Trạng thái lưu trong bộ nhớ của cổng, phân tách theo `server_id`.

    Thuộc tính:
        snapshots: {server_id: ảnh chụp MỚI NHẤT}. Đây là nguồn cho các phép so
                   sánh "hiện tại vs trước đó" và cho `aggregate_tools()`.
        history  : {server_id: [ảnh chụp 1, ảnh chụp 2, ...]} theo thứ tự thời gian.
                   Dùng khi cần xem biến động trên nhiều hơn 2 mốc (ví dụ đếm số
                   lần một trường tái xuất hiện).
        findings : Nhật ký phát hiện tích luỹ của cả phiên, không phân biệt máy chủ
                   (mỗi Finding đã tự mang `server_id`).

    Vì sao tách `snapshots` khỏi `history`: tra cứu ảnh chụp mới nhất diễn ra ở mọi
    lượt `tools/list` (đường nóng) nên phải O(1); còn duyệt lịch sử chỉ xảy ra khi
    cần phân tích sâu. Gộp chung một dict sẽ khiến mỗi lần đọc phải lấy phần tử
    cuối của list.
    """

    snapshots: dict[str, Snapshot] = field(default_factory=dict)
    history: dict[str, list[Snapshot]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    def record_snapshot(self, snap: Snapshot) -> Snapshot | None:
        """Lưu ảnh chụp mới cho máy chủ và trả về ảnh chụp LIỀN TRƯỚC (nếu có).

        Tham số:
            snap: Ảnh chụp mới vừa thu thập từ máy chủ MCP.

        Giá trị trả về:
            `Snapshot` trước đó của cùng `server_id`, hoặc `None` nếu đây là lần
            đầu quan sát máy chủ này.

        Vì sao trả về ảnh chụp cũ thay vì `None`: người gọi (gateway.on_tools_list)
        cần cả cặp (cũ, mới) để chạy `detector.diff` và kiểm tra rug-pull. Trả về
        ảnh chụp cũ ngay tại đây giúp tránh một lần tra cứu thứ hai và tránh
        trường hợp lịch sử đã bị ghi đè trước khi kịp đọc.
        """
        # Bước 1: Lấy ảnh chụp hiện hành của máy chủ (None nếu chưa từng thấy).
        prev = self.snapshots.get(snap.server_id)

        # Bước 2: Nối ảnh chụp mới vào lịch sử. `setdefault` tạo list rỗng cho lần
        # đầu, nhờ vậy không cần `if server_id not in history`.
        self.history.setdefault(snap.server_id, []).append(snap)

        # Bước 3: Ghi đè ảnh chụp "mới nhất" - đây là bước làm `snapshots` luôn
        # trỏ tới quan sát gần nhất.
        self.snapshots[snap.server_id] = snap

        # Bước 4: Trả về ảnh chụp cũ để tầng trên so sánh.
        return prev

    def aggregate_tools(self) -> list[ToolRecord]:
        """Gom `ToolRecord` MỚI NHẤT của mọi máy chủ thành góc nhìn liên công cụ.

        Giá trị trả về:
            list[ToolRecord] phẳng, thứ tự theo thứ tự chèn của `snapshots`.

        Vì sao cần: tấn công phân mảnh rải mảnh qua nhiều máy chủ. Chỉ khi nhìn
        đồng thời mọi công cụ (kể cả khác server) mới thấy được mẫu "nhiều trường
        cấu trúc giống nhau xuất hiện cùng lúc" - đầu vào của copattern.
        """
        out: list[ToolRecord] = []
        # Duyệt từng máy chủ đang có ảnh chụp mới nhất và nối danh sách công cụ.
        for snap in self.snapshots.values():
            out.extend(snap.tools)
        return out

    def add_findings(self, findings: list[Finding]) -> None:
        """Bổ sung danh sách phát hiện mới vào nhật ký tích luỹ của phiên.

        Tham số:
            findings: Các phát hiện vừa sinh ra ở lượt hiện tại.

        Vì sao `extend` chứ không `append`: cần giữ từng Finding là một phần tử
        riêng để `to_dict()` xuất ra JSONL đúng một dòng mỗi phát hiện.
        """
        self.findings.extend(findings)
