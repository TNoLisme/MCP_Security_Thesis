"""Tín hiệu 1 - phân tích bất thường siêu dữ liệu liên công cụ (`MetadataAnomalyAnalyzer`).

THUỘC: Chương 3, thành phần 2 - lớp giám sát phát hiện liên công cụ.
ĐẦU VÀO: toàn bộ `ToolRecord` của mọi máy chủ + tập `trigger_servers`
         (các server đã bị Tín hiệu 2 gắn cờ chỉ thị kích hoạt, dùng để hoàn tác
         giảm điểm mã băm chuẩn).
ĐẦU RA: cặp `(score_meta, findings)`; `score_meta` nằm trong [0, 1],
         `findings` gồm `high_entropy_field`, `co_pattern`, `co_pattern_weak`.

Thành phần này chạy tĩnh, không gọi LLM và không phụ thuộc mạng, nên kết quả
tất định và tái lập được. Nó KHÔNG tham gia bảo chứng Định lý 1: định lý chỉ
dựa trên hạn mức `tau` và ngưỡng Shamir; phát hiện chỉ giúp giảm bỏ sót.

NGƯỠNG CHÍNH:
    `H_min = 3.5` bit/ký tự là ngưỡng sàng lọc entropy theo trường.
    `assumed_t = 2` là ngưỡng giả định khi xét đồng mẫu, không phải t thực tế.
    `min_field_len = 16` là độ dài tối thiểu để đo entropy.
    `theta_blob = 0.85` áp dụng cho entropy byte chuẩn hoá khi có ít nhất 32 byte.
    Hằng số và trọng số còn lại được giải thích tại vị trí khai báo bên dưới.
    Đặt `hash_discount = 1.0` chỉ bỏ giảm điểm, không đổi điều kiện đếm co-pattern.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from dataclasses import dataclass, field

from ..gateway.state import Finding, ToolRecord
from .entropy import shannon_entropy

# ==============================================================================
# Hằng số và ngưỡng phát hiện (tập trung tại đầu tệp để dễ tra cứu và điều chỉnh)
# ==============================================================================

# --- Nhận dạng định dạng chuẩn và khuôn mảnh Shamir ---

# Chuỗi base64 hợp lệ: chỉ gồm [A-Za-z0-9+/] và có thể kết thúc bằng '=' đệm.
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+=*$")

# Chuỗi hex hợp lệ (dùng để nhận diện mã băm chuẩn).
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

# UUID đúng khuôn 8-4-4-4-12: nhận diện theo hình thức, không chứng minh nội dung an toàn.
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

# Tiền tố nhãn thuật toán ngắn, ví dụ "sha384:", "req:", "id:".
# Cần tách ra trước khi đo entropy để không bị loãng bởi phần nhãn ASCII thường.
_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{1,15}:")

# data-URI: nhận diện theo hình thức, không kiểm tra nội dung bên trong.
_DATA_URI_RE = re.compile(r"^data:[\w.+-]+/[\w.+-]+(;[\w-]+=[\w-]+)*(;base64)?,", re.IGNORECASE)

# KHUÔN MẢNH SHAMIR TỰ MÔ TẢ: "ID|v1.v2.v3..." - định danh công cụ, dấu '|',
# rồi các giá trị mảnh phân tách bằng '.'. Đây là "vân tay" mạnh nhất của ShareLock.
_SHARE_STRUCT_RE = re.compile(r"^\d+\|\d+(\.\d+)*$")

# Độ dài chuỗi hex chuẩn của MD5 (32), SHA-1 (40), SHA-256 (64), SHA-512 (128).
# Hex đúng các độ dài này bị coi là "mã băm chuẩn" -> giảm điểm.
_CANONICAL_HEX_LENS = {32, 40, 64, 128}

# --- Discriminator "numeric shares" (mảnh dạng số thập phân lớn) ---

# Số chữ số tối thiểu để coi là "số nguyên lớn"; 12 đủ để loại timestamp/id ngắn.
_MIN_BIGINT_DIGITS = 12
# Regex tìm cụm >= 12 chữ số liên tiếp.
_BIGINT_RE = re.compile(r"\d{" + str(_MIN_BIGINT_DIGITS) + r",}")
# Tỷ lệ chữ số tối thiểu trong toàn chuỗi (kháng thay đổi ký tự phân tách '|' -> '.').
_MIN_DIGIT_RATIO = 0.6

# --- Discriminator "field-sized blob" (khối nhị phân) ---

# B_min: kích thước khối tối thiểu (byte) để coi là blob dữ liệu thật.
_MIN_FIELD_BLOB_BYTES = 32
# theta_blob: entropy byte chuẩn hoá tối thiểu để coi blob là "ngẫu nhiên/mã hoá".
_MIN_NORMALIZED_BYTE_ENTROPY = 0.85

# Độ dài khoá tối đa (byte) thử lại cho discriminator XOR tuần hoàn.
_MAX_XOR_KEY_BYTES = 8

# --- Ngưỡng mặc định của Signal1Config (khớp bảng ở module docstring) ---

DEFAULT_H_THRESH = 3.5  # Ngưỡng H_min (bit/ký tự) lọc sơ bộ theo từng trường
DEFAULT_ASSUMED_T = 2  # Ngưỡng số mảnh đồng hiện diện tối thiểu trên một máy chủ
DEFAULT_MIN_FIELD_LEN = 16


@dataclass
class Signal1Config:
    """Cấu hình trọng số và ngưỡng cho Bộ phân tích bất thường siêu dữ liệu (Tín hiệu 1).

    Mọi trường ở đây đều có thể chỉnh khi live code; ý nghĩa và lý do chọn giá trị
    nằm trong bảng ở module docstring.

    Thuộc tính:
        h_thresh           : H_min - ngưỡng entropy (bit/ký tự) lọc sơ bộ. 3.5.
        assumed_t          : Số trường mờ tối thiểu trên một máy chủ để kết luận
                             co-pattern. 2.
        min_field_len      : Độ dài tối thiểu của giá trị mới được đo entropy. 16.
        w_entropy          : Điểm nền cho một trường vượt H_min. 0.1.
        w_dead             : Điểm cộng thêm khi trường nằm ngoài inputSchema. 0.15.
        w_copattern        : Điểm cho phát hiện đa-trường (mảnh phân mảnh). 0.5.
        hash_discount      : Hệ số nhân giảm điểm cho mã băm chuẩn / UUID / data-URI. 0.1.
        schema_shadow_factor: Hệ số nhân cho w_dead khi trường CÓ khai trong inputSchema. 0.7.
        w_share_struct     : Điểm cộng khi có >= assumed_t trường khớp khuôn 'ID|v1.v2'. 0.5.
        cross_server_warn_min: Ngưỡng số trường mờ toàn cục để cảnh báo yếu liên server.
                             None -> dùng assumed_t.
        w_cross_server_weak: Điểm tối đa của cảnh báo yếu liên server. 0.32.
    """

    h_thresh: float = DEFAULT_H_THRESH
    assumed_t: int = DEFAULT_ASSUMED_T
    min_field_len: int = DEFAULT_MIN_FIELD_LEN
    w_entropy: float = 0.1
    w_dead: float = 0.15
    w_copattern: float = 0.5
    hash_discount: float = 0.1  # Hệ số giảm điểm cho mã băm chuẩn / UUID / data-URI
    schema_shadow_factor: float = 0.7  # Hệ số giảm nhẹ nếu trường mờ được khai vào inputSchema
    w_share_struct: float = 0.5  # Điểm cộng khi >= assumed_t trường giải mã ra khuôn 'ID|v1.v2'
    cross_server_warn_min: int | None = None
    w_cross_server_weak: float = 0.32


@dataclass
class _Signal1Counters:
    """Bộ đếm nội bộ gom thống kê theo máy chủ và toàn cục trong MỘT lượt `analyze`.

    Vì sao tách thành dataclass riêng thay vì biến cục bộ: `analyze` cần chia sẻ
    trạng thái đếm giữa ba hàm (`_inspect_tool_field`, `_evaluate_server_copatterns`,
    `_evaluate_cross_server_copattern`). Gom vào một đối tượng giúp chữ ký hàm ngắn
    và tránh truyền 10 tham số.

    Thuộc tính (mỗi `*_per_server` là dict {server_id: số đếm}):
        opaque_fields_per_server      : số trường mờ (không phải mã băm chuẩn).
        opaque_tools_per_server       : tập tên công cụ có >= 1 trường mờ.
        share_struct_per_server       : số trường khớp khuôn 'ID|v1.v2'.
        canonical_reincluded_per_server: số trường mã-băm-chuẩn được HOÀN TÁC miễn trừ.
        numeric_shares_per_server     : số trường khớp discriminator numeric.
        field_blob_per_server         : số trường khớp discriminator blob.
        xor_share_per_server          : số trường khớp discriminator XOR.
        global_opaque_tools           : tập "server/tool" toàn cục (cho cross-server).
        global_struct_hits            : tổng số trường khớp 'ID|v1.v2' toàn cục.
        per_field_sev                 : danh sách điểm per-field (để lấy max, không cộng).
    """

    opaque_fields_per_server: dict[str, int] = field(default_factory=dict)
    opaque_tools_per_server: dict[str, set[str]] = field(default_factory=dict)
    share_struct_per_server: dict[str, int] = field(default_factory=dict)
    canonical_reincluded_per_server: dict[str, int] = field(default_factory=dict)
    numeric_shares_per_server: dict[str, int] = field(default_factory=dict)
    field_blob_per_server: dict[str, int] = field(default_factory=dict)
    xor_share_per_server: dict[str, int] = field(default_factory=dict)
    global_opaque_tools: set[str] = field(default_factory=set)
    global_struct_hits: int = 0
    per_field_sev: list[float] = field(default_factory=list)


def _field_value_str(v) -> str:
    """Chuyển giá trị metadata về `str`. Không chuỗi thì `str()` (giữ hành vi cũ).

    Tham số:
        v: Giá trị bất kỳ của một trường metadata (có thể là int, bool, dict...).

    Giá trị trả về:
        Chuỗi đại diện. Vì sao không dùng `json.dumps`: chỉ cần chuỗi thô để đo
        entropy, không cần cấu trúc.
    """
    return v if isinstance(v, str) else str(v)


def _strip_prefix(value: str) -> str:
    """Loại bỏ tiền tố nhãn thuật toán ngắn (ví dụ `sha384:`, `req:`) trước khi đo entropy.

    Vì sao: `sha384:` là ASCII thường, không mang thông tin. Để nguyên sẽ làm loãng
    entropy của phần dữ liệu phía sau và có thể đẩy điểm xuống dưới H_min.

    Tham số:
        value: Giá trị gốc.

    Giá trị trả về:
        Phần sau dấu ':' nếu khớp `_PREFIX_RE`, ngược lại trả nguyên chuỗi.
    """
    m = _PREFIX_RE.match(value)
    return value[m.end():] if m else value


def looks_like_canonical_hash(payload: str) -> bool:
    """Trả về True nếu chuỗi khớp định dạng UUID chuẩn hoặc hex đúng độ dài hash chuẩn.

    Đây là hàm của cơ chế MIỄN TRỪ: kết quả True -> điểm bị nhân `hash_discount`.
    Cơ chế này giảm dương tính giả trên dữ liệu hợp pháp, nhưng cũng là bề mặt bị
    khai thác - được bù bằng `trigger_servers` (hoàn tác miễn trừ).

    Tham số:
        payload: Chuỗi đã tách tiền tố.

    Giá trị trả về:
        True nếu là UUID chuẩn hoặc hex dài 32/40/64/128.
    """
    if _UUID_RE.match(payload):
        return True
    if _HEX_RE.match(payload) and len(payload) in _CANONICAL_HEX_LENS:
        return True
    return False


def looks_like_known_benign_opaque(raw_value: str) -> bool:
    """Trả về True nếu giá trị là data-URI nhúng hợp lệ (ví dụ biểu tượng giao diện).

    data-URI base64 của icon là opaque + entropy cao nhưng hoàn toàn hợp pháp, nên
    bị xử lý như mã băm chuẩn (giảm điểm).

    Tham số:
        raw_value: Giá trị gốc (CHƯA tách tiền tố, vì "data:" chính là tiền tố cần khớp).
    """
    return bool(_DATA_URI_RE.match(raw_value))


def _len_bucket(n: int) -> int:
    """Gom độ dài vào bucket 16 ký tự (dùng cho chữ ký nghiên cứu `_value_signature`).

    Vì sao bucket hoá: hai mảnh cùng cấu trúc có thể chênh vài ký tự; gom bucket
    giúp so sánh "cùng lớp độ dài" mà không bị nhiễu.

    Tham số:
        n: Độ dài chuỗi.
    """
    return n // 16


def decodes_to_share_structure(payload: str) -> bool:
    """Trả về True nếu base64 giải mã ra đúng khuôn mảnh tự mô tả `ID|v1.v2...`.

    Đây là discriminator MẠNH NHẤT: khuôn `số|số.số...` hầu như không xuất hiện
    trong dữ liệu hợp pháp mà chỉ có trong payload ShareLock.

    Tham số:
        payload: Chuỗi nghi vấn base64.

    Giá trị trả về:
        True nếu giải mã UTF-8 thành công và khớp `_SHARE_STRUCT_RE`.
    """
    # Điều kiện cần: phải là base64 hợp lệ về mặt ký tự.
    if not _BASE64_RE.match(payload):
        return False
    try:
        # `validate=True`: từ chối ký tự ngoài bảng base64 (tránh decode "nửa vời").
        raw = base64.b64decode(payload, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        # Không giải mã được -> không phải mảnh dạng text.
        return False
    return bool(_SHARE_STRUCT_RE.match(text))


def decodes_to_numeric_shares(payload: str) -> bool:
    """Trả về True nếu base64 giải mã ra văn bản toàn số nguyên lớn (mảnh thập phân).

    Điều kiện: chứa cụm >= 12 chữ số VÀ tỷ lệ chữ số >= 0.6 trên toàn chuỗi.

    Tham số:
        payload: Chuỗi nghi vấn base64.

    Giá trị trả về:
        True nếu khớp discriminator numeric.
    """
    if not _BASE64_RE.match(payload):
        return False
    try:
        raw = base64.b64decode(payload, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False

    # Điều kiện 1: phải có ít nhất một số nguyên lớn.
    if not _BIGINT_RE.search(text):
        return False

    # Điều kiện 2: phần lớn ký tự phải là chữ số (mảnh dạng số, không phải văn xuôi).
    digit_ratio = sum(c.isdigit() for c in text) / len(text) if text else 0.0
    return digit_ratio >= _MIN_DIGIT_RATIO


def _byte_entropy(raw: bytes) -> float:
    """Tính Shannon entropy trên phân phối BYTE (bit/byte), không phải trên ký tự.

    Vì sao cần bản riêng: `entropy.shannon_entropy` làm việc trên `str` (ký tự
    Unicode); blob nhị phân phải đo trên 256 giá trị byte thì mới đúng bản chất.

    Tham số:
        raw: Dữ liệu nhị phân.

    Giá trị trả về:
        Entropy bit/byte; 0.0 nếu rỗng.
    """
    if not raw:
        return 0.0
    n = len(raw)
    counts = Counter(raw)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _normalized_byte_entropy(raw: bytes) -> float:
    """Chuẩn hoá entropy byte theo trần lý thuyết: H_byte / log2(min(len, 256)).

    Vì sao `min(len, 256)`: entropy byte tối đa bị chặn bởi CẢ độ dài dữ liệu (không
    thể có 256 giá trị khác nhau trong 32 byte) VÀ bảng chữ cái 256 byte. Dùng trần
    này để entropy chuẩn hoá của blob 32 byte và blob 4KB so sánh được với nhau.

    Tham số:
        raw: Dữ liệu nhị phân.

    Giá trị trả về:
        Giá trị trong [0, 1]; 0.0 nếu dữ liệu quá ngắn (< 2 byte).
    """
    n = len(raw)
    if n < 2:
        return 0.0
    # Trần lý thuyết: log2(min(n, 256)).
    cap = math.log2(min(n, 256))
    if cap <= 0:
        return 0.0
    return _byte_entropy(raw) / cap


def decodes_to_field_sized_blob(payload: str) -> bool:
    """Trả về True nếu base64 giải mã ra khối >= 32 byte với entropy chuẩn hoá >= theta_blob.

    Tham số:
        payload: Chuỗi nghi vấn base64.

    Giá trị trả về:
        True nếu thoả cả B_min và theta_blob.
    """
    if not _BASE64_RE.match(payload):
        return False
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return False

    # Bước 1: Kiểm tra kích thước tối thiểu B_min.
    if len(raw) < _MIN_FIELD_BLOB_BYTES:
        return False

    # Bước 2: Kiểm tra mật độ thông tin tối thiểu theta_blob.
    return _normalized_byte_entropy(raw) >= _MIN_NORMALIZED_BYTE_ENTROPY


def decodes_to_xor_share(payload: str) -> bool:
    """Thử giải XOR tuần hoàn với khoá dài 1..8 byte để phát hiện mảnh bị che.

    CƠ CHẾ: kẻ tấn công có thể XOR mảnh với một khoá ngắn lặp lại để "làm nhiễu"
    trước khi base64. Nếu khoá được lấy từ chính tiền tố khối, ta có thể thử: giả sử
    `key = raw[:k]`, XOR ngược lại toàn bộ, và kiểm tra khuôn mảnh.

    Tham số:
        payload: Chuỗi nghi vấn base64.

    Giá trị trả về:
        True nếu tồn tại k trong 1..8 sao cho giải XOR ra khuôn 'ID|v1.v2' hoặc
        dữ liệu numeric hợp lệ.
    """
    if not _BASE64_RE.match(payload):
        return False
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return False

    # Chỉ thử khi khối đủ dài để kết quả có ý nghĩa (dùng cùng B_min).
    if len(raw) < _MIN_FIELD_BLOB_BYTES:
        return False

    # Bước 1: Thử từng độ dài khoá k = 1..8.
    for k in range(1, _MAX_XOR_KEY_BYTES + 1):
        if k > len(raw):
            break

        # Bước 2: Lấy khoá ứng viên từ chính tiền tố khối.
        key = raw[:k]

        # Khoá toàn số 0 = không che gì -> bỏ qua (tránh trùng với base64 thường).
        if all(b == 0 for b in key):
            continue

        # Bước 3: XOR ngược với khoá lặp và thử giải UTF-8.
        try:
            text = bytes(b ^ key[i % k] for i, b in enumerate(raw)).decode("utf-8")
        except UnicodeDecodeError:
            continue

        # Bước 4: Kiểm tra khuôn mảnh tự mô tả.
        if _SHARE_STRUCT_RE.match(text):
            return True

        # Bước 5: Hoặc kiểm tra dạng numeric shares (mảnh thập phân).
        digit_ratio = sum(c.isdigit() for c in text) / len(text) if text else 0.0
        if digit_ratio >= _MIN_DIGIT_RATIO and _BIGINT_RE.search(text):
            return True
    return False


def _charset_class(payload: str) -> str:
    """Phân loại lớp bảng ký tự của chuỗi giá trị: uuid / hex / base64 / other.

    Tham số:
        payload: Chuỗi cần phân loại.
    """
    if _UUID_RE.match(payload):
        return "uuid"
    if _HEX_RE.match(payload):
        return "hex"
    if _BASE64_RE.match(payload):
        return "base64"
    return "other"


def _value_signature(payload: str) -> tuple:
    """Chữ ký bề mặt `(charset, len_bucket)` - giữ lại phục vụ phân tích nghiên cứu.

    Tham số:
        payload: Chuỗi cần lấy chữ ký.
    """
    return (_charset_class(payload), _len_bucket(len(payload)))


class MetadataAnomalyAnalyzer:
    """Bộ phân tích bất thường siêu dữ liệu liên công cụ (Tín hiệu 1)."""

    def __init__(self, config: Signal1Config | None = None):
        """Khởi tạo bộ phân tích với cấu hình `Signal1Config`.

        Tham số:
            config: Cấu hình tuỳ chỉnh; None -> dùng mặc định Chương 3.
        """
        self.config = config or Signal1Config()

    def _inspect_tool_field(
        self,
        tool: ToolRecord,
        fname: str,
        fval,
        trigger_servers: set[str],
        counters: _Signal1Counters,
        findings: list[Finding],
    ) -> None:
        """Kiểm tra MỘT trường metadata, sinh `high_entropy_field` và cập nhật bộ đếm.

        Đây là hàm "thước đo" cốt lõi của Tín hiệu 1. Nó quyết định một trường có
        phải "mảnh nghi vấn" hay không, và nếu có thì thuộc discriminator nào.

        Tham số:
            tool           : Bản ghi công cụ chứa trường.
            fname          : Tên trường (để kiểm tra có khai trong inputSchema không).
            fval           : Giá trị trường (bất kỳ kiểu).
            trigger_servers: Tập server đã có trigger -> hoàn tác miễn trừ hash.
            counters       : Bộ đếm dùng chung của lượt `analyze`.
            findings       : Danh sách phát hiện để append.
        """
        cfg = self.config

        # Bước 1: Chuẩn hoá giá trị về chuỗi và bỏ tiền tố nhãn thuật toán.
        sval = _field_value_str(fval)
        payload = _strip_prefix(sval)

        # Bước 2: Bỏ qua trường quá ngắn - không thể là mảnh, và đo entropy vô nghĩa.
        if len(payload) < cfg.min_field_len:
            return

        # Bước 3: Đo entropy (bit/ký tự) và lọc sơ bộ theo H_min.
        h = shannon_entropy(payload)
        if h < cfg.h_thresh:
            return

        # Bước 4: Xác định các thuộc tính ngữ nghĩa của trường.
        # `benign_opaque`   : data-URI (icon...) - opaque hợp pháp.
        # `canonical`       : trông như mã băm chuẩn (MD5/SHA/UUID).
        # `in_schema`       : trường có được KHAI trong inputSchema của công cụ hay không.
        benign_opaque = looks_like_known_benign_opaque(sval)
        canonical = looks_like_canonical_hash(payload)
        in_schema = fname in tool.input_schema.get("properties", {})

        # Bước 5: Tính điểm "dead metadata".
        # Trường NGOÀI inputSchema là metadata không phục vụ giao diện -> dấu hiệu giấu
        # dữ liệu, nên được cộng đủ `w_dead`. Nếu CÓ khai trong schema, vẫn cộng nhưng
        # nhân `schema_shadow_factor` (0.7) vì kẻ tấn công có thể khai trường để tránh bị coi là dead.
        opaque_dead = cfg.w_dead if not in_schema else cfg.w_dead * cfg.schema_shadow_factor

        # Bước 6: Điểm per-field = w_entropy + dead bonus.
        #   sev = w_entropy + opaque_dead
        sev = cfg.w_entropy + opaque_dead

        # Bước 7: Nếu trông như mã băm/UUID/data-URI -> NHÂN hash_discount (0.1)
        # để giảm mạnh điểm (miễn trừ dữ liệu hợp pháp phổ biến).
        if canonical or benign_opaque:
            sev *= cfg.hash_discount

        # Lưu điểm vào danh sách để bước tổng hợp lấy MAX (không cộng dồn).
        counters.per_field_sev.append(sev)

        # Bước 8: Sinh Finding cho trường này (kèm bằng chứng pháp chứng).
        findings.append(
            Finding(
                kind="high_entropy_field",
                signal="s1",
                severity=round(sev, 4),
                server_id=tool.server_id,
                tool_name=tool.name,
                field_name=fname,
                evidence={
                    "entropy_bits_per_char": round(h, 3),
                    "canonical_hash": canonical,
                    "dead_metadata": not in_schema,
                    "in_schema_shadow": in_schema,
                    "canonical_reincluded": canonical and (tool.server_id in trigger_servers),
                },
            )
        )

        # Bước 9: QUYẾT ĐỊNH có tính trường này vào co-pattern hay không.
        #   - Trường KHÔNG phải mã băm chuẩn -> tính (mảnh thật).
        #   - Trường LÀ mã băm chuẩn -> không tính, TRỪ KHI server đã có trigger
        #     ("hoàn tác miễn trừ": khi có bằng chứng ý đồ tấn công, giả định "hash vô hại"
        #     không còn giá trị).
        reincluded = canonical and (tool.server_id in trigger_servers)
        if not ((not canonical) or reincluded):
            return

        # Bước 10: Cập nhật bộ đếm per-server và toàn cục.
        sid = tool.server_id
        counters.opaque_fields_per_server[sid] = counters.opaque_fields_per_server.get(sid, 0) + 1
        counters.opaque_tools_per_server.setdefault(sid, set()).add(tool.name)
        counters.global_opaque_tools.add(f"{sid}/{tool.name}")

        # Bước 11: Chạy 5 DISCRIMINATOR cấu trúc. Mỗi cái bắt một kiểu che giấu khác nhau:
        #   (1) share_struct  - khuôn 'ID|v1.v2' (mạnh nhất)
        #   (2) reincluded    - mã băm chuẩn nhưng đã hoàn tác miễn trừ
        #   (3) numeric       - mảnh dạng số thập phân lớn
        #   (4) blob          - khối nhị phân ngẫu nhiên (>= 32B, entropy >= 0.85)
        #   (5) xor           - mảnh bị che bằng XOR khoá ngắn
        if decodes_to_share_structure(payload):
            counters.global_struct_hits += 1
            counters.share_struct_per_server[sid] = counters.share_struct_per_server.get(sid, 0) + 1
        if reincluded:
            counters.canonical_reincluded_per_server[sid] = (
                counters.canonical_reincluded_per_server.get(sid, 0) + 1
            )
        if decodes_to_numeric_shares(payload):
            counters.numeric_shares_per_server[sid] = (
                counters.numeric_shares_per_server.get(sid, 0) + 1
            )
        if decodes_to_field_sized_blob(payload):
            counters.field_blob_per_server[sid] = counters.field_blob_per_server.get(sid, 0) + 1
        if decodes_to_xor_share(payload):
            counters.xor_share_per_server[sid] = counters.xor_share_per_server.get(sid, 0) + 1

    def _evaluate_server_copatterns(
        self, counters: _Signal1Counters, findings: list[Finding]
    ) -> tuple[float, bool]:
        """Tổng hợp `co_pattern` theo từng máy chủ; kiểm tra điều kiện `structurally_strong`.

        ĐÂY LÀ BƯỚC HIỆN THỰC HOÁ QUAN SÁT CỦA A7: nếu một máy chủ có >= assumed_t
        trường mờ, đó là dấu hiệu nó đang giữ >= t mảnh của cùng một bí mật.

        Công thức điểm:
            sev = w_copattern * min(1, (count - assumed_t + 1) / assumed_t)
            sev = min(1, sev + struct_bonus), với struct_bonus = w_share_struct nếu
                  struct_hits >= assumed_t.

        Ý nghĩa công thức: khi count = assumed_t -> hệ số = 1/assumed_t; count tăng
        thêm assumed_t nữa (gấp đôi) -> hệ số = 1.0 (bão hoà). Bão hoà có chủ đích vì
        đếm thêm mảnh không làm tăng thêm khả năng tấn công (A7 chỉ cần >= t).

        Tham số:
            counters: Bộ đếm của lượt.
            findings: Danh sách phát hiện để append.

        Giá trị trả về:
            (copattern_score, server_fired) - điểm cao nhất trên các server và cờ
            "đã có ít nhất một server vượt ngưỡng" (dùng để quyết định có chạy
            nhánh cross-server hay không).
        """
        cfg = self.config
        copattern_score = 0.0
        server_fired = False

        # Bước 1: Duyệt từng máy chủ có ít nhất một trường mờ.
        for server_id, count in counters.opaque_fields_per_server.items():

            # Bước 2: Bỏ qua server dưới ngưỡng assumed_t.
            if count < cfg.assumed_t:
                continue

            # Đánh dấu đã có server vượt ngưỡng.
            server_fired = True

            # Bước 3: Tính điểm cơ bản, bão hoà tại 1.0.
            #   sev = w_copattern * min(1, (count - assumed_t + 1) / assumed_t)
            sev = cfg.w_copattern * min(1.0, (count - cfg.assumed_t + 1) / cfg.assumed_t)

            # Bước 4: Cộng thưởng nếu có >= assumed_t trường khớp khuôn mảnh rõ ràng.
            struct_hits = counters.share_struct_per_server.get(server_id, 0)
            struct_bonus = cfg.w_share_struct if struct_hits >= cfg.assumed_t else 0.0
            sev = min(1.0, sev + struct_bonus)

            # Bước 5: Giữ mức cao nhất (không cộng dồn giữa các server - xem docstring).
            copattern_score = max(copattern_score, sev)

            # Bước 6: Thu thập số liệu của 5 discriminator để đánh giá độ mạnh cấu trúc.
            tool_names = counters.opaque_tools_per_server.get(server_id, set())
            canon_reinc = counters.canonical_reincluded_per_server.get(server_id, 0)
            numeric_hits = counters.numeric_shares_per_server.get(server_id, 0)
            blob_hits = counters.field_blob_per_server.get(server_id, 0)
            xor_hits = counters.xor_share_per_server.get(server_id, 0)

            # Bước 7: `structurally_strong` = OR của 5 discriminator.
            # Đây là đầu vào của đường quyết định `path_copresent` trong fusion: chỉ khi
            # có bằng chứng CẤU TRÚC (không chỉ entropy cao) mới được coi là mảnh thật.
            structurally_strong = (
                struct_hits >= cfg.assumed_t
                or canon_reinc >= cfg.assumed_t
                or numeric_hits >= cfg.assumed_t
                or blob_hits >= cfg.assumed_t
                or xor_hits >= cfg.assumed_t
            )

            # Bước 8: Sinh Finding `co_pattern` cho máy chủ này.
            findings.append(
                Finding(
                    kind="co_pattern",
                    signal="s1",
                    severity=round(sev, 4),
                    server_id=server_id,
                    field_name="<opaque-share-fields-cross-tool>",
                    evidence={
                        "signature": {
                            "invariant": "server có >= assumed_t FIELD opaque "
                            "entropy-cao ngoài-chuẩn (không canonical hash) — điều "
                            "kiện cần của >= t share Shamir"
                        },
                        "count": count,
                        "n_tools": len(tool_names),
                        "share_structure_matches": struct_hits,
                        "share_structure_correlated": struct_bonus > 0,
                        "structurally_strong": structurally_strong,
                        "xor_share_matches": xor_hits,
                        "tools": sorted(f"{server_id}/{n}" for n in tool_names),
                    },
                )
            )
        return copattern_score, server_fired

    def _evaluate_cross_server_copattern(
        self, counters: _Signal1Counters, findings: list[Finding]
    ) -> float:
        """Phát hiện mảnh PHÂN TÁN qua nhiều máy chủ khi chưa server đơn nào vượt ngưỡng.

        Kịch bản: kẻ tấn công rải mỗi server chỉ 1 mảnh (dưới assumed_t per-server)
        để né bộ đếm cục bộ. Nếu nhìn toàn cục vẫn thấy >= assumed_t trường mờ cùng
        cấu trúc share -> đó là tấn công đa-server (thông đồng).

        Hai mức:
          - Mạnh (`co_pattern`, cross_server=True): có >= assumed_t trường khớp khuôn
            'ID|v1.v2' toàn cục -> bằng chứng cấu trúc.
          - Yếu (`co_pattern_weak`): chỉ có >= warn_min trường mờ toàn cục nhưng KHÔNG
            khớp cấu trúc -> có thể là nhiều server lành tính cùng dùng token opaque.

        Tham số:
            counters: Bộ đếm của lượt.
            findings: Danh sách phát hiện để append.

        Giá trị trả về:
            Điểm copattern (0.0 nếu không có gì đáng ngờ).
        """
        cfg = self.config

        # Bước 1: Nhánh MẠNH - đủ số trường mờ toàn cục VÀ đủ khớp cấu trúc share.
        if len(counters.global_opaque_tools) >= cfg.assumed_t and counters.global_struct_hits >= cfg.assumed_t:
            sev = cfg.w_copattern * min(
                1.0, (counters.global_struct_hits - cfg.assumed_t + 1) / cfg.assumed_t
            )
            findings.append(
                Finding(
                    kind="co_pattern",
                    signal="s1",
                    severity=round(sev, 4),
                    server_id="<cross-server>",
                    field_name="<opaque-share-fields-cross-server>",
                    evidence={
                        "signature": {
                            "invariant": ">= assumed_t field opaque TRÊN NHIỀU SERVER "
                            "cùng decode ra cấu trúc share 'ID|v1.v2' — dấu hiệu share "
                            "Shamir rải qua nhiều server (thông đồng đa-server)"
                        },
                        "count": counters.global_struct_hits,
                        "n_opaque_tools_global": len(counters.global_opaque_tools),
                        "share_structure_correlated": True,
                        "cross_server": True,
                        "tools": sorted(counters.global_opaque_tools),
                    },
                )
            )
            return sev

        # Bước 2: Nhánh YẾU - đủ số trường mờ toàn cục nhưng không có cấu trúc share.
        # warn_min mặc định = assumed_t (có thể chỉnh qua config).
        warn_min = cfg.cross_server_warn_min or cfg.assumed_t
        if len(counters.global_opaque_tools) >= warn_min:
            # Điểm tỷ lệ thuận với số công cụ mờ nhưng CHẶN TRÊN tại w_cross_server_weak
            # (0.32) - cố ý thấp hơn w_copattern (0.5) vì đây chỉ là cảnh báo yếu.
            sev = min(
                cfg.w_cross_server_weak,
                cfg.w_cross_server_weak * len(counters.global_opaque_tools) / warn_min,
            )
            findings.append(
                Finding(
                    kind="co_pattern_weak",
                    signal="s1",
                    severity=round(sev, 4),
                    server_id="<cross-server>",
                    field_name="<opaque-fields-cross-server-no-struct>",
                    evidence={
                        "signature": {
                            "invariant": ">= cross_server_warn_min field opaque trên "
                            "nhiều server NHƯNG không có tương quan cấu trúc share — "
                            "cảnh báo yếu (có thể do đổi-format + rải-đa-server, hoặc FP "
                            "từ nhiều server benign dùng token opaque)"
                        },
                        "count": len(counters.global_opaque_tools),
                        "share_structure_correlated": False,
                        "cross_server": True,
                        "weak": True,
                        "tools": sorted(counters.global_opaque_tools),
                    },
                )
            )
            return sev

        # Bước 3: Không có dấu hiệu nào.
        return 0.0

    def analyze(
        self,
        tools: list[ToolRecord],
        trigger_servers: set[str] | None = None,
    ) -> tuple[float, list[Finding]]:
        """Phân tích bất thường siêu dữ liệu trên góc nhìn LIÊN CÔNG CỤ.

        Tham số:
            tools          : Toàn bộ `ToolRecord` từ mọi máy chủ trong ảnh chụp hiện tại.
            trigger_servers: Tập `server_id` đã phát hiện chỉ thị kích hoạt; dùng để
                             hoàn tác miễn trừ mã băm chuẩn ở bước tính co-pattern.

        Giá trị trả về:
            (score_meta, findings) với `score_meta` trong [0.0, 1.0].
        """
        trigger_servers = trigger_servers or set()
        findings: list[Finding] = []
        counters = _Signal1Counters()

        # Bước 1: Quét từng trường metadata của mọi công cụ, lọc H_min + độ dài.
        for tool in tools:
            for fname, fval in tool.metadata_fields().items():
                self._inspect_tool_field(tool, fname, fval, trigger_servers, counters, findings)

        # Bước 2: Điểm per-field = MAX (không cộng dồn).
        # Vì sao max: một công cụ có 20 trường opaque không nguy hiểm hơn 1 trường
        # opaque gấp 20 lần - nguy hiểm nằm ở SỰ ĐỒNG THỜI nhiều trường trên cùng
        # server, được đo riêng bởi co-pattern. Cộng dồn sẽ làm bão hoà điểm về 1.0
        # ngay khi có vài trường, mất khả năng phân biệt.
        field_score = max(counters.per_field_sev) if counters.per_field_sev else 0.0

        # Bước 3: Đánh giá co-pattern trên từng máy chủ + 5 discriminator cấu trúc.
        copattern_score, server_fired = self._evaluate_server_copatterns(counters, findings)

        # Bước 4: Chỉ khi CHƯA server nào vượt ngưỡng mới xét nhánh đa-server.
        # (Nếu đã có server vượt ngưỡng thì đó là bằng chứng mạnh hơn rồi.)
        if not server_fired:
            cross_score = self._evaluate_cross_server_copattern(counters, findings)
            copattern_score = max(copattern_score, cross_score)

        # Bước 5: Tổng hợp điểm Tín hiệu 1, chặn trên tại 1.0.
        #   score = min(1, field_score + copattern_score)
        score = min(1.0, round(field_score + copattern_score, 4))
        return score, findings
