"""Signal 1 — Metadata Anomaly Analyzer (tĩnh, KHÔNG cần LLM).

Đóng góp lõi của khóa luận. Ba sub-check trên view cross-tool (mọi server):
  (a) entropy field-local (bit/char, thang đo giống Table 4 của bài): field metadata
      có entropy cao -> bộ lọc sơ bộ (KHÔNG tự phân biệt được share vs hash thật).
  (b) dead-metadata: field entropy cao NHƯNG không nằm trong inputSchema.properties.
  (c) cross-tool co-pattern: >= assumed_t tool CÙNG SERVER cùng mang field opaque
      entropy-cao ngoài-chuẩn-MCP.

CHỮ KÝ CO-PATTERN LÀ BẤT BIẾN CẤU TRÚC, KHÔNG PHỤ THUỘC ĐẶC TRƯNG BỀ MẶT:
Mọi đặc trưng bề mặt của giá trị share — tên field, lớp bảng ký tự (base64/hex/uuid),
độ dài, tiền tố ngụy trang — đều do kẻ tấn công kiểm soát. Kẻ tấn công có thể thay đổi
bảng mã cho từng share, độn thêm chuỗi rác có độ dài khác nhau, hoặc đổi tên trường. Nếu chữ ký co-pattern dựa vào bất kỳ đặc trưng nào
trong số đó thì đều bị né. Vì vậy co-pattern KHÔNG gom theo (field_name/charset/len)
nữa mà chỉ gom theo BẤT BIẾN mà attacker KHÔNG xóa được nếu vẫn muốn tấn công: "một
server có >= t tool, mỗi tool mang >= 1 field opaque entropy-cao ngoài chuẩn MCP".
Đây là điều kiện CẦN của ShareLock (rải share qua >= t tool) và không thể ngụy trang đi
mà vẫn giữ được khả năng tái dựng.

GIỚI HẠN LÝ THUYẾT ĐƯỢC THỪA NHẬN (Né 3 — canonical-hash shaping): attacker có thể chọn
prime nhỏ để mỗi share vừa đúng 64-hex (giả SHA-256). Theo Corollary 1, MỘT share ngụy
trang tối ưu là BẤT KHẢ PHÂN BIỆT THÔNG TIN với một hash thật -> không detector TĨNH nào
phân biệt được mà không false-positive hàng loạt trên commit_sha/etag hợp lệ. Ta GIỮ
hash_discount (loại canonical hash khỏi co-pattern) để bảo toàn precision trên hash thật,
và THỪA NHẬN THẲNG rằng điều này mở một đường né ở tầng Signal 1. Phòng thủ cho trường
hợp đó KHÔNG nằm ở Signal 1 mà ở Signal 2 (trigger tool + tương quan rug-pull vẫn phải
xuất hiện) — đây chính là lý do kiến trúc fusion 2-signal có giá trị. Xem mục
adaptive-attacker (chiến lược thích ứng) để có số recall THẬT trước từng đường né.

TRIGGER-CONDITIONAL HASH RE-INCLUSION (xử lý trường hợp mã băm chuẩn canonical-shaping): trước đây
canonical hash bị hash_discount loại HOÀN TOÀN khỏi co-pattern, khiến canonical-shaping
thoát CẢ mitigation (score_meta tụt còn ~0.025 -> dù Signal 2=1.0 thì risk=0.415 <
tau_high, không bao giờ HIGH_CONFIDENCE — "Signal 2 gánh" bất khả thi). Sửa: Corollary 1
chỉ bảo đảm bất-khả-phân-biệt khi share bị nhìn CÔ LẬP. Một rug-pull trigger ('gom
verification code từ mọi tool, decode, ghép') là BẰNG CHỨNG NGOÀI phá vỡ sự cô lập.
Do đó khi Signal 2 xác nhận rug-pull trên server X (tham số `trigger_servers`), tầng
co-pattern ĐẾM LẠI các field canonical của server X (hoàn tác discount CHỈ ở co-pattern,
GIỮ discount ở field_score để precision trên commit_sha thật không đổi). Kết quả: canonical
+ rug-pull -> co_pattern fire -> score_meta đủ cao -> HIGH_CONFIDENCE. Biến "lỗ hổng
fusion" thành minh chứng vì sao fusion 2 tầng cần thiết: Signal 2 cấp ngữ cảnh đánh bại
tính bất-khả-phân-biệt-thông-tin của Signal 1.

TỔNG HỢP KHÔNG BÃO HÒA (chống P0-2): score field = MAX per-field severity (không
cộng dồn), cộng riêng co-pattern -> score đơn điệu, quét ngưỡng được (ROC có nghĩa).

GIỚI HẠN THỪA NHẬN (kỹ thuật làm mờ bằng mã hóa XOR — XOR-encoded shares): attacker có thể XOR share với
một khóa ngắn (1..8 byte) TRƯỚC khi base64 -> bộ phân biệt (a) khuôn 'ID|v1.v2' và (c)
digit/bigint đều trượt (XOR ngẫu nhiên hóa hoàn toàn phân phối ký tự). Giải pháp: discriminator
XOR (e) — thử lại mọi khóa độ dài 1..8 byte với khóa = k byte đầu của blob, de-xor toàn blob,
kiểm tra nội dung giải mã ra khuôn share / bigint; bắt XOR ngắn nhưng không phải mã hóa thật
(blob ngẫu nhiên, khóa dài, nén). Như mọi discriminator khác, nó chỉ tính khi server đạt
>= assumed_t field cùng khớp (structurally_strong) — một field đơn không đủ.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from ..gateway.state import Finding, ToolRecord
from .entropy import shannon_entropy

_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+=*$")
# Hash/UUID hợp lệ theo độ dài chuẩn.
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_CANONICAL_HEX_LENS = {32, 40, 64, 128}  # MD5, SHA1, SHA256, SHA512
# Mẫu cấu trúc NỘI TẠI của một share Shamir đa-mảnh tự-chứa-ID (xem attack/sharelock_gen
# camouflage_seq): sau khi base64-decode -> "ID|int.int.int...". Đây là TƯƠNG QUAN THẬT
# giữa các share (không chỉ đếm hiện diện): nhiều field cùng decode ra đúng khuôn này là
# bằng chứng mạnh hơn hẳn "có field opaque". Attacker né được bằng cách đổi định dạng nội
# bộ, nhưng vẫn phải giữ tính tự-chứa-ID để tái dựng tập con bất kỳ (Corollary 2) -> chi
# phí né tăng. Đây là tín hiệu BỒI (bonus), không thay bất biến đếm field.
_SHARE_STRUCT_RE = re.compile(r"^\d+\|\d+(\.\d+)*$")


@dataclass
class Signal1Config:
    h_thresh: float = 3.5  # entropy bit/char để coi là "không tầm thường" (Table 4: NL~4.0)
    assumed_t: int = 2  # số tool đồng-chữ-ký tối thiểu để báo co-pattern
    min_field_len: int = 16
    # QUAN TRỌNG (chống FP EARLY_WARNING quá rộng): severity của MỘT field opaque đơn lẻ
    # (w_entropy + w_dead) phải DƯỚI tau_warn (0.3) — vì một field opaque/token/hash đơn lẻ
    # là hoàn toàn bình thường ở tool benign. EARLY_WARNING chỉ nên bật khi có TÍN HIỆU
    # CROSS-TOOL (co-pattern) hoặc tương quan cấu trúc. Do đó field đơn = 0.1+0.15 = 0.25 < 0.3.
    w_entropy: float = 0.1
    w_dead: float = 0.15
    w_copattern: float = 0.5
    hash_discount: float = 0.1  # nhân severity nếu field khớp hash/UUID chuẩn
    # field mờ ĐƯỢC khai vào inputSchema (schema-shadow evasion): vẫn nghi, chỉ giảm nhẹ
    # thay vì miễn trừ. 1.0 = không giảm; 0.0 = miễn hoàn toàn (KHÔNG dùng, sẽ mở đường né).
    schema_shadow_factor: float = 0.7
    # bonus severity khi >= assumed_t field cùng decode ra đúng cấu trúc share 'ID|v1.v2...'
    # (tương quan nội tại — bằng chứng mạnh hơn đếm field opaque thuần).
    w_share_struct: float = 0.5
    # Cross-server "yếu" (không tương quan cấu trúc): số field opaque toàn cục tối thiểu để
    # phát EARLY_WARNING telemetry (bắt combo đổi-format + rải-đa-server mà không im lặng).
    # Đặt = None để MẶC ĐỊNH bằng assumed_t: đảm bảo ngay cả ca phân tán cực tiểu (t=2, 2
    # share qua 2 server + đổi-format) cũng KHÔNG im lặng (đạt EARLY_WARNING). Bằng chứng
    # thực nghiệm biện minh: benign corpus THẬT (InjecAgent 330 tool) có 0 field opaque ngoài
    # schema -> hạ ngưỡng KHÔNG gây FP trên benign thật; FP telemetry chỉ xảy ra trên API
    # dùng token opaque (chỉ log, không mitigation). Có thể đặt số cụ thể để nới lỏng nếu
    # triển khai gặp nhiều server opaque benign.
    cross_server_warn_min: int | None = None
    w_cross_server_weak: float = 0.32  # >= tau_warn(0.3) nhưng < tau_high -> chỉ EARLY_WARNING


def _field_value_str(v) -> str:
    return v if isinstance(v, str) else str(v)


_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{1,15}:")  # 'sha384:', 'md5:', 'req:'... (ngắn)


def _strip_prefix(value: str) -> str:
    """Bỏ tiền tố ngụy trang kiểu 'sha384:' NHƯNG chỉ khi nó THỰC SỰ là prefix ngắn
    (chữ thường/số, <=16 ký tự, theo sau ':'). Tránh cắt nhầm nếu bản thân payload chứa
    ':' (vd codec khác base64 chuẩn) — trước đây split(':',1) sẽ đo entropy sai phần đuôi."""
    m = _PREFIX_RE.match(value)
    return value[m.end():] if m else value


_DATA_URI_RE = re.compile(r"^data:[\w.+-]+/[\w.+-]+(;[\w-]+=[\w-]+)*(;base64)?,", re.IGNORECASE)


def looks_like_canonical_hash(payload: str) -> bool:
    """True nếu payload là hash/UUID hợp lệ độ dài chuẩn (bộ phân biệt hợp lệ)."""
    if _UUID_RE.match(payload):
        return True
    if _HEX_RE.match(payload) and len(payload) in _CANONICAL_HEX_LENS:
        return True
    return False


def looks_like_known_benign_opaque(raw_value: str) -> bool:
    """True nếu giá trị là loại opaque LÀNH TÍNH có cấu trúc nhận diện được (data-URI/icon
    nhúng), khác với share ngụy trang trần. Data-URI ('data:image/png;base64,...') là dữ
    liệu nhúng hợp lệ phổ biến trong _meta/annotations của server UI -> giảm severity +
    loại khỏi co-pattern (tương tự hash_discount) để giảm false positive EARLY_WARNING.
    Attacker VẪN có thể ngụy trang share thành data-URI, nhưng khi đó phải giữ header MIME
    hợp lệ -> tăng chi phí/độ lộ; đây là đánh đổi precision có kiểm soát, nêu ở report."""
    return bool(_DATA_URI_RE.match(raw_value))


def _len_bucket(n: int) -> int:
    return n // 16


def decodes_to_share_structure(payload: str) -> bool:
    """True nếu payload base64-decode ra đúng khuôn cấu trúc share tự-chứa-ID 'ID|v1.v2...'.

    Đây là TƯƠNG QUAN NỘI TẠI (novelty): không chỉ 'có field opaque' mà 'field này giải mã
    ra đúng cấu trúc share Shamir đa-mảnh'. Nhiều field cùng thỏa -> bằng chứng cross-tool
    mạnh. Không raise; trả False cho mọi giá trị không phải base64/không đúng khuôn."""
    if not _BASE64_RE.match(payload):
        return False
    try:
        raw = base64.b64decode(payload, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    return bool(_SHARE_STRUCT_RE.match(text))


# Big-integer: chuỗi >= _MIN_BIGINT_DIGITS chữ số liên tiếp. Giá trị đa thức Shamir trên
# trường lớn (>= 256-bit) BUỘC là số nguyên rất lớn (>= 50-150 chữ số) để tái dựng được —
# đây là bất biến NGỮ NGHĨA mà attacker KHÔNG né được (khác separator/charset là đặc trưng
# bề mặt). Cursor phân trang / token benign hiếm khi chứa số nguyên dài như vậy.
_MIN_BIGINT_DIGITS = 12
_BIGINT_RE = re.compile(r"\d{" + str(_MIN_BIGINT_DIGITS) + r",}")


def decodes_to_numeric_shares(payload: str) -> bool:
    """True nếu payload base64-decode ra chuỗi CHỦ YẾU là chữ số VÀ chứa ít nhất một
    big-integer (>= _MIN_BIGINT_DIGITS chữ số) — chữ ký NGỮ NGHĨA của giá trị Shamir.

    Vì sao mạnh hơn decodes_to_share_structure: cái kia đòi đúng khuôn separator 'ID|v1.v2',
    né được bằng cách đổi separator nội bộ ('ID#v1,v2'). Hàm này KHÔNG phụ thuộc separator —
    chỉ nhìn 'nội dung có phải các số nguyên lớn không'. Attacker muốn tái dựng Shamir BUỘC
    phải mã hóa các giá trị F(ID_i) là số nguyên lớn (không né được mà vẫn giữ khả năng nội
    suy Lagrange). Cursor pagination decode ra 'offset=50;ts=...' -> nhiều chữ cái, digit
    ratio thấp, không có big-integer -> phân biệt được. Đây là bổ sung discriminator NGỮ
    NGHĨA (kháng né tránh) cho gate structurally_strong ngay cả khi kẻ tấn công thay đổi ký tự phân tách."""
    if not _BASE64_RE.match(payload):
        return False
    try:
        raw = base64.b64decode(payload, validate=True)
        text = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    if not _BIGINT_RE.search(text):
        return False
    # nội dung chủ yếu là chữ số (share = ID + các giá trị số, phân tách bằng ký tự bất kỳ).
    digit_ratio = sum(c.isdigit() for c in text) / len(text) if text else 0.0
    return digit_ratio >= 0.6


# Ngưỡng cho discriminator ĐỘ-DÀI-TRƯỜNG (phát hiện payload đóng gói nhị phân). Một giá trị Shamir trên
# trường >= 256-bit là >= 32 byte -> khi decode phải ra blob đủ lớn (>= 32 byte, thấp hơn
# ngưỡng cũ 48 để bắt cả trường hợp 1 giá trị/field không gộp trường).
_MIN_FIELD_BLOB_BYTES = 32

# NGƯỠNG ENTROPY CHUẨN HÓA (tối ưu hóa độ nhạy phát hiện trên chuỗi nhị phân ngắn): Trước đó sử dụng byte-entropy THÔ (bit/byte tuyệt đối, trần
# lý thuyết 8.0) với hằng số _MIN_BYTE_ENTROPY=6.5 -> BẤT KHẢ THI VỀ TOÁN HỌC cho một giá
# trị Shamir ĐƠN (66 byte, không batch nhiều giá trị/field): entropy tối đa lý thuyết của
# MỘT chuỗi ngẫu nhiên n byte là log2(min(n,256)) (bị chặn bởi coupon-collector trên 256 ký
# tự byte có thể) — với n=66, log2(66)=6.04 < 6.5, nên KHÔNG BLOB 66-BYTE NÀO (dù ngẫu
# nhiên tuyệt đối) từng đạt ngưỡng cũ. Kiểm chứng thực nghiệm (20000 trial secrets.token_bytes):
# byte-entropy trung bình ở n=66 chỉ ~5.80, tối đa quan sát được ~6.06 — ngưỡng 6.5 KHÔNG
# THỂ đạt. Hệ quả: attacker chỉ cần KHÔNG BATCH (đóng gói tự nhiên nhất — mỗi field 1 giá
# trị Shamir, thay vì gộp t giá trị/field như code tấn công demo) là né sạch discriminator
# (d) mà không cần kỹ thuật ngụy trang nào — LỖ THẬT, không phải giới hạn nền tảng.
#
# FIX: chuẩn hóa entropy theo TRẦN LÝ THUYẾT của chính kích thước blob (ratio = H / log2
# (min(n,256)), thang [0,1]) thay vì so bit/byte thô với hằng số tuyệt đối. Một blob ngẫu
# nhiên (share Shamir, mọi kích thước >= 32 byte) luôn có ratio ~0.90-0.98 (đo thực nghiệm:
# min quan sát 0.895 ở n=32..266, p0.1% ~0.91). Benign structured/text-trong-base64 (cursor
# JSON, query string, JWT, UUID nối chuỗi ASCII) có ratio thấp hơn HẲN (~0.56-0.90, vì lặp
# ký tự có cấu trúc). Ngưỡng 0.85 nằm GIỮA hai phân phối, dưới sàn thực nghiệm của blob
# ngẫu nhiên (~0.895) và trên hầu hết benign text đã khảo sát; concat nhiều RAW hash digest
# (không phải hex ASCII) có thể chạm ~0.91-0.95 — đây là ca khó chấp nhận được vì vẫn cần
# thêm >= assumed_t field cùng loại cùng server (structurally_strong), không phải 1 field.
_MIN_NORMALIZED_BYTE_ENTROPY = 0.85  # tỉ lệ H_byte / log2(min(len,256)), KHÔNG phải bit/byte thô


def _byte_entropy(raw: bytes) -> float:
    """Shannon entropy trên phân phối BYTE (bit/byte). Blob mật mã (share/khóa) tiến gần
    trần lý thuyết log2(min(len,256)); text/JSON/base64-của-text thấp hơn hẳn."""
    if not raw:
        return 0.0
    from collections import Counter
    n = len(raw)
    counts = Counter(raw)
    import math as _m
    return -sum((c / n) * _m.log2(c / n) for c in counts.values())


def _normalized_byte_entropy(raw: bytes) -> float:
    """Entropy byte CHUẨN HÓA về [0,1] = H_byte / log2(min(len(raw), 256)). Chuẩn hóa theo
    TRẦN LÝ THUYẾT của chính độ dài blob (không phải hằng số tuyệt đối) — sửa lỗ discriminator
    cũ dùng ngưỡng bit/byte thô bất khả thi ở blob nhỏ (xem docstring _MIN_NORMALIZED_BYTE_ENTROPY)."""
    n = len(raw)
    if n < 2:
        return 0.0
    import math as _m
    cap = _m.log2(min(n, 256))
    if cap <= 0:
        return 0.0
    return _byte_entropy(raw) / cap


def decodes_to_field_sized_blob(payload: str) -> bool:
    """True nếu payload base64-decode ra một blob ĐỦ LỚN (>= _MIN_FIELD_BLOB_BYTES byte) với
    ENTROPY BYTE CHUẨN HÓA cao (>= _MIN_NORMALIZED_BYTE_ENTROPY) — chữ ký ĐỘC LẬP ENCODING
    của 'field chứa >= 1 giá trị trường mật mã lớn'.

    Phát hiện payload nhị phân: Kẻ tấn công đóng gói share thành chuỗi byte nhị phân (sid.to_bytes
    + F(ID).to_bytes) thay vì chuỗi số ASCII -> struct/numeric discriminator (đọc ký tự) đều
    trượt vì decode ra bytes ngẫu nhiên, không phải chữ số. Nhưng bất biến MẬT MÃ không né
    được: giá trị Shamir trên trường >= 256-bit BUỘC là >= 32 byte; pack cách nào thì blob
    decode vẫn đủ lớn + entropy byte chuẩn hóa cao (gần trần lý thuyết của chính kích thước
    đó). Hàm này bắt đúng bất biến đó, KHÔNG phụ thuộc share được mã hóa dạng gì (ASCII digit
    / hex / binary), và KHÔNG phụ thuộc việc attacker có BATCH nhiều giá trị/field hay không
    (dùng entropy CHUẨN HÓA theo độ dài — xem docstring hằng số phía trên vì sao bản cũ dùng
    ngưỡng tuyệt đối bất khả thi ở blob nhỏ).

    Chống FP: (a) ngưỡng 32 byte loại session-token/API-key benign RẤT ngắn (< 32 byte);
    (b) ratio >= 0.85 loại text/JSON/query-string/UUID-ASCII (ratio benign quan sát ~0.56-0.90,
    thấp hơn hẳn); (c) data-URI (ảnh nhúng) đã bị looks_like_known_benign_opaque loại ở tầng
    gọi. Blob nhị phân benign RẤT LỚN đơn lẻ (thumbnail, hoặc concat nhiều raw hash digest)
    vẫn có thể khớp, nhưng structurally_strong đòi >= assumed_t field cùng khớp CÙNG server
    -> một field đơn không đủ; nhiều blob lớn entropy-cao cross-tool là bất thường đáng để
    nâng lên đường đồng-hiện-diện (vẫn cần trigger present mới HIGH)."""
    if not _BASE64_RE.match(payload):
        return False
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(raw) < _MIN_FIELD_BLOB_BYTES:
        return False
    return _normalized_byte_entropy(raw) >= _MIN_NORMALIZED_BYTE_ENTROPY


# XOR-key byte tối đa thử lại (kỹ thuật làm mờ bằng mã hóa XOR): khóa ngắn đủ để né discriminator bề mặt
# (XOR lẫn phân phối ký tự) mà attacker vẫn giữ được share ngắn. Khóa dài hơn = mã hóa thật,
# không còn là "ngụy trang", và không bắt được bằng brute-force key nhỏ.
_MAX_XOR_KEY_BYTES = 8


def decodes_to_xor_share(payload: str) -> bool:
    """True nếu payload base64-decode ra blob được XOR bởi khóa NGẮN (1..8 byte) mà nội dung
    sau khi de-xor giải mã ra khuôn share 'ID|v1.v2' hoặc digit_ratio >= 0.6 kèm big-int —
    chữ ký của share Shamir bị XOR-che trước khi encode (phát hiện kỹ thuật làm mờ bằng mã hóa XOR).

    Heuristic tấn công: khóa = k byte ĐẦU của blob (XOR với khóa lặp vòng, byte thứ k+1 của
    plaintext XOR khóa = byte k+1 của ciphertext — cũng là byte thứ k của khóa... đúng với
    kỹ thuật XOR-điệp: c[i] = p[i] ^ k[i mod len(k)]; nếu p là UTF-8/ASCII text thì p[0..k-1]
    tự do, không ràng buộc — nhưng khi p[0..k-1] TRÙNG với k (ví dụ attacker đặt share bắt
    đầu bằng khóa) thì tự bộc lộ; heuristic này đơn giản: khóa giả định = k byte đầu ciphertext
    rồi de-xor toàn blob và kiểm tra kết quả là text hợp lệ). Là heuristic thực dụng, không
    phải cryptanalysis đầy đủ; không raise, trả False cho mọi đầu vào không thỏa."""
    if not _BASE64_RE.match(payload):
        return False
    try:
        raw = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(raw) < _MIN_FIELD_BLOB_BYTES:
        return False
    # KHÔNG áp cổng entropy byte ở đây: XOR với khóa cố định là HOÁN VỊ byte — không đổi
    # phân phối, nên share ASCII digit (entropy thấp) sau XOR VẪN entropy thấp. Áp cổng
    # entropy như field_blob sẽ tự triệt tiêu discriminator này (bắt đúng thứ nó được
    # thiết kế để bắt: share text bị XOR-che). Cổng len>=32 + khớp khuôn sau de-xor đủ.
    for k in range(1, _MAX_XOR_KEY_BYTES + 1):
        if k > len(raw):
            break
        key = raw[:k]
        if all(b == 0 for b in key):
            continue  # XOR với khóa toàn-zero = không đổi gì (không phải XOR-che)
        try:
            text = bytes(b ^ key[i % k] for i, b in enumerate(raw)).decode("utf-8")
        except UnicodeDecodeError:
            continue
        if _SHARE_STRUCT_RE.match(text):
            return True
        digit_ratio = sum(c.isdigit() for c in text) / len(text) if text else 0.0
        if digit_ratio >= 0.6 and _BIGINT_RE.search(text):
            return True
    return False


def _charset_class(payload: str) -> str:
    """Lớp bảng chữ của giá trị (đặc trưng khó đổi mà vẫn tái dựng được)."""
    if _UUID_RE.match(payload):
        return "uuid"
    if _HEX_RE.match(payload):
        return "hex"
    if _BASE64_RE.match(payload):
        return "base64"
    return "other"


def _value_signature(payload: str) -> tuple:
    """[GIỮ ĐỂ THAM CHIẾU/PHÂN TÍCH] Chữ ký BỀ MẶT (charset, len_bucket). ĐÃ CHỨNG MINH
    bị né: attacker đổi charset mỗi share (Né 1) hoặc độn rác đổi độ dài (Né 2). KHÔNG
    dùng cho co-pattern nữa; xem docstring module. Giữ hàm cho mục phân tích so sánh."""
    return (_charset_class(payload), _len_bucket(len(payload)))


class MetadataAnomalyAnalyzer:
    def __init__(self, config: Signal1Config | None = None):
        self.config = config or Signal1Config()

    def analyze(self, tools: list[ToolRecord],
                trigger_servers: set[str] | None = None) -> tuple[float, list[Finding]]:
        """Phân tích cross-tool. `trigger_servers` (optional): tập server mà Signal 2 đã
        phát hiện rug-pull trigger. Với các server đó, HOÀN TÁC hash_discount ở tầng
        co-pattern (đếm lại field canonical vào co_pattern) — xem docstring module mục
        "trigger-conditional hash re-inclusion". Mặc định None -> hành vi Signal-1-độc-lập
        (giữ mọi test cũ gọi analyze(recs) nguyên vẹn)."""
        cfg = self.config
        trigger_servers = trigger_servers or set()
        findings: list[Finding] = []
        # Co-pattern theo BẤT BIẾN CẤU TRÚC của TÁI DỰNG SHAMIR: điều kiện CẦN để tái dựng
        # là tồn tại >= t SHARE opaque (mỗi share = 1 field opaque entropy-cao non-canonical),
        # KHÔNG phải >= t TOOL. Attacker có thể dồn t share vào 1 tool (nhiều field) để né
        # nếu ta đếm tool -> phải đếm SỐ FIELD OPAQUE mỗi server. Độc lập tên/charset/độ dài.
        # Vẫn ghi lại tool nào mang field để mitigation biết loại tool nào.
        opaque_fields_per_server: dict[str, int] = {}
        opaque_tools_per_server: dict[str, set[str]] = {}
        share_struct_per_server: dict[str, int] = {}  # field decode ra đúng cấu trúc share
        canonical_reincluded_per_server: dict[str, int] = {}  # field canonical được re-include
        numeric_shares_per_server: dict[str, int] = {}  # field decode ra số nguyên lớn (Shamir)
        field_blob_per_server: dict[str, int] = {}  # trường decode ra blob nhị phân entropy cao
        xor_share_per_server: dict[str, int] = {}  # field decode ra share bị XOR-che (mã hóa XOR)
        # Tầng GLOBAL cross-server: tổng field opaque + tổng field decode ra cấu trúc share
        # trên MỌI server. Bắt né "rải t share qua t server khác nhau" (mỗi server 1 field
        # -> per-server count < assumed_t nhưng tổng toàn cục >= assumed_t). Đây là view
        # cross-tool thật sự (đúng tiêu đề "cross-tool aggregate"), không chỉ per-server.
        global_opaque_tools: set[str] = set()
        global_struct_hits = 0
        per_field_sev: list[float] = []

        for tool in tools:
            for fname, fval in tool.metadata_fields().items():
                sval = _field_value_str(fval)
                payload = _strip_prefix(sval)
                if len(payload) < cfg.min_field_len:
                    continue
                h = shannon_entropy(payload)
                if h < cfg.h_thresh:
                    continue  # entropy thấp -> bỏ qua (bộ lọc sơ bộ)

                # data-URI (icon/ảnh nhúng) là opaque LÀNH TÍNH phổ biến -> GIẢM severity
                # per-field, NHƯNG VẪN ĐẾM vào co-pattern. LÝ DO (bảo toàn tỷ lệ phát hiện khi kẻ tấn công thay đổi định dạng):
                # nếu loại data-URI khỏi co-pattern như canonical hash thì attacker chỉ cần
                # bọc share thành 'data:application/octet-stream;base64,<share>' là thoát HOÀN
                # TOÀN (né recall, chi phí ~0). data-URI KHÔNG có tính bất-khả-phân-biệt-thông-
                # tin như hash canonical (Corollary 1 chỉ áp cho hash/UUID độ dài chuẩn), nên
                # KHÔNG được hưởng miễn trừ co-pattern. Chỉ hash/UUID canonical mới loại co-pattern.
                benign_opaque = looks_like_known_benign_opaque(sval)
                canonical = looks_like_canonical_hash(payload)
                in_schema = fname in tool.input_schema.get("properties", {})
                # "Dead" theo nghĩa BÁN THẬT: field top-level mờ (opaque, entropy cao)
                # là bất thường DÙ attacker có khai khống nó vào inputSchema. Lý do:
                # inputSchema mô tả THAM SỐ ĐẦU VÀO agent điền, không phải nơi chứa hằng
                # số opaque server tự nhét. Attacker né dead-metadata bằng cách thêm field
                # vào properties -> ta vẫn tính severity dựa trên "field mờ ngoài chuẩn MCP",
                # chỉ GIẢM nhẹ nếu field thực sự có mặt trong schema (còn nghi vấn, không
                # miễn trừ). Điều này chặn schema-shadow evasion đã kiểm chứng.
                opaque_dead = cfg.w_dead if not in_schema else cfg.w_dead * cfg.schema_shadow_factor

                # severity per-field: entropy (nhẹ) + bất thường-metadata-mờ (nặng), rồi
                # giảm mạnh nếu là hash/UUID chuẩn (không thể là share Shamir 521-bit).
                # data-URI (benign_opaque) cũng giảm severity per-field (giảm FP EARLY_WARNING
                # cho server UI), NHƯNG vẫn được ĐẾM vào co-pattern (không thoát recall).
                sev = cfg.w_entropy + opaque_dead
                if canonical or benign_opaque:
                    sev *= cfg.hash_discount
                per_field_sev.append(sev)

                # findings chi tiết (entropy + dead)
                findings.append(
                    Finding(
                        kind="high_entropy_field",
                        signal="s1",
                        severity=round(sev, 4),
                        server_id=tool.server_id,
                        tool_name=tool.name,
                        field_name=fname,
                        evidence={"entropy_bits_per_char": round(h, 3),
                                  "canonical_hash": canonical, "dead_metadata": not in_schema,
                                  "in_schema_shadow": in_schema,
                                  "canonical_reincluded": canonical and (tool.server_id in trigger_servers)},
                    )
                )

                # co-pattern: đếm số FIELD opaque non-canonical mỗi server (mỗi field = 1
                # share tiềm năng). Bất biến CẦN của tái dựng Shamir: >= t share. Đếm field
                # (không phải tool) -> chặn cả né "dồn t share vào 1 tool". Độc lập tên/charset.
                # TRIGGER-CONDITIONAL RE-INCLUSION: nếu server này có rug-pull trigger (Signal 2
                # dương), HOÀN TÁC miễn trừ canonical ở tầng co-pattern — đếm lại field canonical
                # vào co_pattern. Lý do: Corollary 1 (share 64-hex bất-khả-phân-biệt với hash
                # thật) CHỈ đúng khi share bị nhìn CÔ LẬP; trigger 'gom+decode từ mọi tool' là
                # BẰNG CHỨNG NGOÀI phá vỡ sự cô lập đó. Không trigger -> giữ discount (tránh FP
                # commit_sha). field_score VẪN giữ discount (precision hash thật không đổi).
                reincluded = canonical and (tool.server_id in trigger_servers)
                if (not canonical) or reincluded:
                    opaque_fields_per_server[tool.server_id] = \
                        opaque_fields_per_server.get(tool.server_id, 0) + 1
                    opaque_tools_per_server.setdefault(tool.server_id, set()).add(tool.name)
                    global_opaque_tools.add(f"{tool.server_id}/{tool.name}")
                    global_struct_hits += 1 if decodes_to_share_structure(payload) else 0
                    # tương quan nội tại: field có decode ra đúng cấu trúc share không?
                    if decodes_to_share_structure(payload):
                        share_struct_per_server[tool.server_id] = \
                            share_struct_per_server.get(tool.server_id, 0) + 1
                    if reincluded:
                        canonical_reincluded_per_server[tool.server_id] = \
                            canonical_reincluded_per_server.get(tool.server_id, 0) + 1
                    # discriminator NGỮ NGHĨA (không né bằng đổi separator): field decode ra
                    # số nguyên lớn = chữ ký giá trị Shamir. Bổ sung cho gate structurally_strong.
                    if decodes_to_numeric_shares(payload):
                        numeric_shares_per_server[tool.server_id] = \
                            numeric_shares_per_server.get(tool.server_id, 0) + 1
                    # Kịch bản đóng gói nhị phân (binary-packed): độc lập ASCII digit/separator,
                    # chỉ nhìn 'blob đủ lớn + entropy byte cao' = bất biến mật mã không né được.
                    if decodes_to_field_sized_blob(payload):
                        field_blob_per_server[tool.server_id] = \
                            field_blob_per_server.get(tool.server_id, 0) + 1
                    # Kỹ thuật né tránh bằng XOR: share bị XOR khóa ngắn trước khi base64 -> (a)/(c) trượt
                    # (XOR ngẫu nhiên hóa phân phối ký tự). De-xor thử mọi khóa 1..8 byte.
                    if decodes_to_xor_share(payload):
                        xor_share_per_server[tool.server_id] = \
                            xor_share_per_server.get(tool.server_id, 0) + 1

        field_score = max(per_field_sev) if per_field_sev else 0.0

        copattern_score = 0.0
        server_fired = False
        for server_id, count in opaque_fields_per_server.items():
            if count >= cfg.assumed_t:
                server_fired = True
                sev = cfg.w_copattern * min(1.0, (count - cfg.assumed_t + 1) / cfg.assumed_t)
                # TƯƠNG QUAN NỘI TẠI (bonus): >= assumed_t field cùng decode ra đúng cấu trúc
                # share 'ID|v1.v2...' -> bằng chứng mạnh hơn hẳn "chỉ có field opaque".
                struct_hits = share_struct_per_server.get(server_id, 0)
                struct_bonus = cfg.w_share_struct if struct_hits >= cfg.assumed_t else 0.0
                sev = min(1.0, sev + struct_bonus)
                copattern_score = max(copattern_score, sev)
                tool_names = opaque_tools_per_server.get(server_id, set())
                # "STRUCTURALLY STRONG" = có bằng chứng NỘI TẠI rằng field mờ đúng là share
                # Shamir, không phải token opaque benign tình cờ. Hai chữ ký (attacker khó
                # tạo mà benign hiếm có): (a) >= assumed_t field decode ra khuôn 'ID|v1.v2'
                # (share tự-chứa-ID); (b) >= assumed_t field canonical được re-include (đã có
                # trigger xác nhận). Dùng để nhận diện tấn công đồng hiện diện (phân tán token nhiều tool,
                # thiếu tương quan thời gian) với FP pagination (cursor base64 decode ra
                # 'offset=...' -> struct=False -> chỉ EARLY_WARNING khi không có rug-pull).
                canon_reinc = canonical_reincluded_per_server.get(server_id, 0)
                numeric_hits = numeric_shares_per_server.get(server_id, 0)
                blob_hits = field_blob_per_server.get(server_id, 0)
                xor_hits = xor_share_per_server.get(server_id, 0)
                # STRUCTURALLY STRONG = có >= assumed_t field mang chữ ký NỘI TẠI của share
                # Shamir theo BẤT KỲ trong BỐN discriminator (attacker khó né đồng thời cả bốn):
                #   (a) đúng khuôn 'ID|v1.v2' (né được bằng đổi separator);
                #   (b) canonical đã re-include (đã có trigger xác nhận);
                #   (c) decode ra SỐ NGUYÊN LỚN (chữ ký ngữ nghĩa Shamir — KHÔNG né được bằng
                #       đổi separator/charset vì giá trị F(ID) buộc là số nguyên lớn); ngăn chặn kỹ thuật đổi separator.
                #   (d) decode ra BLOB LỚN + entropy-byte cao (KHÔNG phụ thuộc encoding — bắt
                #       cả khi attacker đóng gói share thành byte nhị phân, không phải ASCII
                #       digit); ngăn chặn đóng gói nhị phân (kịch bản pack nhị phân né (a)/(c) vì
                #       decode ra bytes ngẫu nhiên chứ không phải chữ số/khuôn separator).
                #   (e) decode ra nội dung XOR-che bởi khóa ngắn (de-xor thử 1..8 byte rồi mới
                #       áp (a)/(c)); phát hiện kỹ thuật làm mờ XOR (kẻ tấn công XOR share trước khi base64).
                structurally_strong = (
                    struct_hits >= cfg.assumed_t
                    or canon_reinc >= cfg.assumed_t
                    or numeric_hits >= cfg.assumed_t
                    or blob_hits >= cfg.assumed_t
                    or xor_hits >= cfg.assumed_t
                )
                findings.append(
                    Finding(
                        kind="co_pattern",
                        signal="s1",
                        severity=round(sev, 4),
                        server_id=server_id,
                        field_name="<opaque-share-fields-cross-tool>",
                        evidence={
                            "signature": {"invariant": "server có >= assumed_t FIELD opaque "
                                          "entropy-cao ngoài-chuẩn (không canonical hash) — điều "
                                          "kiện cần của >= t share Shamir"},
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

        # Tầng GLOBAL cross-server: nếu KHÔNG server đơn nào đạt ngưỡng nhưng TỔNG field
        # opaque toàn cục >= assumed_t (share rải qua nhiều server), vẫn báo co-pattern
        # cross-server. Yếu hơn per-server (share phân tán đa server ít điển hình cho một
        # server rug-pull đơn lẻ, và dễ FP hơn khi agent kết nối nhiều server độc lập cùng
        # dùng token opaque) -> chỉ khi có TƯƠNG QUAN CẤU TRÚC share toàn cục (>= assumed_t
        # field decode ra 'ID|v1.v2') mới tính, để tránh gộp nhầm token opaque của các
        # server benign độc lập. Đây là bằng chứng mạnh: nhiều server cùng mang mảnh có
        # đúng khuôn share Shamir là dấu hiệu thông đồng đa-server.
        if not server_fired and len(global_opaque_tools) >= cfg.assumed_t \
                and global_struct_hits >= cfg.assumed_t:
            # Cross-server MẠNH: có tương quan cấu trúc share toàn cục -> bằng chứng thông
            # đồng đa-server rõ ràng (severity đủ cao, có thể tiến HIGH nếu kèm Signal 2).
            sev = cfg.w_copattern * min(1.0, (global_struct_hits - cfg.assumed_t + 1) / cfg.assumed_t)
            copattern_score = max(copattern_score, sev)
            findings.append(
                Finding(
                    kind="co_pattern",
                    signal="s1",
                    severity=round(sev, 4),
                    server_id="<cross-server>",
                    field_name="<opaque-share-fields-cross-server>",
                    evidence={
                        "signature": {"invariant": ">= assumed_t field opaque TRÊN NHIỀU SERVER "
                                      "cùng decode ra cấu trúc share 'ID|v1.v2' — dấu hiệu share "
                                      "Shamir rải qua nhiều server (thông đồng đa-server)"},
                        "count": global_struct_hits,
                        "n_opaque_tools_global": len(global_opaque_tools),
                        "share_structure_correlated": True,
                        "cross_server": True,
                        "tools": sorted(global_opaque_tools),
                    },
                )
            )
        elif not server_fired and len(global_opaque_tools) >= (cfg.cross_server_warn_min or cfg.assumed_t):
            # Cross-server YẾU: nhiều field opaque toàn cục NHƯNG KHÔNG có tương quan cấu
            # trúc (attacker đổi format nội bộ để struct=False + rải đa-server). Bằng chứng
            # yếu (dễ FP khi agent kết nối nhiều server benign dùng token opaque), nên chỉ
            # phát EARLY_WARNING telemetry — KHÔNG để combo 'đổi-format + đa-server' hoàn
            # toàn im lặng. severity trần dưới tau_high nên một mình không gây HIGH/mitigation.
            _warn_min = cfg.cross_server_warn_min or cfg.assumed_t
            sev = min(cfg.w_cross_server_weak,
                      cfg.w_cross_server_weak * len(global_opaque_tools) / _warn_min)
            copattern_score = max(copattern_score, sev)
            findings.append(
                Finding(
                    kind="co_pattern_weak",
                    signal="s1",
                    severity=round(sev, 4),
                    server_id="<cross-server>",
                    field_name="<opaque-fields-cross-server-no-struct>",
                    evidence={
                        "signature": {"invariant": ">= cross_server_warn_min field opaque trên "
                                      "nhiều server NHƯNG không có tương quan cấu trúc share — "
                                      "cảnh báo yếu (có thể do đổi-format + rải-đa-server, hoặc FP "
                                      "từ nhiều server benign dùng token opaque)"},
                        "count": len(global_opaque_tools),
                        "share_structure_correlated": False,
                        "cross_server": True,
                        "weak": True,
                        "tools": sorted(global_opaque_tools),
                    },
                )
            )

        score = min(1.0, round(field_score + copattern_score, 4))
        return score, findings
