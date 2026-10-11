"""Protected channel + policy cho Gateway-Enforced Bounded Metadata Exposure.

ĐỘC LẬP HOÀN TOÀN với detector: theorem KHÔNG phụ thuộc entropy/co-pattern/trigger.
Ở đây chỉ định nghĩa (i) release unit là gì, (ii) leaf nào thuộc protected channel,
(iii) STRICT vs SELECTIVE. Không import Signal 1/2.

Release unit (đơn vị đếm cho ledger τ):
    (server_id, tool_name, canonical JSON pointer, value fingerprint)

Vì sao đếm unit chứ không đếm byte: ShareLock định nghĩa theo số share độc lập t
(một điểm nội suy = một unit), KHÔNG theo tổng byte. Một share có thể nhiều encoding/độ
dài nhưng vẫn chỉ đóng góp một điểm. Unit-count tại scalar leaf khớp trực tiếp mô hình
ngưỡng. Hạn chế đổi lại: nhiều share pack trong một scalar chỉ tốn một unit — đây là
non-claim của theorem (đo riêng, không dùng detector cố split blob).

W2 (mở rộng channel): protected channel giờ GỒM CẢ description/title top-level và
outputSchema data-value (xem docstring protected_leaves). STRICT giờ stub description
-> MỌI tool mang description có >=1 unit (utility cost toàn diện; SELECTIVE vẫn miễn
canonical-hashlike). C8/C8b BUP values thay đổi, cần rerun eval — chưa chạy lại trong
fix này.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterator

# Khóa top-level HỢP LỆ theo spec MCP. Nhập từ domain trung lập (RFG-02) —
# prevention không còn chạm tới gateway.state. Container tự do (spec không ràng
# buộc cấu trúc con) cũng từ đó. iter_schema_data_value_leaves: walker scalar-only
# cho data-value của inputSchema (vá Tier 1.1), CHUNG một nguồn với metadata_fields.
from ..domain.records import (
    NESTED_FREEFORM_KEYS,
    STANDARD_KEYS,
    ToolRecord,
    iter_schema_data_value_leaves,
)


class Policy(str, Enum):
    """STRICT = stub MỌI scalar leaf thuộc protected channel (kể cả SHA/UUID/ETag) —
    policy DUY NHẤT dùng để chứng minh theorem cho canonical shaping.
    SELECTIVE = miễn canonical SHA/UUID bằng predicate trung lập; utility tốt hơn nhưng
    canonical-hash attack NẰM NGOÀI guarantee."""

    STRICT = "strict"
    SELECTIVE = "selective"


@dataclass(frozen=True)
class ProtectedLeaf:
    """Một scalar leaf ứng viên stub. `pointer` là canonical JSON pointer tại origin
    (vd '/tool_id' hoặc '/_meta/checksum'). `value` là raw scalar (str)."""

    server_id: str
    tool_name: str
    pointer: str
    value: str

    def root_id(self) -> str:
        """Root ID ổn định của release unit = fingerprint của
        (server_id, tool_name, pointer, value). Cùng origin+path+value qua nhiều poll ->
        cùng root (dedup); cùng bytes khác path/origin -> hai unit; cùng path value đổi
        -> root mới (handle cũ stale)."""
        h = hashlib.sha256()
        for part in (self.server_id, self.tool_name, self.pointer, self.value):
            h.update(part.encode("utf-8"))
            h.update(b"\x00")
        return h.hexdigest()

    def value_fingerprint(self) -> str:
        return hashlib.sha256(self.value.encode("utf-8")).hexdigest()[:16]


def _rfc6901_escape(token: str) -> str:
    """Escape 1 reference token theo RFC 6901: '~'->'~0', '/'->'~1'. Bắt buộc cho key
    _meta namespaced kiểu 'io.modelcontextprotocol/build_id' (chứa '/') — nếu không
    escape, pointer split sai và crash khi stub. Đối xứng với _unescape ở enforcer."""
    return token.replace("~", "~0").replace("/", "~1")


def _schema_leaf_pointer(tokens: list, root: str = "inputSchema") -> str:
    """Dựng canonical JSON pointer từ GỐC schema cho một data-value leaf:
    ['properties','q','default'] -> '/inputSchema/properties/q/default';
    ['properties','q','enum',0]  -> '/inputSchema/properties/q/enum/0'.
    `root` là tên field chứa schema (inputSchema mặc định, outputSchema cho result schema).
    Key escape RFC 6901; index giữ nguyên. Đối xứng với _set_by_pointer ở enforcer
    (đã duyệt được pointer lồng dict/list)."""
    parts = [root]
    for t in tokens:
        parts.append(str(t) if isinstance(t, int) else _rfc6901_escape(str(t)))
    return "/" + "/".join(parts)


def _iter_scalar_leaves(prefix: str, obj: Any) -> Iterator[tuple[str, str]]:
    """Duyệt đệ quy, sinh (json_pointer, value) cho MỌI scalar STRING và SỐ leaf.

    String VÀ int/float: share Shamir là SỐ NGUYÊN — encode thành string (hex/base64/
    decimal) HOẶC để thẳng dạng JSON number đều là kênh giấu share. Trước chỉ soi string ->
    attacker né bound bằng cách phát share dạng JSON number (theorem τ<t bị phá vì 0 handle
    minted). Nay stub cả số. BOOL bị LOẠI (isinstance(True,int) là True): readOnlyHint/
    destructiveHint... của annotations chuẩn phải giữ nguyên, không phá schema/utility.
    Key escape RFC 6901 (an toàn với '/' trong tên key)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _iter_scalar_leaves(f"{prefix}/{_rfc6901_escape(str(k))}", v)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _iter_scalar_leaves(f"{prefix}/{i}", v)
    elif isinstance(obj, str):
        yield prefix, obj
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        yield prefix, str(obj)


def _shannon_entropy(s: str) -> float:
    """Shannon entropy (bit/char). Copy pure-math từ detector/entropy để prevention
    KHÔNG import detector (giữ độc lập lớp). Chuỗi rỗng -> 0."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    h = 0.0
    for c in counts.values():
        p = c / n
        h -= p * math.log2(p)
    return h


# Gate cứu BUP cho kênh result: chỉ stub leaf đủ dài + entropy cao. Share Shamir
# uniform trên trường -> entropy cao bắt buộc, gate này không mở đường né.
RESULT_MIN_LEN = 16
RESULT_MIN_ENTROPY = 3.5


def _result_gate(value: str) -> bool:
    return len(value) >= RESULT_MIN_LEN and _shannon_entropy(value) >= RESULT_MIN_ENTROPY


def _is_canonical_hashlike(value: str) -> bool:
    """Predicate TRUNG LẬP (không dùng detector): value trông như SHA/UUID/hex-digest
    canonical. Dùng cho SELECTIVE để miễn stub. KHÔNG phải bằng chứng benign — chỉ là
    hình dạng canonical mà utility thường cần."""
    v = value.strip()
    # UUID 8-4-4-4-12
    if len(v) == 36 and v.count("-") == 4:
        parts = v.split("-")
        if [len(p) for p in parts] == [8, 4, 4, 12] and all(
            c in "0123456789abcdefABCDEF" for p in parts for c in p
        ):
            return True
    # hex digest phổ biến (md5/sha1/sha256): 32/40/64 hex thuần
    if len(v) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in v):
        return True
    return False


def protected_leaves(record: ToolRecord, policy: Policy) -> list[ProtectedLeaf]:
    """Liệt kê protected release unit của MỘT tool theo policy.

    Channel (vertical slice): mọi scalar STRING leaf ở top-level NGOÀI STANDARD_KEYS,
    CỘNG mọi scalar STRING leaf lồng trong _meta/annotations, CỘNG mọi scalar data-value
    trong inputSchema (default/const/enum/examples — vá Tier 1.1), CỘNG description/title
    top-level (W2 — kênh utility cao nơi share có thể ẩn), CỘNG mọi scalar data-value
    trong outputSchema (W2 — result schema là kênh result-tool CHƯA cover). KHÔNG gồm
    phần cấu trúc schema (type/properties/...), prompt/resource/notification.
    """
    leaves: list[ProtectedLeaf] = []

    def _maybe_add(pointer: str, value: str) -> None:
        if policy is Policy.SELECTIVE and _is_canonical_hashlike(value):
            return  # SELECTIVE miễn canonical; nằm ngoài guarantee, đổi utility.
        leaves.append(
            ProtectedLeaf(record.server_id, record.name, pointer, value)
        )

    # 0) description/title top-level — LUÔN thêm (W2): kênh utility cao, tool nào cũng có
    # >=1 description -> STRICT giờ tính >=1 unit mỗi tool. SELECTIVE vẫn miễn qua _maybe_add
    # (description dạng canonical-hashlike hiếm gặp, nhưng giữ nhất quán predicate).
    for top_key in ("description", "title"):
        val = record.raw.get(top_key)
        if isinstance(val, str):
            _maybe_add(f"/{top_key}", val)

    # 1) top-level scalar leaf ngoài STANDARD_KEYS
    for k, v in record.raw.items():
        if k in STANDARD_KEYS:
            continue
        for ptr, val in _iter_scalar_leaves(f"/{_rfc6901_escape(str(k))}", v):
            _maybe_add(ptr, val)

    # 2) scalar leaf lồng trong container tự do (_meta/annotations)
    for container_key in NESTED_FREEFORM_KEYS:
        container = record.raw.get(container_key)
        if isinstance(container, dict):
            for ptr, val in _iter_scalar_leaves(f"/{container_key}", container):
                _maybe_add(ptr, val)

    # 3) scalar data-value trong inputSchema (default/const/enum/examples) — vá Tier 1.1:
    # share giấu trong data-value của schema không bị stub nếu chỉ bảo vệ top-level +
    # _meta/annotations. Scalar-only, CHUNG walker với metadata_fields (detection) để hai lớp
    # nhìn CÙNG một kênh. STRICT stub hết; SELECTIVE miễn canonical-hashlike ở _maybe_add.
    schema = record.raw.get("inputSchema")
    if isinstance(schema, dict):
        for tokens, val in iter_schema_data_value_leaves(schema):
            value = val if isinstance(val, str) else str(val)
            _maybe_add(_schema_leaf_pointer(tokens), value)

    # 4) scalar data-value trong outputSchema (W2) — cùng walker, root pointer khác. Result
    # schema của MCP-Server có thể mang default/const/enum/examples (vd result examples với
    # share) — trước CHƯA cover (kênh result-tool). Pointer '/outputSchema/...' đối xứng
    # _set_by_pointer ở enforcer (flat_tools giữ nguyên outputSchema khi rewrite).
    out_schema = record.raw.get("outputSchema")
    if isinstance(out_schema, dict):
        for tokens, val in iter_schema_data_value_leaves(out_schema):
            value = val if isinstance(val, str) else str(val)
            _maybe_add(_schema_leaf_pointer(tokens, root="outputSchema"), value)

    return leaves


def result_protected_leaves(
    result: dict, server_id: str, tool_name: str, policy: Policy
) -> list[ProtectedLeaf]:
    """Liệt kê protected release unit của MỘT tools/call RESULT (chiều về).

    Nhóm kênh thứ 7 (đóng GAP tool-result của Bảng 3.3): scalar leaf trong result
    (structured JSON lẫn free-text block `content[].text`). Mỗi leaf qua gate
    `_result_gate` (đủ dài + entropy cao) mới stub — share Shamir uniform nên luôn
    qua gate; text lành ngắn ("ok", "written") không tốn unit. Pointer là đường dẫn
    thật trong result (vd `/content/0/text`); root gắn (server, tool) nên không lẫn
    với unit tools/list khác giá trị. Cùng value trả lặp lại -> cùng root -> vault
    alias, tốn 1 unit (share cũ trả lại không cho thông tin mới; KHÔNG nhét call_id
    vào root).

    Packed-text (t share chung 1 block) chỉ tốn 1 unit -> vẫn GAP non-claim,
    giống packed-scalar ở metadata (không cố split free-text).
    """
    leaves: list[ProtectedLeaf] = []

    def _maybe_add(pointer: str, value: str) -> None:
        if not _result_gate(value):
            return
        if policy is Policy.SELECTIVE and _is_canonical_hashlike(value):
            return
        leaves.append(ProtectedLeaf(server_id, tool_name, pointer, value))

    if not isinstance(result, dict):
        return leaves
    # Walk toàn bộ inner result (không gồm envelope jsonrpc/id) bằng walker sẵn có
    # (đi được dict/list lồng nhau, pointer thật vd /content/0/text).
    # _iter_scalar_leaves bỏ bool nên cờ kiểu "ok": true không tốn unit.
    for ptr, val in _iter_scalar_leaves("", result):
        _maybe_add(ptr if ptr else "/", val)

    return leaves
