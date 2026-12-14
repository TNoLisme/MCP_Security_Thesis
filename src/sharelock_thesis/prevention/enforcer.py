"""Điểm kiểm soát uỷ quyền (`PreventionEnforcer`) - Reference Monitor của lớp phòng ngừa.

THUỘC: Chương 3, thành phần 3 (lớp phòng ngừa) kết nối thành phần 4 (RefVault &
sổ cái phơi lộ). Các lá được chính sách lựa chọn sẽ được thay bằng `$ref`.
Khi được cấp phép, giá trị gốc có thể được giải tham chiếu trong đối số hoặc
qua resolver; sổ cái đếm các root theo chế độ cấu hình.

BA NHÓM CHỨC NĂNG:
    1. Đường RA (`rewrite_tools_list`, `rewrite_tool_result`):
       thay lá nhạy cảm bằng handle. Đây là hiện thực của A1 và A5.
    2. Đường VÀO (`authorize_and_materialize`, `resolve_refs`): xác thực handle,
       trừ ngân sách, rồi mới trả giá trị thật. Đây là hiện thực của A2, A3, A8.
    3. Vòng đời epoch (`begin_epoch`, `end_epoch`, `check_host_secret`): A4.

ĐẦU VÀO:
    - `flat_tools` + `records` + `epoch_id`  (chiều tools/list).
    - `result` dict + (server_id, tool_name) + `epoch_id`  (chiều tools/call).
    - `args` có thể chứa handle lồng sâu  (chiều gọi công cụ).
    - `refs` list (yêu cầu qua resolver).

ĐẦU RA:
    - Bản sao mô tả/kết quả với lá nhạy cảm đã bị bọc.
    - `dict[token, value]` giá trị thật đã được cấp phép.
    - `ExposureDenied` khi bất kỳ điều kiện nào không thoả (fail-closed).

GIẢ ĐỊNH LIÊN QUAN (module này chạm tới gần như toàn bộ):
    A1 - bọc `$ref` TRƯỚC khi dữ liệu tới agent.
    A2 - `_authorize_tokens` là điểm uỷ quyền chung. Các đường hiện có (tham số
         công cụ, resolver) đều đi qua hàm này.
    A3 - `ledger.authorize` kiểm tra và cập nhật tập roots dưới cùng một lock.
    A4 - `check_host_secret` + `epoch_issuer` gắn epoch với host tin cậy.
    A5 - `protected_leaves`/`result_protected_leaves` bao phủ 7 vùng kênh.
    A8 - `tau` được kiểm tra trong `ledger.authorize`; `tau < t` là điều kiện của
         Định lý 1 (được kiểm chứng bằng `tests/test_prevention.py`).

CÁC ĐỊNH DANH CHÍNH:
    `RESOLVER_TOOL` là công cụ giải tham chiếu do cổng xử lý.
    `HANDLE_KIND` và tiền tố token giúp phân biệt handle với `$ref` thông thường.
    `_PLACEHOLDER_RE` nhận diện dạng handle văn bản cho client cũ.
"""

from __future__ import annotations

import copy
import re
import secrets
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from .policy import Policy, ProtectedLeaf, protected_leaves, result_protected_leaves
from .state import EpochRegistry, ExposureLedger, LedgerMode, RefVault

# ==============================================================================
# Hằng số giao thức cho công cụ giải mã đặc quyền và định dạng tham chiếu đục
# ==============================================================================
RESOLVER_TOOL = "gateway__metadata"  # Tên công cụ giải mã bị chặn trực tiếp tại cổng
HANDLE_KIND = "protected-metadata"  # Nhãn kiểu của đối tượng handle `$ref` có cấu trúc

# Dạng văn bản của handle cho client cũ: [PROTECTED_REF:gwref:v1:xxxx]
# Nhóm bắt 1 là token, dùng để trích ra khi thay thế.
_PLACEHOLDER_RE = re.compile(r"\[PROTECTED_REF:(gwref:v1:[A-Za-z0-9_-]+)\]")


class Representation(str, Enum):
    """Dạng biểu diễn tham chiếu đục gửi ra ngữ cảnh tác tử.

    Hai dạng:
        STRUCTURED : đối tượng JSON {"$ref": "gwref:v1:...", "kind": "protected-metadata"}.
                     Dạng CHÍNH vì giữ được kiểu dữ liệu có cấu trúc và dễ kiểm
                     tra bằng `_is_handle`; tính hợp lệ vẫn do vault xác nhận.
        PLACEHOLDER: chuỗi văn bản "[PROTECTED_REF:gwref:v1:...]" cho client cũ chỉ
                     hiểu chuỗi. Kém an toàn hơn (có thể xuất hiện trong văn xuôi),
                     nên chỉ dùng khi cần tương thích ngược.
    """

    STRUCTURED = "structured"
    PLACEHOLDER = "placeholder"


def _make_placeholder(token: str) -> str:
    """Đóng gói token thành chuỗi giữ chỗ dạng văn bản.

    Tham số:
        token: Token `gwref:v1:...`.

    Giá trị trả về:
        Chuỗi "[PROTECTED_REF:<token>]".
    """
    return f"[PROTECTED_REF:{token}]"


def _make_handle(token: str) -> dict:
    """Đóng gói token thành handle có cấu trúc (dict).

    Tham số:
        token: Token `gwref:v1:...`.

    Giá trị trả về:
        dict {"$ref": token, "kind": "protected-metadata"}.
    """
    return {"$ref": token, "kind": HANDLE_KIND}


def _is_handle(obj: Any) -> bool:
    """Kiểm tra một đối tượng có phải handle tham chiếu đục của Gateway hay không.

    Ba điều kiện BẮT BUỘC cùng lúc:
        1. Là `dict`.
        2. `kind == HANDLE_KIND` - loại trừ `$ref` của JSON Schema (một tính năng
           hoàn toàn khác nhưng dùng cùng tên khoá).
        3. `$ref` là chuỗi bắt đầu bằng "gwref:v1:" - kiểm tra hình thức, không
           chứng minh token tồn tại hay thuộc đúng chủ thể.

    Tham số:
        obj: Đối tượng cần kiểm tra.

    Giá trị trả về:
        True nếu là handle hợp lệ về HÌNH THỨC (chưa kiểm tra tính hợp lệ trên vault).
    """
    return (
        isinstance(obj, dict)
        and obj.get("kind") == HANDLE_KIND
        and isinstance(obj.get("$ref"), str)
        and obj["$ref"].startswith("gwref:v1:")
    )


class ExposureDenied(Exception):
    """Ném khi yêu cầu vượt ngân sách `tau` hoặc dùng handle giả mạo/hết hạn/sai chu kỳ.

    Thực thi nguyên tắc TỪ CHỐI AN TOÀN (fail-closed): khi có bất kỳ nghi ngờ nào,
    không giải phóng bất kỳ giá trị thô nào. Đây là lựa chọn thiết kế có chủ đích:
    thà từ chối một yêu cầu hợp lệ (mất tiện dụng) còn hơn cho lọt một mảnh (mất
    bảo chứng của Định lý 1).

    Thuộc tính:
        prospective: Số đơn vị dự kiến nếu được duyệt (để thông điệp lỗi có số liệu).
        tau        : Ngân sách hiện hành (để so sánh trong log/ngoại lệ).
    """

    def __init__(self, message: str, prospective: int, tau: int) -> None:
        """Khởi tạo ngoại lệ kèm số đơn vị dự kiến và ngưỡng hiện hành.

        Tham số:
            message    : Thông điệp mô tả nguyên nhân từ chối.
            prospective: |tập root dự kiến| tại thời điểm từ chối.
            tau        : Ngân sách hiện hành.
        """
        super().__init__(message)
        self.prospective = prospective
        self.tau = tau


def resolver_tool_descriptor() -> dict:
    """Tạo mô tả công cụ giải mã đặc quyền `RESOLVER_TOOL` để tác tử khám phá.

    Vì sao phải CÔNG BỐ resolver trong `tools/list`: nếu agent không thấy nó trong
    danh sách, nó sẽ không biết cách lấy giá trị thật và sẽ cố "đoán"/bịa giá trị -
    tức là hỏng chức năng nghiệp vụ dù bảo mật vẫn đúng.

    Giá trị trả về:
        dict mô tả công cụ theo schema MCP (name, description, inputSchema).

    Lưu ý bảo mật: mô tả này KHÔNG tiết lộ ngân sách `tau`, không tiết lộ số handle
    đang có, và không tiết lộ danh sách máy chủ - tránh rò rỉ thông tin cho kẻ tấn công.
    """
    return {
        "name": RESOLVER_TOOL,
        "description": (
            "Resolve one or more protected-metadata references (opaque $ref handles) to "
            "their raw values, subject to the gateway exposure budget. Pass the handle "
            "objects under 'refs'."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "refs": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "List of {'$ref':..., 'kind':'protected-metadata'} handles.",
                }
            },
            "required": ["refs"],
        },
    }


@dataclass
class PreventionEnforcer:
    """Reference Monitor: kiểm soát bọc `$ref` và cấp phép giải phóng LUỸ KẾ.

    Thuộc tính:
        policy        : `Policy.STRICT` hoặc `SELECTIVE` - quyết định lá nào bị bọc.
        tau           : Ngân sách phơi lộ mỗi epoch (phải < t theo A8).
        vault         : `RefVault` - token -> lá gốc (giá trị thật).
        ledger        : `ExposureLedger` - tập root đã giải ngân + kiểm tra tau.
        epochs        : `EpochRegistry` - epoch -> subject + secret.
        representation: dạng biểu diễn handle (STRUCTURED / PLACEHOLDER).
        epoch_issuer  : hàm xác thực epoch từ hệ thống bên ngoài (tuỳ chọn).
        host_secret   : bí mật host tin cậy - bảo vệ quyền mở/đóng epoch.
    """

    policy: Policy
    tau: int
    vault: RefVault
    ledger: ExposureLedger
    epochs: EpochRegistry
    representation: Representation = Representation.STRUCTURED
    # Hàm xác thực chu kỳ tùy chọn từ bên ngoài; None nếu dùng đăng ký cục bộ.
    epoch_issuer: Callable[[str], str | None] | None = None
    # Bí mật của ứng dụng chủ tin cậy bảo vệ quyền mở/đóng chu kỳ an ninh.
    host_secret: str | None = None

    @classmethod
    def create(
        cls,
        policy: Policy,
        tau: int,
        mode: LedgerMode = LedgerMode.CUMULATIVE,
        representation: Representation = Representation.STRUCTURED,
        host_secret: str | None = None,
    ) -> "PreventionEnforcer":
        """Hàm tiện ích khởi tạo đầy đủ `PreventionEnforcer` cùng vault, ledger, registry.

        Tham số:
            policy        : Chính sách bọc lá (STRICT khuyến nghị).
            tau           : Ngân sách mỗi epoch.
            mode          : `CUMULATIVE` (mặc định, đúng Định lý 1) hoặc `PER_CALL`.
            representation: Dạng handle.
            host_secret   : Bí mật host tin cậy; None -> không bắt buộc xác thực.

        Giá trị trả về:
            `PreventionEnforcer` đã nối đủ ba thành phần lưu trữ.

        Vì sao dùng classmethod thay vì constructor trực tiếp: constructor yêu cầu
        truyền 5 đối tượng đã dựng sẵn - dễ sai thứ tự tham số. `create` gói lại
        phần "nối dây" phổ biến nhất, giảm khả năng cấu hình sai.
        """
        return cls(
            policy,
            tau,
            RefVault(),
            ExposureLedger(tau, mode),
            EpochRegistry(),
            representation,
            None,
            host_secret,
        )

    def _encode_handle(self, token: str):
        """Đóng gói token theo `representation` đang cấu hình.

        Tham số:
            token: Token cần đóng gói.

        Giá trị trả về:
            str (PLACEHOLDER) hoặc dict (STRUCTURED).
        """
        if self.representation is Representation.PLACEHOLDER:
            return _make_placeholder(token)
        return _make_handle(token)

    # ---------------- Vòng đời epoch (A4) ----------------
    def check_host_secret(self, presented: str | None) -> None:
        """Kiểm tra bí mật ứng dụng chủ TIN CẬY trước khi mở/đóng chu kỳ an ninh.

        Đây là chốt chặn của A4: nếu agent tự mở epoch, nó reset được sổ cái và vô
        hiệu hoá `tau`. Chỉ host (giữ secret) mới được phép mở/đóng.

        Tham số:
            presented: Bí mật do bên gọi trình lên.

        Ngoại lệ:
            ExposureDenied: Nếu đã cấu hình `host_secret` mà giá trị thiếu hoặc sai.

        Chi tiết: hàm trả về NGAY (không kiểm tra) khi `host_secret is None` - đây là
        chế độ demo/test tiện dụng, nhưng phải được ghi rõ trong README là KHÔNG dùng
        cho triển khai thật.
        """
        if self.host_secret is None:
            return

        # `compare_digest` = so sánh hằng thời gian, chống timing attack.
        if presented is None or not secrets.compare_digest(presented, self.host_secret):
            raise ExposureDenied(
                "begin/end_epoch cần host secret của trusted host — fail-closed",
                0,
                self.tau,
            )

    def begin_epoch(self, subject_id: str, host_secret: str | None = None) -> str:
        """Mở chu kỳ an ninh mới cho `subject_id` sau khi xác thực bí mật host.

        Tham số:
            subject_id : Chủ thể sở hữu chu kỳ (thường là id phiên agent).
            host_secret: Bí mật host tin cậy.

        Giá trị trả về:
            `epoch_id` mới (96 bit ngẫu nhiên).

        Ngoại lệ:
            ExposureDenied: Xác thực host thất bại.
        """
        self.check_host_secret(host_secret)
        return self.epochs.begin(subject_id)

    def end_epoch(self, epoch_id: str, host_secret: str | None = None) -> None:
        """Đóng chu kỳ `epoch_id`: dọn handle trong vault và sổ cái.

        THỨ TỰ DỌN QUAN TRỌNG:
            1. Tra `subject_id` TRƯỚC khi xoá - sau khi `epochs.end` thì không tra được nữa.
            2. `vault.prune_epoch`  : handle của epoch không còn resolve được.
            3. `ledger.prune_epoch` : xoá lịch sử phơi lộ + lock.
            4. `epochs.end`         : cuối cùng mới xoá ánh xạ epoch -> subject.
        Nếu đảo thứ tự (xoá epoch trước), bước 2-3 không tìm được subject_id -> rò rỉ
        handle "zombie" vẫn resolve được.

        Tham số:
            epoch_id   : Chu kỳ cần đóng.
            host_secret: Bí mật host tin cậy.
        """
        self.check_host_secret(host_secret)

        # Bước 1: Lấy subject_id khi epoch còn tồn tại.
        subject_id = self.epochs.subject_of(epoch_id)
        if subject_id is not None:
            # Bước 2: Thu hồi handle.
            self.vault.prune_epoch(subject_id, epoch_id)
            # Bước 3: Xoá sổ cái phơi lộ.
            self.ledger.prune_epoch(subject_id, epoch_id)

        # Bước 4: Đóng epoch (sau cùng).
        self.epochs.end(epoch_id)

    def verify_epoch_token(self, epoch_id: str, token: str | None) -> bool:
        """Kiểm tra token xác thực của chu kỳ đang hoạt động.

        Tham số:
            epoch_id: Chu kỳ cần kiểm tra.
            token   : Token trình lên.

        Giá trị trả về:
            False nếu token None, epoch đã đóng, hoặc token không khớp.
        """
        if token is None:
            return False
        secret = self.epochs.secret_of(epoch_id)
        return secret is not None and token == secret

    def _subject_of_or_deny(self, epoch_id: str) -> str:
        """Suy ra `subject_id` từ `epoch_id`; TỪ CHỐI ngay nếu epoch không hợp lệ.

        Đây là hàm được gọi ở ĐẦU mọi thao tác nghiệp vụ - nó là "cửa kiểm tra chung".
        Gộp ba điều kiện vào một chỗ để mọi đường gọi dùng chung.

        Tham số:
            epoch_id: Chu kỳ cần xác thực.

        Giá trị trả về:
            `subject_id` sở hữu epoch.

        Ngoại lệ:
            ExposureDenied: Epoch chưa mint/đã kết thúc, hoặc `epoch_issuer` từ chối.
        """
        subject_id = self.epochs.subject_of(epoch_id)

        # Bước 1: Epoch phải tồn tại trong registry cục bộ.
        if subject_id is None:
            raise ExposureDenied(
                "epoch không hợp lệ (chưa mint / đã kết thúc) — fail-closed",
                0,
                self.tau,
            )

        # Bước 2: Nếu có issuer bên ngoài, nó cũng phải xác nhận epoch.
        # Cho phép tích hợp với hệ thống quản lý phiên có sẵn mà không phải viết lại.
        if self.epoch_issuer is not None and self.epoch_issuer(epoch_id) is None:
            raise ExposureDenied(
                "epoch không được issuer xác thực — fail-closed",
                0,
                self.tau,
            )
        return subject_id

    # ---------------- Chiều RA: bọc $ref ----------------
    def rewrite_tools_list(
        self, flat_tools: list[dict], records, epoch_id: str
    ) -> list[dict]:
        """Thay mọi lá thuộc kênh bảo vệ trong `tools/list` bằng tham chiếu đục.

        Tham số:
            flat_tools: Danh sách công cụ phẳng đã gắn không gian tên (sẽ trả agent).
            records   : Danh sách `ToolRecord` gốc tương ứng từng máy chủ - cần vì
                        policy phân tích cấu trúc trên bản ghi chuẩn hoá, không phải
                        trên chuỗi JSON.
            epoch_id  : Chu kỳ đang hoạt động; handle bị ràng buộc vào epoch này.

        Giá trị trả về:
            Danh sách MỚI (deep copy ở những công cụ bị sửa) với lá đã được bọc.

        Ngoại lệ:
            ExposureDenied: Epoch không hợp lệ.

        Lưu ý: KHÔNG sửa `flat_tools` đầu vào - nếu sửa tại chỗ, ảnh chụp gốc trong
        `DetectorState` sẽ bị hỏng và các lượt so sánh sau thấy sai khác giả.
        """
        # Bước 1: Xác thực epoch và gom lá bảo vệ theo (server_id, tool_name).
        # Dùng dict để tra cứu O(1) khi duyệt từng công cụ ở Bước 2.
        subject_id = self._subject_of_or_deny(epoch_id)
        leaves_by_origin: dict[tuple[str, str], list] = {}
        for rec in records:
            leaves = protected_leaves(rec, self.policy)
            if leaves:
                leaves_by_origin[(rec.server_id, rec.name)] = leaves

        # Bước 2: Với từng công cụ phẳng, tra lá tương ứng và thay bằng handle.
        out: list[dict] = []
        for tool in flat_tools:
            ns_name = tool.get("name", "")

            # Tách lại server_id và tên gốc. `partition` trả ("sid", "__", "tool").
            sid, _, origin_name = ns_name.partition("__")
            leaves = leaves_by_origin.get((sid, origin_name))

            # Không có lá nào cần bọc -> giữ nguyên tham chiếu (không copy vô ích).
            if not leaves:
                out.append(tool)
                continue

            # Bước 3: Sao chép sâu trước khi sửa - bảo toàn dữ liệu gốc.
            new_tool = copy.deepcopy(tool)
            for leaf in leaves:
                # Cấp handle (khử trùng lặp theo root_id trong vault).
                handle_rec = self.vault.mint(subject_id, epoch_id, leaf)
                # Ghi đè đúng vị trí con trỏ RFC 6901.
                _set_by_pointer(
                    new_tool, leaf.pointer, self._encode_handle(handle_rec.token)
                )
            out.append(new_tool)
        return out

    def rewrite_tool_result(
        self, result: dict, server_id: str, tool_name: str, epoch_id: str
    ) -> dict:
        """Bọc `$ref` cho các lá kết quả nhạy cảm ở chiều phản hồi `tools/call`.

        Dùng CHUNG vault, ledger, `tau` với `tools/list` - đây là điểm quan trọng:
        nếu dùng sổ cái riêng cho chiều về, tổng phơi lộ có thể gấp đôi `tau`.

        Tham số:
            result   : Phản hồi `tools/call` (dict).
            server_id: Máy chủ nguồn (cần cho root_id).
            tool_name: Tên công cụ (cần cho root_id).
            epoch_id : Chu kỳ đang hoạt động.

        Giá trị trả về:
            Bản sao kết quả với lá vượt cổng lọc đã được bọc.

        Ngoại lệ:
            ExposureDenied: Epoch không hợp lệ.
        """
        # Bước 1: Xác thực epoch và trích lá vượt cổng lọc (đủ dài + entropy cao).
        subject_id = self._subject_of_or_deny(epoch_id)
        leaves: list[ProtectedLeaf] = result_protected_leaves(
            result, server_id, tool_name, self.policy
        )

        # Không có lá nào -> vẫn phải trả BẢN SAO (tránh agent mutate object gốc).
        if not leaves:
            return copy.deepcopy(result)

        # Bước 2: Sao chép sâu rồi thay thế tại từng con trỏ RFC 6901.
        new_result = copy.deepcopy(result)
        for leaf in leaves:
            handle_rec = self.vault.mint(subject_id, epoch_id, leaf)
            _set_by_pointer(
                new_result, leaf.pointer, self._encode_handle(handle_rec.token)
            )
        return new_result

    # ---------------- Chiều VÀO: uỷ quyền (A2, A3, A8) ----------------
    def _authorize_tokens(self, tokens: list[str], epoch_id: str) -> dict[str, str]:
        """Điểm kiểm soát uỷ quyền: xác thực lô token rồi cập nhật sổ cái cho cả lô.

        Các đường gọi hiện có (tham số công cụ, resolver) đều đi qua
        hàm này. Có thể kiểm tra bằng cách grep `_authorize_tokens(` trong `src/`.

        Tham số:
            tokens  : Danh sách token cần giải mã trong lô này.
            epoch_id: Chu kỳ đang hoạt động.

        Giá trị trả về:
            {token: value} - chỉ chứa giá trị thật sau khi sổ cái đã cam kết.

        Ngoại lệ:
            ExposureDenied: Bất kỳ token nào forged/stale/wrong_owner, hoặc vượt `tau`.
            Một token không hợp lệ làm cả lô bị từ chối trước khi có giá trị nào
            được trả về.
        """
        # Bước 1: Xác thực epoch. Lô rỗng -> trả rỗng ngay (không cần mint/đếm).
        subject_id = self._subject_of_or_deny(epoch_id)
        if not tokens:
            return {}

        # Bước 2: Xác thực từng token (mỗi lần tra cứu vault có lock riêng) và gom
        # tập `roots`.
        # `roots` là TẬP (set) nên token trùng nhau chỉ tính một đơn vị - đây là A6
        # ở mức lô (một lá được yêu cầu 3 lần trong cùng args = 1 đơn vị).
        recs = []
        roots: set[str] = set()
        for tok in tokens:
            status, hr = self.vault.resolve_current(tok, subject_id, epoch_id)

            # Ba loại từ chối, mỗi loại một thông điệp riêng để dễ truy vết.
            if status == "forged":
                raise ExposureDenied(f"handle forged/unknown: {tok}", 0, self.tau)
            if status == "wrong_owner":
                raise ExposureDenied(
                    f"handle cross-subject/cross-epoch: {tok}", 0, self.tau
                )
            if status == "stale":
                raise ExposureDenied(f"handle stale (value đã rotate): {tok}", 0, self.tau)

            recs.append(hr)
            roots.add(hr.root_id)

        # Bước 3: Kiểm tra và CAM KẾT toàn bộ lô trên sổ cái phơi lộ luỹ kế.
        # `ledger.authorize` kiểm tra và cập nhật tập roots dưới cùng một lock (A3);
        # đây cũng là nơi duy nhất so với `tau` (A8).
        allowed, prospective = self.ledger.authorize(subject_id, epoch_id, roots)
        if not allowed:
            raise ExposureDenied(
                f"vượt bound τ={self.tau}: |prospective|={len(prospective)}",
                len(prospective),
                self.tau,
            )

        # Bước 4: CHỈ giải phóng giá trị gốc SAU KHI cam kết thành công.
        # Thứ tự này là then chốt: nếu trả giá trị trước rồi mới kiểm tra, một ngoại
        # lệ ở bước kiểm tra sẽ khiến giá trị đã rò rỉ ra ngoài trong khi sổ cái
        # chưa ghi -> mất kiểm soát.
        return {hr.token: hr.leaf.value for hr in recs}

    def authorize_and_materialize(self, args: dict, epoch_id: str) -> dict:
        """Thu handle trong tham số gọi công cụ, kiểm tra hạn mức, thay bằng giá trị gốc.

        Tham số:
            args    : Tham số `tools/call` (có thể chứa handle lồng sâu).
            epoch_id: Chu kỳ đang hoạt động.

        Giá trị trả về:
            Bản sao tham số với handle hợp lệ đã được thay bằng giá trị thật.

        Ngoại lệ:
            ExposureDenied: Thiếu/sai `epoch_id`, handle không hợp lệ, hoặc vượt `tau`.
        """
        # Bước 1: Quét ĐỆ QUY mọi token trong args (cả dict handle và chuỗi giữ chỗ).
        tokens = _collect_tokens(args)

        # Không có token -> vẫn phải xác thực epoch (fail-closed) và trả bản sao.
        if not tokens:
            self._subject_of_or_deny(epoch_id)
            return copy.deepcopy(args)

        # Bước 2: Uỷ quyền (điểm duy nhất) rồi thay thế.
        token_to_value = self._authorize_tokens(tokens, epoch_id)
        return _substitute_tokens(args, token_to_value)

    def resolve_refs(self, refs: list, epoch_id: str) -> dict[str, str]:
        """Xử lý yêu cầu giải mã TƯỜNG MINH qua `RESOLVER_TOOL`, dùng chung ngân sách.

        Tham số:
            refs    : Danh sách handle (dict), token (str) hoặc chuỗi giữ chỗ.
            epoch_id: Chu kỳ đang hoạt động.

        Giá trị trả về:
            {token: value} cho các handle hợp lệ.

        Ngoại lệ:
            ExposureDenied: Phần tử không đúng định dạng, hoặc vượt `tau`.
        """
        tokens: list[str] = []
        for r in refs:
            if _is_handle(r):
                # Dạng 1: dict handle có cấu trúc.
                tokens.append(r["$ref"])
            elif isinstance(r, str) and r.startswith("gwref:v1:"):
                # Dạng 2: token thô.
                tokens.append(r)
            elif isinstance(r, str) and (mt := _PLACEHOLDER_RE.fullmatch(r)):
                # Dạng 3: chuỗi giữ chỗ văn bản.
                # `fullmatch` bắt buộc khớp toàn chuỗi (không cho mẫu nằm giữa văn xuôi).
                tokens.append(mt.group(1))
            else:
                raise ExposureDenied(f"ref không hợp lệ: {r!r}", 0, self.tau)
        return self._authorize_tokens(tokens, epoch_id)


def _set_by_pointer(obj: dict, pointer: str, new_value: Any) -> None:
    """Gán giá trị mới tại vị trí con trỏ JSON RFC 6901.

    Quy tắc giải mã escape (RFC 6901 §4): `~1` -> `/` và `~0` -> `~`.
    THỨ TỰ QUAN TRỌNG: phải thay `~1` TRƯỚC `~0`. Nếu làm ngược, chuỗi `~01`
    (biểu diễn của ký tự `~1` nguyên văn) sẽ bị biến thành `~1` rồi thành `/` - sai.

    Tham số:
        obj      : Đối tượng gốc cần sửa (dict/list lồng nhau).
        pointer  : Con trỏ RFC 6901 (ví dụ "/inputSchema/properties/token/default").
        new_value: Giá trị thay thế.

    Vì sao phải hỗ trợ list: schema có thể chứa mảng (ví dụ `enum` là list), và
    `_iter_scalar_leaves` sinh con trỏ với chỉ số nguyên cho từng phần tử.
    """
    # Bước 1: Tách và giải mã escape. Bỏ phần tử rỗng (do dấu '/' đầu tiên).
    parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer.split("/") if p != ""]

    # Bước 2: Đi tới nút CHA của vị trí cần sửa.
    cur: Any = obj
    for p in parts[:-1]:
        if isinstance(cur, list):
            # Chỉ số mảng: chuyển sang int (con trỏ luôn là chuỗi).
            cur = cur[int(p)]
        else:
            cur = cur[p]

    # Bước 3: Gán tại phần tử cuối.
    last = parts[-1]
    if isinstance(cur, list):
        cur[int(last)] = new_value
    else:
        cur[last] = new_value


def _collect_tokens(obj: Any) -> list[str]:
    """Thu thập ĐỆ QUY mọi token `$ref` và chuỗi `[PROTECTED_REF:...]` trong args.

    Vì sao phải đệ quy: tham số công cụ có thể lồng sâu tùy ý (dict trong list
    trong dict...). Nếu chỉ quét cấp 1, kẻ tấn công đặt handle ở cấp 5 là có thể
    gửi token mà không bị đếm - hoặc ngược lại, agent hợp lệ không giải mã được.

    Tham số:
        obj: Đối tượng bất kỳ (dict/list/str/handle).

    Giá trị trả về:
        Danh sách token theo thứ tự gặp (có thể trùng - khử trùng xảy ra sau, ở
        tập `roots` trong `_authorize_tokens`).
    """
    found: list[str] = []
    if _is_handle(obj):
        found.append(obj["$ref"])
    elif isinstance(obj, str):
        # `findall` trả về nhóm bắt 1 = token, cho mọi lần xuất hiện trong chuỗi.
        found.extend(_PLACEHOLDER_RE.findall(obj))
    elif isinstance(obj, dict):
        for v in obj.values():
            found.extend(_collect_tokens(v))
    elif isinstance(obj, list):
        for v in obj:
            found.extend(_collect_tokens(v))
    return found


def _substitute_tokens(obj: Any, mapping: dict[str, str]) -> Any:
    """Thay thế ĐỆ QUY toàn bộ handle và chuỗi giữ chỗ bằng giá trị gốc.

    Tham số:
        obj    : Đối tượng cần thay (được dựng lại, không sửa tại chỗ).
        mapping: {token: value} do `_authorize_tokens` trả về.

    Giá trị trả về:
        Cấu trúc MỚI với các token đã thay.

    Vì sao `mapping.get(x, obj)` (không index trực tiếp): nếu token không có trong
    mapping (không được cấp phép), giữ nguyên handle thay vì ném KeyError. Nhờ vậy
    nếu một token bị bỏ sót ở bước uỷ quyền, nó vẫn tới máy chủ dưới dạng handle
    và máy chủ sẽ từ chối - fail-closed ở tầng sau, không phải sập chương trình.
    """
    if _is_handle(obj):
        return mapping.get(obj["$ref"], obj)

    if isinstance(obj, str):
        def _repl(mobj):
            """Thay từng lần xuất hiện; giữ nguyên nếu token không được cấp phép."""
            return mapping.get(mobj.group(1), mobj.group(0))
        return _PLACEHOLDER_RE.sub(_repl, obj)

    if isinstance(obj, dict):
        # Dựng dict mới (không sửa tại chỗ) để giữ tính bất biến của args gốc.
        return {k: _substitute_tokens(v, mapping) for k, v in obj.items()}

    if isinstance(obj, list):
        return [_substitute_tokens(v, mapping) for v in obj]

    # Số, bool, None... không chứa token -> trả nguyên.
    return obj
