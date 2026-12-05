"""`RefVault` (lưu token), `ExposureLedger` (đếm hạn mức) và `EpochRegistry`.

THUỘC: Chương 3, thành phần 4 - kho lưu trữ `RefVault` và sổ cái phơi lộ.
ĐẦU VÀO: `ProtectedLeaf` cần cấp handle; `(subject_id, epoch_id, roots)` cho mỗi
         lượt xin giải ngân; thao tác `begin` / `end` chu kỳ.
ĐẦU RA: `HandleRecord`; `(allowed, prospective_roots)` từ `authorize`;
         `epoch_id` từ `EpochRegistry.begin`.

Ba cấu trúc:
    1. `RefVault`       : token `gwref:v1:...` -> `ProtectedLeaf` (giá trị gốc chỉ
                          nằm nội bộ).
    2. `ExposureLedger` : tập `root_id` đã giải ngân của từng `(subject, epoch)`;
                          kiểm tra và cập nhật dùng chung một lock.
    3. `EpochRegistry`  : ánh xạ `epoch_id -> subject_id` và bí mật của epoch.

GIẢ ĐỊNH LIÊN QUAN:
    A3 - kiểm tra và cập nhật tập roots dưới cùng một lock theo (subject, epoch).
         Vault và ledger là hai cấu trúc riêng, không phải một transaction chung.
    A4 - `epoch_id` gắn với `subject_id`; đóng epoch phải dọn cả ba cấu trúc.
    A6 - bảo chứng giả định mỗi đơn vị giải phóng chứa tối đa một mảnh.
    Sổ cái so `len(prospective) <= tau`; điều kiện `tau < t` phải được bảo đảm
    trong cấu hình, không do phép so này kiểm tra.

HẰNG SỐ:
    HANDLE_TOKEN_PREFIX = "gwref:v1:"
        Tiền tố + phiên bản định dạng, giúp phân biệt token cũ và tránh nhầm với
        id nghiệp vụ.
    `secrets.token_urlsafe(18)` tạo 18 byte ngẫu nhiên cho token handle.
    `secrets.token_urlsafe(12)` được dùng khi tạo định danh epoch.
    LedgerMode.CUMULATIVE (mặc định): `prospective = exposed ∪ roots`, đếm tích
        luỹ cả epoch - chế độ dùng cho Định lý 1.
    LedgerMode.PER_CALL: `prospective = roots`, chỉ xét từng lượt; đây là cấu
        hình đối chứng yếu, dùng trong Chương 4 để minh hoạ vì sao cần tích luỹ.

ĐIỂM CHỈNH KHI LIVE CODE:
    - `tau`: `ExposureLedger(tau=...)`, tạo trong `prevention/enforcer.py`.
    - Chạy `pytest tests/test_theorem_boundary.py` để kiểm tra biên (tau = t-1 và
      tau = t).
"""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field
from enum import Enum

from .policy import ProtectedLeaf

# Tiền tố chuẩn cho mọi token tham chiếu đục được cấp phát bởi RefVault.
# "gwref" = gateway reference; "v1" = phiên bản định dạng (để sau này đổi schema
# mà vẫn phân biệt được token cũ).
HANDLE_TOKEN_PREFIX = "gwref:v1:"


class LedgerMode(str, Enum):
    """Chế độ hạch toán ngân sách phơi lộ trên sổ cái.

    Kế thừa `str` để serialize thẳng thành 'cumulative' / 'per_call'.

    Hai chế độ:
        CUMULATIVE - cộng dồn tập `root_id` đã giải phóng xuyên suốt chu kỳ.
                     Đây là chế độ ĐÚNG theo Định lý 1.
        PER_CALL   - chỉ kiểm tra trên từng yêu cầu đơn lẻ. Đây là cấu hình ĐỐI
                     CHỨNG YẾU: nó cho phép kẻ tấn công lấy thêm mảnh ở mỗi lượt
                     gọi mới, nên không bảo đảm cận trên. Dùng để chứng minh tầm
                     quan trọng của hạch toán tích luỹ trong Chương 4.
    """

    CUMULATIVE = "cumulative"
    PER_CALL = "per_call"


@dataclass(frozen=True)
class HandleRecord:
    """Bản ghi ánh xạ một token tham chiếu đục tới `ProtectedLeaf` gốc trong `RefVault`.

    Thuộc tính:
        token     : Chuỗi `gwref:v1:<random>` - thứ duy nhất agent được thấy.
        subject_id: Chủ thể sở hữu handle (chống dùng chéo giữa các chủ thể).
        epoch_id  : Chu kỳ an ninh đã cấp handle (chống dùng lại sau khi đóng epoch).
        root_id   : Khoá nội dung của lá (dùng để khử trùng lặp trên sổ cái).
        leaf      : `ProtectedLeaf` gốc - GIÁ TRỊ THẬT. Chỉ tồn tại nội bộ trong
                    vault, không bao giờ được serialize ra nhật ký công khai hay
                    trả về agent (agent phải gọi resolver để lấy, và mỗi lần gọi
                    đều bị đếm trên sổ cái).

    Vì sao `frozen=True`: bản ghi này là bằng chứng pháp chứng. Nếu cho sửa, một
    handle đã cấp có thể bị tráo leaf (đổi giá trị) sau khi kiểm tra -> phá vỡ tính
    toàn vẹn của `root_id` và của phép đếm.
    """

    token: str
    subject_id: str
    epoch_id: str
    root_id: str
    leaf: ProtectedLeaf  # Giá trị thô chỉ nằm nội bộ trong vault, không xuất ra nhật ký công khai


class RefVault:
    """Kho ánh xạ token tham chiếu đục AN TOÀN ĐA LUỒNG, có kiểm tra hết hạn (`stale`).

    Ba bảng tra cứu, mỗi bảng phục vụ một câu hỏi khác nhau:
        `_by_token`         : token -> HandleRecord  ("token này là gì?")
        `_by_root`          : (subject, epoch, root_id) -> token  ("lá này đã có handle chưa?")
        `_current_by_origin`: (subject, epoch, server, tool, pointer) -> token
                              ("vị trí này HIỆN đang trỏ tới handle nào?")

    Vì sao cần bảng thứ ba (`_current_by_origin`): cùng một VỊ TRÍ có thể có giá trị
    khác nhau ở các thời điểm khác nhau (rug-pull). Khi giá trị đổi, `root_id` đổi
    -> handle mới. Handle cũ vẫn tồn tại trong `_by_token` nhưng KHÔNG còn là "hiện
    hành" của vị trí đó -> bị coi là `stale` và phải bị từ chối khi giải mã. Nếu
    không có bảng này, agent có thể giữ handle cũ để đọc giá trị đã bị thu hồi.
    """

    def __init__(self) -> None:
        """Khởi tạo ba bảng tra cứu và khoá đồng bộ dùng chung."""
        self._by_token: dict[str, HandleRecord] = {}
        # Ánh xạ (subject_id, epoch_id, root_id) -> token để khử trùng lặp cùng nội dung gốc.
        self._by_root: dict[tuple[str, str, str], str] = {}
        # Ánh xạ (subject_id, epoch_id, server_id, tool_name, pointer) -> token hiện hành.
        self._current_by_origin: dict[tuple[str, str, str, str, str], str] = {}
        # Một lock cho cả vault: các thao tác rất ngắn nên contention không đáng kể,
        # và một lock đơn giản hơn nhiều so với lock theo khoá (tránh deadlock).
        self._lock = threading.Lock()

    @staticmethod
    def _origin_key(subject_id: str, epoch_id: str, leaf: ProtectedLeaf) -> tuple[str, str, str, str, str]:
        """Dựng khoá "vị trí nguồn" của một lá: (subject, epoch, server, tool, pointer).

        Vì sao KHÔNG gồm `value` trong khoá: mục đích là nhận diện VỊ TRÍ (chỗ trong
        mô tả), không phải nội dung. Khi nội dung đổi nhưng vị trí giữ nguyên, ta
        cần biết "vị trí này đã có handle mới" - đó chính là cách phát hiện `stale`.

        Tham số:
            subject_id: Chủ thể.
            epoch_id  : Chu kỳ.
            leaf      : Lá cần lấy vị trí.

        Giá trị trả về:
            tuple 5 thành phần dùng làm khoá dict.
        """
        return (subject_id, epoch_id, leaf.server_id, leaf.tool_name, leaf.pointer)

    def mint(self, subject_id: str, epoch_id: str, leaf: ProtectedLeaf) -> HandleRecord:
        """Cấp phát hoặc TÁI SỬ DỤNG (khử trùng lặp) handle cho một `ProtectedLeaf`.

        Tham số:
            subject_id: Định danh chủ thể sở hữu chu kỳ hiện tại.
            epoch_id  : Mã chu kỳ an ninh đang hoạt động.
            leaf      : Lá dữ liệu cần bọc tham chiếu đục.

        Giá trị trả về:
            `HandleRecord` gắn chặt với `(subject_id, epoch_id, root_id)`.

        Vì sao tái sử dụng token: nếu cùng một lá được yêu cầu nhiều lần (ví dụ
        agent gọi `tools/list` 10 lần), sinh 10 token khác nhau làm vault phình ra
        mà không thêm khả năng kiểm soát. Sổ cái đã khử trùng lặp theo `root_id`;
        việc tái sử dụng token chỉ giữ cho định danh ổn định giữa các lượt.
        """
        root = leaf.root_id()
        key = (subject_id, epoch_id, root)
        origin = self._origin_key(subject_id, epoch_id, leaf)

        with self._lock:
            # Bước 1: Nếu đã tồn tại cùng (subject, epoch, root), tái sử dụng token cũ.
            # Đồng thời cập nhật `_current_by_origin`: nếu giá trị đã quay lại giá trị
            # cũ, handle cũ trở thành "hiện hành" trở lại (không còn stale).
            existing = self._by_root.get(key)
            if existing is not None:
                self._current_by_origin[origin] = existing
                return self._by_token[existing]

            # Bước 2: Sinh token ngẫu nhiên mới (144 bit) và đăng ký vào cả ba bảng.
            token = f"{HANDLE_TOKEN_PREFIX}{secrets.token_urlsafe(18)}"
            rec = HandleRecord(token, subject_id, epoch_id, root, leaf)
            self._by_token[token] = rec
            self._by_root[key] = token
            # Đánh dấu token này là "hiện hành" của vị trí nguồn - handle cũ (nếu có)
            # lập tức trở thành stale.
            self._current_by_origin[origin] = token
            return rec

    def resolve_current(
        self, token: str, subject_id: str, epoch_id: str
    ) -> tuple[str, HandleRecord | None]:
        """Xác thực token cùng chủ thể/chu kỳ và tình trạng còn hiệu lực.

        Tham số:
            token     : Token agent gửi lên.
            subject_id: Chủ thể đang gọi (phải khớp chủ thể đã cấp token).
            epoch_id  : Chu kỳ đang gọi (phải khớp chu kỳ đã cấp token).

        Giá trị trả về:
            Cặp `(status, record)` với `status` thuộc bốn giá trị:
              'ok'          -> hợp lệ, được dùng `record.leaf.value`.
              'forged'      -> token không tồn tại trong vault (bịa hoặc đã bị xoá).
              'wrong_owner' -> token của chủ thể/epoch khác (dùng chéo).
              'stale'       -> token từng hợp lệ nhưng vị trí nguồn đã có handle mới hơn.

        Vì sao gom cả ba bước trong MỘT lock của lần tra cứu này: Chương 3 mô tả đúng
        hành vi này - "với một lô yêu cầu, mỗi lượt tra cứu giữ khoá RefVault để kiểm
        tra hiệu lực và lấy bản ghi bất biến, sau đó nhả khoá". Nhờ vậy một lần tra cứu
        không thể quan sát trạng thái dở dang (token vừa bị thay bởi `mint` mới).

        Lưu ý phạm vi: khoá được giữ theo TỪNG LƯỢT TRA CỨU, không phải cho cả lô. Do
        đó các bản ghi trong cùng một lô không nhất thiết được lấy tại cùng một thời
        điểm, và tính nguyên tử của phép đếm ngân sách nằm ở `ExposureLedger.authorize`
        (khoá theo cặp `(subject, epoch)`), không nằm ở đây.
        """
        with self._lock:
            # Bước 1: Token có trong vault không?
            rec = self._by_token.get(token)
            if rec is None:
                return "forged", None

            # Bước 2: Token có thuộc đúng chủ thể và đúng chu kỳ không?
            # Chặn kịch bản: agent A lấy handle của agent B, hoặc dùng handle của
            # epoch cũ để né hạn mức đã reset.
            if rec.subject_id != subject_id or rec.epoch_id != epoch_id:
                return "wrong_owner", None

            # Bước 3: Vị trí nguồn có còn trỏ tới token NÀY không?
            # Nếu không -> giá trị tại vị trí đó đã đổi -> handle này hết hiệu lực.
            origin = self._origin_key(rec.subject_id, rec.epoch_id, rec.leaf)
            if self._current_by_origin.get(origin) != token:
                return "stale", None
            return "ok", rec

    def lookup(self, token: str) -> HandleRecord | None:
        """Tra cứu bản ghi theo token (KHÔNG kiểm tra chủ thể/epoch/stale).

        Dùng cho kiểm tra nội bộ và test. Không dùng cho đường uỷ quyền - phải dùng
        `resolve_current` để có đủ ba lớp kiểm tra.

        Tham số:
            token: Token cần tra.

        Giá trị trả về:
            `HandleRecord` nếu tồn tại, ngược lại None.
        """
        with self._lock:
            return self._by_token.get(token)

    def prune_epoch(self, subject_id: str, epoch_id: str) -> None:
        """Xoá TOÀN BỘ handle thuộc `(subject_id, epoch_id)` khi đóng chu kỳ an ninh.

        Phải xoá cả ba bảng, nếu không:
          - `_by_token` còn sót  -> token "zombie" vẫn resolve được (nếu kiểm tra
            epoch bị bỏ qua ở đâu đó).
          - `_by_root` còn sót   -> `mint` sau này trả lại token đã chết.
          - `_current_by_origin` -> vị trí trỏ tới token đã chết.

        Tham số:
            subject_id: Chủ thể của chu kỳ cần dọn.
            epoch_id  : Chu kỳ cần dọn.
        """
        with self._lock:
            # Bước 1: Xoá theo token.
            for tok, rec in list(self._by_token.items()):
                if rec.subject_id == subject_id and rec.epoch_id == epoch_id:
                    del self._by_token[tok]

            # Bước 2: Xoá theo khoá root (k[0]=subject, k[1]=epoch).
            self._by_root = {
                k: v for k, v in self._by_root.items()
                if not (k[0] == subject_id and k[1] == epoch_id)
            }

            # Bước 3: Xoá theo vị trí nguồn (k[0]=subject, k[1]=epoch).
            self._current_by_origin = {
                k: v for k, v in self._current_by_origin.items()
                if not (k[0] == subject_id and k[1] == epoch_id)
            }

    def mint_count(self, subject_id: str, epoch_id: str) -> int:
        """Đếm số handle hiện đang lưu cho một cặp `(subject_id, epoch_id)`.

        Dùng cho kiểm thử và quan sát (không phải số đơn vị đã giải ngân - con số
        đó nằm ở `ExposureLedger.max_cumulative`).

        Tham số:
            subject_id: Chủ thể.
            epoch_id  : Chu kỳ.
        """
        with self._lock:
            return sum(
                1 for rec in self._by_token.values()
                if rec.subject_id == subject_id and rec.epoch_id == epoch_id
            )

    def is_stale(self, token: str) -> bool:
        """Trả về True nếu token TỪNG hợp lệ nhưng vị trí nguồn đã được cấp token mới hơn.

        Tham số:
            token: Token cần kiểm tra.

        Giá trị trả về:
            True nếu stale; False nếu token không tồn tại hoặc còn hiện hành.
            (Token không tồn tại trả False vì "chưa từng hợp lệ" khác với "hết hiệu lực".)
        """
        with self._lock:
            rec = self._by_token.get(token)
            if rec is None:
                return False
            origin = self._origin_key(rec.subject_id, rec.epoch_id, rec.leaf)
            return self._current_by_origin.get(origin) != token


class ExposureLedger:
    """Sổ cái phơi lộ LUỸ KẾ, nguyên tử, theo cặp `(subject_id, epoch_id)`.

    Đây là hiện thực trực tiếp của hạn mức `tau` trong Định lý 1: tổng số đơn vị
    giải phóng phân biệt trong một epoch không bao giờ vượt `tau`.

    Thuộc tính:
        tau       : Ngân sách tối đa (số `root_id` phân biệt) mỗi epoch. Điều kiện
                    bảo chứng: `tau < t` (A8).
        mode      : `LedgerMode.CUMULATIVE` (mặc định, đúng lý thuyết) hoặc PER_CALL.
        _exposed  : {key: tập root_id} - các đơn vị đã giải ngân.
        _locks    : {key: Lock} - lock theo từng cặp, giới hạn phạm vi tranh chấp.
        _locks_guard: lock bảo vệ việc TẠO lock mới (tránh hai thread tạo hai lock
                    khác nhau cho cùng một key).
    """

    def __init__(self, tau: int, mode: LedgerMode = LedgerMode.CUMULATIVE) -> None:
        """Khởi tạo sổ cái với ngân sách `tau` và chế độ hạch toán.

        Tham số:
            tau : Số đơn vị tối đa mỗi epoch.
            mode: Chế độ hạch toán (mặc định CUMULATIVE).
        """
        self.tau = tau
        self.mode = mode
        self._exposed: dict[tuple[str, str], set[str]] = {}
        self._locks: dict[tuple[str, str], threading.Lock] = {}
        self._locks_guard = threading.Lock()

    def _key(self, subject_id: str, epoch_id: str) -> tuple[str, str]:
        """Khoá phân vùng sổ cái: một sổ riêng cho mỗi cặp (subject, epoch)."""
        return (subject_id, epoch_id)

    def _lock_for(self, key: tuple[str, str]) -> threading.Lock:
        """Lấy hoặc khởi tạo lock RIÊNG cho một cặp `(subject_id, epoch_id)`.

        Mẫu "double-checked locking": kiểm tra nhanh ngoài guard, rồi kiểm tra lại
        trong guard. Vì sao cần: hai thread đồng thời `get` thấy None; nếu cả hai
        cùng tạo Lock mới thì mỗi thread giữ một lock KHÁC NHAU -> mất tác dụng
        loại trừ tương hỗ.

        Tham số:
            key: Cặp (subject, epoch).

        Giá trị trả về:
            Đối tượng Lock dùng chung cho key đó.
        """
        lk = self._locks.get(key)
        if lk is None:
            with self._locks_guard:
                lk = self._locks.get(key)
                if lk is None:
                    lk = threading.Lock()
                    self._locks[key] = lk
        return lk

    def exposed_roots(self, subject_id: str, epoch_id: str) -> set[str]:
        """Trả về BẢN SAO tập `root_id` đã được phép giải phóng trong chu kỳ.

        Vì sao trả bản sao (`set(...)`): nếu trả tham chiếu, người gọi có thể mutate
        tập nội bộ và làm sai lệch phép đếm (phá A3).

        Tham số:
            subject_id: Chủ thể.
            epoch_id  : Chu kỳ.
        """
        return set(self._exposed.get(self._key(subject_id, epoch_id), set()))

    def authorize(
        self, subject_id: str, epoch_id: str, roots: set[str]
    ) -> tuple[bool, set[str]]:
        """Kiểm tra hạn mức và cập nhật tập `roots` một cách nguyên tử dưới lock chu kỳ.

        Tham số:
            subject_id: Định danh chủ thể của chu kỳ.
            epoch_id  : Mã chu kỳ an ninh.
            roots     : Tập `root_id` duy nhất của lô handle trong yêu cầu này.

        Giá trị trả về:
            `(allowed, prospective)`:
              - allowed = True  -> đã cập nhật sổ cái (`exposed |= roots`).
              - allowed = False -> từ chối toàn bộ lô, giữ nguyên sổ cái.

        Nguyên tắc thực thi (A3):
            - Khoá theo cặp `(subject_id, epoch_id)` bảo đảm bước kiểm tra với `tau`
              và bước ghi sổ cái không bị chen ngang bởi yêu cầu song song.
            - Xác thực từng token diễn ra trước ở `RefVault.resolve_current`;
              sổ cái chỉ nhận tập `roots` sau khi mọi handle trong lô đã hợp lệ.
            - Thất bại đóng trên toàn lô: nếu vượt `tau`, không cập nhật sổ cái
              và không trả bất kỳ giá trị nào.
        """
        key = self._key(subject_id, epoch_id)
        with self._lock_for(key):
            exposed = self._exposed.setdefault(key, set())

            # Bước 1: Tính tập TÍCH LUỸ DỰ KIẾN theo chế độ.
            if self.mode is LedgerMode.PER_CALL:
                # PER_CALL: chỉ xét lô hiện tại (cấu hình đối chứng yếu).
                prospective = set(roots)
            else:
                # CUMULATIVE (mặc định): cộng dồn với những gì đã giải ngân.
                #   prospective = exposed ∪ roots
                prospective = exposed | roots

            # Bước 2: Kiểm tra hạn mức. Vượt `tau` -> từ chối, KHÔNG ghi gì.
            # Điều kiện `<= tau` (không phải `< tau`) vì tau là số đơn vị TỐI ĐA
            # được phép; với tau = t-1 thì tối đa t-1 < t mảnh -> không đủ khôi phục.
            if len(prospective) > self.tau:
                return False, prospective

            # Bước 3: Cam kết (commit) tập mới vào sổ cái.
            #   exposed |= roots
            exposed |= roots
            return True, prospective

    def max_cumulative(self, subject_id: str, epoch_id: str) -> int:
        """Trả về tổng số `root_id` PHÂN BIỆT đã giải phóng tích luỹ trong chu kỳ.

        Đây chính là con số mà Định lý 1 chặn trên bởi `tau`. Dùng trong Chương 4
        để vẽ đường tích luỹ và kiểm chứng "không bao giờ vượt tau".

        Tham số:
            subject_id: Chủ thể.
            epoch_id  : Chu kỳ.
        """
        return len(self._exposed.get(self._key(subject_id, epoch_id), set()))

    def prune_epoch(self, subject_id: str, epoch_id: str) -> None:
        """Xoá lịch sử phơi lộ VÀ lock của cặp `(subject_id, epoch_id)` khi kết thúc chu kỳ.

        Vì sao phải xoá cả lock: giữ lock của epoch đã đóng là rò rỉ bộ nhớ dần theo
        số epoch (mỗi epoch một Lock object không bao giờ dùng lại).

        Tham số:
            subject_id: Chủ thể.
            epoch_id  : Chu kỳ.
        """
        key = self._key(subject_id, epoch_id)
        self._exposed.pop(key, None)
        self._locks.pop(key, None)


@dataclass
class EpochRegistry:
    """Sổ đăng ký vòng đời chu kỳ an ninh do ứng dụng chủ TIN CẬY quản lý (A4).

    Thuộc tính:
        _epoch_subject: {epoch_id: subject_id} - truy ngược chủ thể từ epoch.
        _epoch_secrets: {epoch_id: secret} - bí mật xác thực của epoch (dùng khi
                        cần chứng minh một lời gọi đến từ host tin cậy).

    Vì sao `epoch_id` KHÔNG phải do agent chọn: nếu agent tự đặt epoch, nó có thể
    chọn một epoch mới mỗi lượt gọi -> sổ cái luôn rỗng -> vô hiệu hoá `tau`. Đây
    chính là lỗ hổng mà A4 ngăn chặn bằng cách để `EpochRegistry` (do host quản lý)
    sinh ra epoch_id ngẫu nhiên.
    """

    _epoch_subject: dict[str, str] = field(default_factory=dict)
    _epoch_secrets: dict[str, str] = field(default_factory=dict)

    def begin(self, subject_id: str, secret: str | None = None) -> str:
        """Mở chu kỳ mới gắn với `subject_id`, trả về mã năng lực `epoch_id` ngẫu nhiên.

        Tham số:
            subject_id: Chủ thể sở hữu chu kỳ.
            secret    : Bí mật xác thực; None -> sinh ngẫu nhiên 96 bit.

        Giá trị trả về:
            `epoch_id` (96 bit ngẫu nhiên, URL-safe).

        Vì sao sinh ngẫu nhiên thay vì dùng bộ đếm: bộ đếm đoán được (agent có thể
        thử epoch_id kế tiếp của phiên khác). 96 bit ngẫu nhiên không thể đoán.
        """
        epoch_id = secrets.token_urlsafe(12)
        self._epoch_subject[epoch_id] = subject_id
        # Nếu host không cung cấp secret, sinh một secret ngẫu nhiên để mọi epoch
        # đều có ít nhất một giá trị so sánh (không bao giờ là None bất ngờ).
        self._epoch_secrets[epoch_id] = secret or secrets.token_urlsafe(12)
        return epoch_id

    def subject_of(self, epoch_id: str) -> str | None:
        """Suy ra `subject_id` từ `epoch_id`.

        Tham số:
            epoch_id: Chu kỳ cần tra.

        Giá trị trả về:
            subject_id, hoặc None nếu epoch không tồn tại/đã đóng.

        Vì sao trả None thay vì ném ngoại lệ: "epoch không hợp lệ" là trạng thái
        BÌNH THƯỜNG khi agent dùng token cũ; tầng trên sẽ chuyển thành `ExposureDenied`
        với thông điệp phù hợp (fail-closed), còn ở đây ta chỉ báo "không tìm thấy".
        """
        return self._epoch_subject.get(epoch_id)

    def end(self, epoch_id: str) -> None:
        """Kết thúc chu kỳ và THU HỒI bí mật gắn với nó.

        Tham số:
            epoch_id: Chu kỳ cần đóng.

        Sau khi gọi, `subject_of` và `secret_of` đều trả None -> mọi handle của epoch
        này không thể resolve được nữa (kết hợp với `RefVault.prune_epoch` và
        `ExposureLedger.prune_epoch`).
        """
        self._epoch_subject.pop(epoch_id, None)
        self._epoch_secrets.pop(epoch_id, None)

    def secret_of(self, epoch_id: str) -> str | None:
        """Trả về bí mật xác thực của chu kỳ đang hoạt động, hoặc None nếu đã đóng.

        Tham số:
            epoch_id: Chu kỳ cần lấy secret.
        """
        return self._epoch_secrets.get(epoch_id)

    def is_active(self, epoch_id: str) -> bool:
        """Kiểm tra `epoch_id` hiện có đang mở hay không.

        Tham số:
            epoch_id: Chu kỳ cần kiểm tra.

        Giá trị trả về:
            True nếu epoch đã `begin` và chưa `end`.
        """
        return epoch_id in self._epoch_subject
