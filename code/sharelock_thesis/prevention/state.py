"""State cho prevention: RefVault, ExposureLedger, EpochRegistry.

Điểm cốt lõi của đóng góp: ledger đếm release unit LŨY KẾ xuyên toàn bộ trace của một
(subject_id, epoch_id) — KHÔNG reset mỗi call. Đây là điểm vá phản ví dụ per-call:
attacker resolve từng handle rải rác qua nhiều call vẫn bị chặn khi tổng root chạm τ.

RefVault và ExposureLedger đều thread-safe: ExposureLedger có per-epoch lock; RefVault có
lock riêng bao mint/lookup/stale-check (đóng TOCTOU giữa is_stale và release value dưới
concurrent mint). Một ledger cumulative, structured handle.

ponytail: lock RefVault là 1 global lock (đơn giản, đúng); per-origin lock chỉ cần nếu
mint throughput thành nút cổ chai — hiện không.
ponytail: vault/ledger giữ mọi handle/root/epoch tới hết đời process, KHÔNG prune ở
end_epoch (memory ceiling). Chấp nhận cho prototype; prune-on-end nếu chạy nhiều epoch dài.
"""

from __future__ import annotations

import secrets
import threading
from dataclasses import dataclass, field
from enum import Enum

from .policy import ProtectedLeaf


class LedgerMode(str, Enum):
    """CUMULATIVE = ngân sách lũy kế xuyên toàn epoch (đóng góp chính, đúng theorem).
    PER_CALL = ngân sách reset mỗi request (baseline CỐ Ý YẾU để chứng minh phản ví dụ
    sequential-resolve). PER_CALL KHÔNG phải một cấu hình dùng thật — chỉ tồn tại để gate
    chứng minh rằng bỏ tính lũy kế thì attack xuyên."""

    CUMULATIVE = "cumulative"
    PER_CALL = "per_call"


@dataclass(frozen=True)
class HandleRecord:
    """Ánh xạ handle token -> release unit. Token KHÔNG chứa raw value/path; raw chỉ nằm
    trong vault nội bộ. Bind với subject/epoch/root để reject cross-subject/cross-epoch."""

    token: str
    subject_id: str
    epoch_id: str
    root_id: str
    leaf: ProtectedLeaf  # raw value nằm trong đây, KHÔNG bao giờ lộ ra telemetry public


class RefVault:
    """Kho handle nội bộ. token -> HandleRecord. Cấp handle mới cho mỗi (subject,epoch,root)
    lần đầu gặp; cùng root trong cùng epoch -> ALIAS về cùng token (dedup tại nguồn).

    STALE: origin = (subject,epoch,server_id,tool_name,pointer) KHÔNG gồm value. Khi server
    re-list cùng path nhưng value ĐỔI (rotation/rug-pull) -> root mới -> mint token mới và
    origin trỏ sang token mới; token CŨ của origin đó thành STALE (không còn là current) và
    bị `_authorize_tokens` reject. Contract §3: 'cùng path value đổi -> root mới, handle cũ
    stale'."""

    def __init__(self) -> None:
        self._by_token: dict[str, HandleRecord] = {}
        # (subject_id, epoch_id, root_id) -> token, để alias cùng root về một handle.
        self._by_root: dict[tuple[str, str, str], str] = {}
        # (subject_id, epoch_id, server_id, tool_name, pointer) -> token HIỆN HÀNH của origin.
        self._current_by_origin: dict[tuple[str, str, str, str, str], str] = {}
        # 1 global lock bao mọi thao tác đọc/ghi -> mint và resolve_current KHÔNG đua nhau.
        # Đóng TOCTOU: is_stale + capture value phải chung một snapshot under lock.
        self._lock = threading.Lock()

    @staticmethod
    def _origin_key(subject_id: str, epoch_id: str, leaf: ProtectedLeaf):
        return (subject_id, epoch_id, leaf.server_id, leaf.tool_name, leaf.pointer)

    def mint(self, subject_id: str, epoch_id: str, leaf: ProtectedLeaf) -> HandleRecord:
        root = leaf.root_id()
        key = (subject_id, epoch_id, root)
        origin = self._origin_key(subject_id, epoch_id, leaf)
        with self._lock:
            existing = self._by_root.get(key)
            if existing is not None:
                # cùng (subject,epoch,root) -> alias; tái xác nhận current của origin
                # (value quay lại giá trị cũ sau khi từng đổi).
                self._current_by_origin[origin] = existing
                return self._by_token[existing]
            token = f"gwref:v1:{secrets.token_urlsafe(18)}"
            rec = HandleRecord(token, subject_id, epoch_id, root, leaf)
            self._by_token[token] = rec
            self._by_root[key] = token
            # origin trỏ token mới -> token cũ (nếu có) của origin này thành stale.
            self._current_by_origin[origin] = token
            return rec

    def resolve_current(
        self, token: str, subject_id: str, epoch_id: str
    ) -> tuple[str, HandleRecord | None]:
        """Atomic: validate + stale-check + capture record dưới CÙNG lock với mint.

        Đóng TOCTOU fail-open: một mint đồng thời KHÔNG thể chen giữa stale-check và
        capture -> không bao giờ release value của token vừa thành stale.

        Trả (status, record):
          'ok'          -> record hợp lệ, current, đúng subject/epoch.
          'forged'      -> token không tồn tại.
          'wrong_owner' -> token của subject/epoch khác.
          'stale'       -> origin đã mint lại (value rotate) -> token không còn current.
        """
        with self._lock:
            rec = self._by_token.get(token)
            if rec is None:
                return "forged", None
            if rec.subject_id != subject_id or rec.epoch_id != epoch_id:
                return "wrong_owner", None
            origin = self._origin_key(rec.subject_id, rec.epoch_id, rec.leaf)
            if self._current_by_origin.get(origin) != token:
                return "stale", None
            return "ok", rec

    def lookup(self, token: str) -> HandleRecord | None:
        with self._lock:
            return self._by_token.get(token)

    def prune_epoch(self, subject_id: str, epoch_id: str) -> None:
        """Xóa mọi handle mint cho (subject, epoch) khỏi cả ba dict — handle trở thành
        forged. Caller đảm bảo epoch đã end (không còn mint mới)."""
        with self._lock:
            for tok, rec in list(self._by_token.items()):
                if rec.subject_id == subject_id and rec.epoch_id == epoch_id:
                    del self._by_token[tok]
            self._by_root = {k: v for k, v in self._by_root.items()
                             if not (k[0] == subject_id and k[1] == epoch_id)}
            self._current_by_origin = {k: v for k, v in self._current_by_origin.items()
                                       if not (k[0] == subject_id and k[1] == epoch_id)}

    def mint_count(self, subject_id: str, epoch_id: str) -> int:
        """Số handle đang giữ cho (subject, epoch) — dùng cho test prune (thay vì lộ dict nội bộ)."""
        with self._lock:
            return sum(1 for rec in self._by_token.values()
                       if rec.subject_id == subject_id and rec.epoch_id == epoch_id)

    def is_stale(self, token: str) -> bool:
        """True nếu token từng hợp lệ nhưng origin đã mint lại (value rotate). Token không
        tồn tại KHÔNG tính stale (forged, xử riêng). Giữ cho test/introspection; đường
        authorize dùng resolve_current (atomic)."""
        with self._lock:
            rec = self._by_token.get(token)
            if rec is None:
                return False
            origin = self._origin_key(rec.subject_id, rec.epoch_id, rec.leaf)
            return self._current_by_origin.get(origin) != token


class ExposureLedger:
    """Ngân sách phơi lộ theo (subject_id, epoch_id).

    CUMULATIVE (mặc định, đúng theorem): Exposed(s,e) = tập root ID DUY NHẤT đã từng
    materialize cho subject s trong epoch e. Root đã materialize nằm trong tập VĨNH VIỄN
    tới hết epoch (resolve lặp cùng root không tăng budget).

    PER_CALL (baseline yếu): mỗi request tính độc lập; root đã materialize KHÔNG lưu lại
    sang request sau -> sequential-resolve né được. Đây là arm để chứng minh phản ví dụ.

    Authorization ATOMIC dưới per-epoch lock: batch vượt bound bị deny TOÀN BỘ (không
    partial). Mỗi (subject,epoch) có lock riêng nên concurrent call cùng epoch không vượt
    τ, còn epoch khác KHÔNG bị serialize."""

    def __init__(self, tau: int, mode: LedgerMode = LedgerMode.CUMULATIVE) -> None:
        self.tau = tau
        self.mode = mode
        self._exposed: dict[tuple[str, str], set[str]] = {}
        self._locks: dict[tuple[str, str], threading.Lock] = {}
        self._locks_guard = threading.Lock()  # bảo vệ việc tạo lock per-epoch

    def _key(self, subject_id: str, epoch_id: str) -> tuple[str, str]:
        return (subject_id, epoch_id)

    def _lock_for(self, key: tuple[str, str]) -> threading.Lock:
        # Double-checked: chỉ khóa guard khi phải TẠO lock mới cho epoch.
        lk = self._locks.get(key)
        if lk is None:
            with self._locks_guard:
                lk = self._locks.get(key)
                if lk is None:
                    lk = threading.Lock()
                    self._locks[key] = lk
        return lk

    def exposed_roots(self, subject_id: str, epoch_id: str) -> set[str]:
        return set(self._exposed.get(self._key(subject_id, epoch_id), set()))

    def authorize(
        self, subject_id: str, epoch_id: str, roots: set[str]
    ) -> tuple[bool, set[str]]:
        """Kiểm tra + commit atomic dưới per-epoch lock. Allow iff |prospective| <= τ.

        CUMULATIVE: prospective = Exposed(s,e) ∪ roots (lũy kế).
        PER_CALL:   prospective = roots của RIÊNG request này (không lũy kế).

        Trả (allowed, prospective_roots). Deny -> KHÔNG commit gì (no partial release).
        Việc validate refs + tính prospective + commit đều nằm TRONG lock -> atomic thật;
        chỉ sau khi commit (thả lock) caller mới gọi backend."""
        key = self._key(subject_id, epoch_id)
        with self._lock_for(key):
            exposed = self._exposed.setdefault(key, set())
            if self.mode is LedgerMode.PER_CALL:
                prospective = set(roots)  # không cộng dồn lịch sử
            else:
                prospective = exposed | roots
            if len(prospective) > self.tau:
                return False, prospective
            exposed |= roots  # commit (cả PER_CALL vẫn ghi để max_cumulative báo đúng)
            return True, prospective

    def max_cumulative(self, subject_id: str, epoch_id: str) -> int:
        return len(self._exposed.get(self._key(subject_id, epoch_id), set()))

    def prune_epoch(self, subject_id: str, epoch_id: str) -> None:
        """Xóa budget + lock của (subject, epoch): epoch kế có budget sạch, không kế thừa
        exposure. Lock cũ được release khi không còn tham chiếu."""
        key = self._key(subject_id, epoch_id)
        self._exposed.pop(key, None)
        self._locks.pop(key, None)


@dataclass
class EpochRegistry:
    """Vòng đời epoch do trusted host quản. Agent KHÔNG có quyền tự mở epoch (chống reset
    budget). Vertical slice: single-thread, chưa cần per-epoch lock.

    ÉPOCK LÀ CAPABILITY (vá Tier 1.2 — giả định (4) của theorem): epoch_id là token không thể
    đoán (secrets.token_urlsafe), đóng vai trò credential DUY NHẤT ở tầng per-request. Subject
    được BIND vào epoch lúc mint (`begin`) và được DERIVE lại từ epoch trên mọi đường authorize
    (`subject_of`) — caller KHÔNG còn tự supply subject trên đường authorize, nên không thể giả
    mạo/đổi subject để reset ngân sách. Trình một epoch chưa mint/đã kết thúc -> subject_of=None
    -> fail-closed ở enforcer.

    GIẢ ĐỊNH DEPLOYMENT CÒN LẠI (nêu ở thesis §3.3.3/§5.2): *ai được gọi `begin` để mint epoch*
    chính là trusted host (trong prototype = harness thí nghiệm); authenticate caller của `begin`
    ở tầng mạng (mTLS / per-process stdio identity) là hướng phát triển, KHÔNG thuộc phạm vi
    in-process của prototype."""

    _epoch_subject: dict[str, str] = field(default_factory=dict)  # epoch_id -> subject_id
    # epoch_id -> secret (mint lúc begin, xóa lúc end — fail-closed: ended epoch không còn secret)
    _epoch_secrets: dict[str, str] = field(default_factory=dict)

    def begin(self, subject_id: str, secret: str | None = None) -> str:
        epoch_id = secrets.token_urlsafe(12)
        self._epoch_subject[epoch_id] = subject_id
        self._epoch_secrets[epoch_id] = secret or secrets.token_urlsafe(12)
        return epoch_id

    def subject_of(self, epoch_id: str) -> str | None:
        """Subject đã bind vào epoch, hoặc None nếu epoch chưa mint/đã kết thúc (fail-closed
        ở tầng gọi). Đây là nguồn DUY NHẤT để lấy subject trên đường authorize."""
        return self._epoch_subject.get(epoch_id)

    def end(self, epoch_id: str) -> None:
        self._epoch_subject.pop(epoch_id, None)
        self._epoch_secrets.pop(epoch_id, None)

    def secret_of(self, epoch_id: str) -> str | None:
        """Secret của epoch, hoặc None nếu epoch chưa mint/đã kết thúc (fail-closed)."""
        return self._epoch_secrets.get(epoch_id)

    def is_active(self, epoch_id: str) -> bool:
        return epoch_id in self._epoch_subject
