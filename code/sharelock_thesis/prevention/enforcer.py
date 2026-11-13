"""PreventionEnforcer — reference monitor cắm vào DetectorGateway.

Ba việc:
  1. rewrite_tools_list(): thay mọi protected scalar leaf bằng structured handle TRƯỚC khi
     forward cho agent. Raw value không bao giờ vào context agent.
  2. authorize_and_materialize(): với args của một tools/call, tìm mọi handle token
     (structured hoặc chuỗi), tra vault, authorize CUMULATIVE atomic qua ledger, và nếu
     allow thì thay handle -> raw value. Nếu deny -> trả lỗi fail-closed, KHÔNG release gì.

Structured handle public tối thiểu:
    {"$ref": "gwref:v1:<token>", "kind": "protected-metadata"}

Automatic materialization (handle trong args) và explicit resolver dùng CHUNG một hàm
authorization — không có hai budget.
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

# Tool local reserved cho resolver contract: agent gọi tool này để lấy raw value có chủ đích.
# Resolver là KÊNH ĐẶC QUYỀN: được giám sát (gateway intercept, không forward backend) và
# chịu CHUNG cumulative bound τ với materialize tự động (một budget, không hai ngân sách).
# Tên mới tách khỏi mọi tool backend (prefix gateway__) để không trùng namespace server thật.
RESOLVER_TOOL = "gateway__metadata"

HANDLE_KIND = "protected-metadata"

# Placeholder-text: client cũ không hiểu object $ref có thể giữ/hiển thị/truyền như string.
# Đổi lại: string dễ bị model sửa/cắt, có ambiguity — token méo -> fail-closed (không resolve).
_PLACEHOLDER_RE = re.compile(r"\[PROTECTED_REF:(gwref:v1:[A-Za-z0-9_-]+)\]")


class Representation(str, Enum):
    """STRUCTURED = object {"$ref":...} (core, type-safe). PLACEHOLDER = chuỗi
    [PROTECTED_REF:gwref:v1:<token>] (compatibility arm cho client cũ). Dùng CHUNG
    vault/ledger/authorization; chỉ khác cách handle hiện diện trong message."""

    STRUCTURED = "structured"
    PLACEHOLDER = "placeholder"


def _make_placeholder(token: str) -> str:
    return f"[PROTECTED_REF:{token}]"


class ExposureDenied(Exception):
    """Ném khi request vượt cumulative bound τ, hoặc handle forged/stale/cross-subject/
    cross-epoch. Fail-closed: KHÔNG raw value nào được release."""

    def __init__(self, message: str, prospective: int, tau: int) -> None:
        super().__init__(message)
        self.prospective = prospective
        self.tau = tau


def resolver_tool_descriptor() -> dict:
    """Descriptor của resolver tool để agent DISCOVER được qua tools/list (MCP protocol
    boundary). Agent gọi tool này với danh sách handle trong `refs` để lấy raw value có
    chủ đích; gateway intercept (không forward backend) và authorize cùng ledger cumulative.

    Resolver là kênh ĐẶC QUYỀN: được giám sát (intercept ở gateway, KHÔNG forward backend,
    mọi lời gọi đi qua authorize) và chịu cumulative bound τ CHUNG với materialize tự động."""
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


def _make_handle(token: str) -> dict:
    return {"$ref": token, "kind": HANDLE_KIND}


def _is_handle(obj: Any) -> bool:
    return (
        isinstance(obj, dict)
        and obj.get("kind") == HANDLE_KIND
        and isinstance(obj.get("$ref"), str)
        and obj["$ref"].startswith("gwref:v1:")
    )


@dataclass
class PreventionEnforcer:
    policy: Policy
    tau: int
    vault: RefVault
    ledger: ExposureLedger
    epochs: EpochRegistry
    representation: Representation = Representation.STRUCTURED
    # Optional issuer để xác thực epoch : trả secret của epoch, None nếu không công nhận.
    # Mặc định None -> bỏ qua, giữ hành vi legacy (185 tests không đổi).
    epoch_issuer: Callable[[str], str | None] | None = None
    # Host secret gate cho begin/end_epoch (bảo vệ lúc khởi tạo): ai muốn mở/đóng epoch phải
    # trình đúng secret của trusted host. None = legacy (không gate, suite cũ chạy nguyên).
    host_secret: str | None = None
    # (server_id, raw_uri, epoch_id) -> proxy URI. Giữ handle ổn định giữa các lần
    # resources/list để agent không mất URI khi server không đổi.
    _resource_proxies: dict[tuple[str, str, str], str] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        policy: Policy,
        tau: int,
        mode: LedgerMode = LedgerMode.CUMULATIVE,
        representation: Representation = Representation.STRUCTURED,
        host_secret: str | None = None,
    ) -> "PreventionEnforcer":
        return cls(
            policy, tau, RefVault(), ExposureLedger(tau, mode), EpochRegistry(),
            representation, None, host_secret,
        )

    def _encode_handle(self, token: str):
        if self.representation is Representation.PLACEHOLDER:
            return _make_placeholder(token)
        return _make_handle(token)

    # -- lifecycle (chỉ trusted host gọi; agent không có quyền) --
    def check_host_secret(self, presented: str | None) -> None:
        """Gate lúc mint/đóng epoch. Không cấu hình secret -> legacy (bỏ qua).
        Có cấu hình mà caller trình sai/thiếu -> fail-closed, không mint/đóng gì."""
        if self.host_secret is None:
            return
        if presented is None or not secrets.compare_digest(presented, self.host_secret):
            raise ExposureDenied(
                "begin/end_epoch cần host secret của trusted host — fail-closed",
                0, self.tau,
            )

    def begin_epoch(self, subject_id: str, host_secret: str | None = None) -> str:
        self.check_host_secret(host_secret)
        return self.epochs.begin(subject_id)

    def end_epoch(self, epoch_id: str, host_secret: str | None = None) -> None:
        self.check_host_secret(host_secret)
        # Dọn trước khi xóa epoch: handle cũ thành forged, budget bị xóa -> epoch mới sạch.
        subject_id = self.epochs.subject_of(epoch_id)
        if subject_id is not None:
            self.vault.prune_epoch(subject_id, epoch_id)
            self.ledger.prune_epoch(subject_id, epoch_id)
        self.prune_resource_proxies(epoch_id)
        self.epochs.end(epoch_id)

    def verify_epoch_token(self, epoch_id: str, token: str | None) -> bool:
        """Xác thực token của epoch đang active. Fail-closed: ended/unminted epoch hoặc
        token thiếu/sai -> False."""
        if token is None:
            return False
        secret = self.epochs.secret_of(epoch_id)
        return secret is not None and token == secret

    def _subject_of_or_deny(self, epoch_id: str) -> str:
        """Derive subject từ epoch capability . Epoch chưa mint/đã kết thúc ->
        None -> fail-closed. Caller KHÔNG supply subject trên đường authorize."""
        subject_id = self.epochs.subject_of(epoch_id)
        if subject_id is None:
            raise ExposureDenied(
                "epoch không hợp lệ (chưa mint / đã kết thúc) — fail-closed", 0, self.tau
            )
        if self.epoch_issuer is not None and self.epoch_issuer(epoch_id) is None:
            raise ExposureDenied("epoch không được issuer xác thực — fail-closed", 0, self.tau)
        return subject_id

    # -- (1) rewrite tools/list --
    def rewrite_tools_list(
        self, flat_tools: list[dict], records, epoch_id: str
    ) -> list[dict]:
        """Thay protected scalar leaf bằng structured handle trong danh sách phẳng (đã
        namespaced) gửi cho agent. `records` là ToolRecord tương ứng (cùng thứ tự backend,
        origin server_id/tool_name gốc). Trả list mới; KHÔNG mutate input."""
        subject_id = self._subject_of_or_deny(epoch_id)
        # Map (origin server_id, origin tool_name) -> list ProtectedLeaf.
        leaves_by_origin: dict[tuple[str, str], list] = {}
        for rec in records:
            leaves = protected_leaves(rec, self.policy)
            if leaves:
                leaves_by_origin[(rec.server_id, rec.name)] = leaves

        out: list[dict] = []
        for tool in flat_tools:
            # namespaced name = "<server_id>__<tool_name>"; tách để khớp origin record.
            ns_name = tool.get("name", "")
            sid, _, origin_name = ns_name.partition("__")
            key = (sid, origin_name)
            leaves = leaves_by_origin.get(key)
            if not leaves:
                out.append(tool)
                continue
            new_tool = copy.deepcopy(tool)
            for leaf in leaves:
                handle_rec = self.vault.mint(subject_id, epoch_id, leaf)
                _set_by_pointer(new_tool, leaf.pointer,
                                self._encode_handle(handle_rec.token))
            out.append(new_tool)
        return out

    def rewrite_resource_list(
        self, resources: dict[str, list[dict]], epoch_id: str
    ) -> tuple[list[dict], dict[str, tuple[str, str, str]]]:
        """Expose opaque gateway URIs while retaining the source mapping privately.

        Tên hiển thị mang tiền tố server để nhiều server cùng đánh số không trùng nhau;
        `mimeType`/`size` là metadata định tuyến, mọi trường tự do (name/description/title)
        bị bỏ khỏi descriptor.

        Proxy URI được cache theo (server, raw_uri, epoch) để `resources/list` lặp lại trả
        cùng handle — agent giữ URI từ lần list trước vẫn dùng được. Cache chỉ là tiện dụng:
        budget vẫn tính theo fingerprint nội dung, nên proxy ổn định không nới bound.
        """
        self._subject_of_or_deny(epoch_id)
        public: list[dict] = []
        routes: dict[str, tuple[str, str, str]] = {}
        for server_id, items in resources.items():
            for index, resource in enumerate(items):
                raw_uri = resource.get("uri")
                if not isinstance(raw_uri, str) or not raw_uri:
                    continue
                cache_key = (server_id, raw_uri, epoch_id)
                proxy_uri = self._resource_proxies.get(cache_key)
                if proxy_uri is None:
                    proxy_uri = f"gateway-resource://{secrets.token_urlsafe(24)}"
                    self._resource_proxies[cache_key] = proxy_uri
                routes[proxy_uri] = (server_id, raw_uri, epoch_id)
                descriptor = {
                    key: copy.deepcopy(value)
                    for key, value in resource.items()
                    if key in ("mimeType", "size")
                }
                descriptor["uri"] = proxy_uri
                descriptor["name"] = f"{server_id}:{index + 1}"
                public.append(descriptor)
        return public, routes

    def invalidate_resource_proxies(self, server_id: str) -> None:
        """Bỏ proxy đã cấp của một server (sau `resources/list_changed`)."""
        self._resource_proxies = {
            key: proxy for key, proxy in self._resource_proxies.items()
            if key[0] != server_id
        }

    def prune_resource_proxies(self, epoch_id: str) -> None:
        """Bỏ proxy của epoch đã đóng để không giữ handle chết."""
        self._resource_proxies = {
            key: proxy for key, proxy in self._resource_proxies.items()
            if key[2] != epoch_id
        }
    def authorize_resource_release(self, server_id: str, uri: str, serialized_result: str, epoch_id: str) -> None:
        """Authorize one fingerprinted Resource response before releasing its content."""
        subject_id = self._subject_of_or_deny(epoch_id)
        leaf = ProtectedLeaf(
            server_id=server_id,
            tool_name="resources/read",
            pointer=f"/contents/{uri}",
            value=serialized_result,
        )
        rec = self.vault.mint(subject_id, epoch_id, leaf)
        self._authorize_tokens([rec.token], epoch_id)

    # -- (1b) rewrite tools/call result (chiều về) --
    def rewrite_tool_result(
        self, result: dict, server_id: str, tool_name: str, epoch_id: str
    ) -> dict:
        """Thay protected scalar leaf trong RESULT bằng handle trước khi trả agent.

        Cùng vault/ledger/budget với rewrite_tools_list (1 budget, 0 sổ mới).
        Resolver response ({"resolved": ...}) và error KHÔNG gọi hàm này (gateway bypass).
        Trả dict mới; KHÔNG mutate input."""
        subject_id = self._subject_of_or_deny(epoch_id)
        leaves: list[ProtectedLeaf] = result_protected_leaves(
            result, server_id, tool_name, self.policy
        )
        if not leaves:
            return copy.deepcopy(result)
        new_result = copy.deepcopy(result)
        for leaf in leaves:
            handle_rec = self.vault.mint(subject_id, epoch_id, leaf)
            _set_by_pointer(new_result, leaf.pointer,
                            self._encode_handle(handle_rec.token))
        return new_result

    # -- (2) authorize + materialize --
    def _authorize_tokens(
        self, tokens: list[str], epoch_id: str
    ) -> dict[str, str]:
        """Validate + authorize (atomic) một tập handle token; trả {token: raw_value} nếu
        allow. Deny/forged/cross-subject/cross-epoch -> ExposureDenied, KHÔNG release gì.

        Đây là hàm authorization DUY NHẤT — automatic materialization VÀ explicit resolver
        cùng đi qua đây nên chia CHUNG một budget (không có hai ngân sách)."""
        subject_id = self._subject_of_or_deny(epoch_id)
        if not tokens:
            return {}
        # Tra vault + validate subject/epoch TRƯỚC khi authorize (fail-closed nếu bất kỳ
        # handle nào hỏng -> không release phần còn lại).
        recs = []
        roots: set[str] = set()
        for tok in tokens:
            # Atomic dưới lock RefVault: validate + stale-check + capture record cùng snapshot
            # -> đóng TOCTOU (mint đồng thời không chen giữa stale-check và release value).
            status, hr = self.vault.resolve_current(tok, subject_id, epoch_id)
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

        allowed, prospective = self.ledger.authorize(subject_id, epoch_id, roots)
        if not allowed:
            raise ExposureDenied(
                f"vượt bound τ={self.tau}: |prospective|={len(prospective)}",
                len(prospective),
                self.tau,
            )
        return {hr.token: hr.leaf.value for hr in recs}

    def authorize_and_materialize(
        self, args: dict, epoch_id: str
    ) -> dict:
        """Tìm mọi handle trong args (structured), authorize atomic, thay handle -> raw
        value nếu allow. Dùng cho tool THƯỜNG (automatic materialization trong args)."""
        tokens = _collect_tokens(args)
        if not tokens:
            # vẫn kiểm epoch để fail-closed nhất quán khi prevention bật.
            self._subject_of_or_deny(epoch_id)
            return copy.deepcopy(args)
        token_to_value = self._authorize_tokens(tokens, epoch_id)
        return _substitute_tokens(args, token_to_value)

    def resolve_refs(
        self, refs: list, epoch_id: str
    ) -> dict[str, str]:
        """Explicit resolver: agent truyền danh sách handle -> trả {token: raw_value} đã
        authorize (cùng budget với materialize). Deny -> ExposureDenied."""
        tokens: list[str] = []
        for r in refs:
            if _is_handle(r):
                tokens.append(r["$ref"])
            elif isinstance(r, str) and r.startswith("gwref:v1:"):
                tokens.append(r)
            elif isinstance(r, str) and (mt := _PLACEHOLDER_RE.fullmatch(r)):
                tokens.append(mt.group(1))
            else:
                raise ExposureDenied(f"ref không hợp lệ: {r!r}", 0, self.tau)
        return self._authorize_tokens(tokens, epoch_id)


# --------------------------------------------------------------------------
# helpers: JSON pointer set + token collection/substitution
# --------------------------------------------------------------------------
def _set_by_pointer(obj: dict, pointer: str, new_value: Any) -> None:
    """Set giá trị tại canonical JSON pointer (vd '/tool_id' hoặc '/_meta/checksum').
    Unescape RFC 6901 ('~1'->'/', '~0'->'~') đối xứng với _rfc6901_escape ở policy —
    key _meta namespaced kiểu 'io.modelcontextprotocol/build_id' mã hóa thành
    'io.modelcontextprotocol~1build_id' trong pointer, phải giải mã lại khi truy cập."""
    parts = [p.replace("~1", "/").replace("~0", "~")
             for p in pointer.split("/") if p != ""]
    cur: Any = obj
    for p in parts[:-1]:
        if isinstance(cur, list):
            cur = cur[int(p)]
        else:
            cur = cur[p]
    last = parts[-1]
    if isinstance(cur, list):
        cur[int(last)] = new_value
    else:
        cur[last] = new_value


def _collect_tokens(obj: Any) -> list[str]:
    """Thu mọi handle token trong args, đệ quy. Nhận CẢ structured handle (`$ref`) LẪN
    placeholder-text `[PROTECTED_REF:gwref:v1:...]` nhúng trong string — một đường xử lý
    cho cả hai representation."""
    found: list[str] = []
    if _is_handle(obj):
        found.append(obj["$ref"])
    elif isinstance(obj, str):
        found.extend(_PLACEHOLDER_RE.findall(obj))
    elif isinstance(obj, dict):
        for v in obj.values():
            found.extend(_collect_tokens(v))
    elif isinstance(obj, list):
        for v in obj:
            found.extend(_collect_tokens(v))
    return found


def _substitute_tokens(obj: Any, mapping: dict[str, str]) -> Any:
    """Thay structured handle VÀ placeholder-text bằng raw value theo mapping token->value."""
    if _is_handle(obj):
        return mapping.get(obj["$ref"], obj)
    if isinstance(obj, str):
        # placeholder có thể là cả chuỗi hoặc nhúng trong text -> thay từng match.
        def _repl(mobj):
            return mapping.get(mobj.group(1), mobj.group(0))
        return _PLACEHOLDER_RE.sub(_repl, obj)
    if isinstance(obj, dict):
        return {k: _substitute_tokens(v, mapping) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_substitute_tokens(v, mapping) for v in obj]
    return obj
