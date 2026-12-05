"""Exact-content and descriptor approval cho MCP Prompts.

Approval phủ hai đối tượng tách biệt mà agent đều nhìn thấy:
  - `content_fp`: rendered result + arguments của một invocation cụ thể;
  - `descriptor_fp`: descriptor mà `prompts/list` công bố (name + arguments schema).

Tách hai hash là bắt buộc: nếu chỉ bind rendered result thì server có thể đổi
`arguments[].description` sau khi đã được duyệt và dùng nó làm kênh rò dữ liệu lặp lại —
rendered result không đổi nên fingerprint không đổi và approval không bao giờ bị thu hồi.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import dataclass, field

from .prompt_approval_store import SQLitePromptApprovalStore


class PromptDenied(Exception):
    """Báo lỗi khi nội dung Prompt chưa được host tin cậy phê duyệt."""


@dataclass(frozen=True)
class PromptIdentity:
    """Cặp fingerprint mà trusted host phải duyệt trước khi Prompt được dùng."""

    content_fp: str
    descriptor_fp: str


def _canonical(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sha256(payload: dict) -> str:
    return hashlib.sha256(_canonical(payload)).hexdigest()


def descriptor_fingerprint(server_id: str, prompt_name: str, descriptor: dict) -> str:
    """Fingerprint của đúng descriptor sẽ công bố cho agent (bỏ qua field không publish)."""
    return _sha256({
        "server_id": server_id,
        "prompt_name": prompt_name,
        "descriptor": descriptor,
    })


def content_fingerprint(
    server_id: str, prompt_name: str, arguments: dict, result: dict
) -> str:
    """Tính dấu vân tay từ máy chủ, tên Prompt, tham số và kết quả đã kết xuất."""
    return _sha256({
        "server_id": server_id,
        "prompt_name": prompt_name,
        "arguments": arguments,
        "result": result,
    })


def build_identity(
    server_id: str, prompt_name: str, arguments: dict, descriptor: dict, result: dict
) -> PromptIdentity:
    """Tạo cặp dấu vân tay cho nội dung và descriptor của Prompt."""
    return PromptIdentity(
        content_fp=content_fingerprint(server_id, prompt_name, arguments, result),
        descriptor_fp=descriptor_fingerprint(server_id, prompt_name, descriptor),
    )


@dataclass
class PromptApprovalRegistry:
    """Lưu approval theo (host, server, prompt, arguments); mỗi entry giữ cả hai fingerprint.

    `host_identity` nằm trong khóa ở cả hai backend (RAM và SQLite) để hành vi đối xứng:
    approval do trusted host A cấp không được host B chấp nhận.
    """

    _approved: dict[tuple[str, str, str, str], tuple[PromptIdentity, float]] = field(
        default_factory=dict
    )
    store: SQLitePromptApprovalStore | None = None
    host_identity: str = "local-trusted-host"
    ttl_seconds: float = 86_400

    def __post_init__(self):
        # NaN lọt qua `<= 0` (mọi so sánh với NaN đều False) và làm `expires_at <= now`
        # cũng False -> approval sống mãi. SQLite đã chặn bằng isfinite; RAM phải đồng bộ.
        if not math.isfinite(self.ttl_seconds) or self.ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a finite positive number")
        if self.store is not None:
            self.store.ttl_seconds = float(self.ttl_seconds)

    def approve(
        self,
        server_id: str,
        prompt_name: str,
        arguments: dict,
        identity: PromptIdentity,
        host_identity: str | None = None,
    ) -> None:
        """Ghi nhận phê duyệt cho cặp `(server_id, prompt_name, arguments)` theo host."""
        host = host_identity or self.host_identity
        if self.store is not None:
            self.store.approve(server_id, prompt_name, arguments, identity, host)
            return
        self._approved[(host, server_id, prompt_name, self._arguments_key(arguments))] = (
            identity,
            time.time() + self.ttl_seconds,
        )

    def is_approved(
        self,
        server_id: str,
        prompt_name: str,
        arguments: dict,
        identity: PromptIdentity,
        host_identity: str | None = None,
    ) -> bool:
        """Kiểm tra phê duyệt còn hạn và khớp chính xác dấu vân tay nội dung lẫn descriptor."""
        host = host_identity or self.host_identity
        if self.store is not None:
            return self.store.is_approved(server_id, prompt_name, arguments, identity, host)
        key = (host, server_id, prompt_name, self._arguments_key(arguments))
        stored = self._approved.get(key)
        if stored is None:
            return False
        approved, expires_at = stored
        if expires_at <= time.time():
            self._approved.pop(key, None)
            return False
        return approved == identity

    def approved_identity(
        self, server_id: str, prompt_name: str, host_identity: str | None = None
    ) -> PromptIdentity | None:
        """Identity đã duyệt còn hạn của một (server, prompt) bất kỳ arguments nào.

        Dùng cho `prompts/list`: chỉ để quyết định CÓ công bố descriptor hay không; việc
        cấp quyền thật vẫn do `is_approved` kiểm ở `prompts/get` với đúng arguments.

        Descriptor là thuộc tính của Prompt chứ không của arguments: nếu các approval còn
        hạn mâu thuẫn descriptor, không kết luận được descriptor nào đang được duyệt ->
        trả None (fail-closed), cùng quy tắc với backend SQLite.
        """
        host = host_identity or self.host_identity
        if self.store is not None:
            return self.store.approved_identity(server_id, prompt_name, host)
        now = time.time()
        identities = [
            identity for key, (identity, expires_at) in self._approved.items()
            if key[0] == host and key[1] == server_id and key[2] == prompt_name
            and expires_at > now
        ]
        if not identities:
            return None
        descriptor_fps = {identity.descriptor_fp for identity in identities}
        if len(descriptor_fps) != 1:
            return None
        return identities[0]

    def has_any_for_server(
        self, server_id: str, host_identity: str | None = None
    ) -> bool:
        """Có approval còn hạn nào của server này không (dùng cho test/telemetry)."""
        host = host_identity or self.host_identity
        if self.store is not None:
            return self.store.has_any_for_server(server_id, host)
        now = time.time()
        return any(key[0] == host and key[1] == server_id and expires > now
                   for key, (_identity, expires) in self._approved.items())

    def revoke(self, server_id: str, prompt_name: str) -> None:
        """Thu hồi mọi phê duyệt hiện có của một Prompt trên máy chủ."""
        if self.store is not None:
            self.store.revoke(server_id, prompt_name)
            return
        self._approved = {
            key: value for key, value in self._approved.items()
            if key[1:3] != (server_id, prompt_name)
        }

    def revoke_server(self, server_id: str) -> None:
        """Thu hồi toàn bộ phê duyệt của một máy chủ."""
        if self.store is not None:
            self.store.revoke_server(server_id)
            return
        self._approved = {
            key: value for key, value in self._approved.items() if key[1] != server_id
        }

    @staticmethod
    def _arguments_key(arguments: dict) -> str:
        return json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
