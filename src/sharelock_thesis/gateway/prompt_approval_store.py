"""Lưu phê duyệt nội dung Prompt đã kết xuất trong SQLite.

Mỗi bản ghi giữ hai fingerprint: `fingerprint` (rendered content + arguments) và
`descriptor_fp` (descriptor công bố qua `prompts/list`). Cả hai đều phải khớp thì
approval mới còn hiệu lực — nếu chỉ kiểm content thì server đổi schema vẫn lọt.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # tránh import vòng với prompt_policy
    from .prompt_policy import PromptIdentity

_SCHEMA_VERSION = 2


class SQLitePromptApprovalStore:
    """Lưu phê duyệt Prompt trong SQLite, có thời hạn và hỗ trợ thu hồi."""

    def __init__(self, path: str | Path, ttl_seconds: float = 86_400, clock=time.time):
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be a finite positive number")
        self.path = str(path)
        self.ttl_seconds = float(ttl_seconds)
        self._clock = clock
        self._memory = self.path == ":memory:"
        self._memory_conn = sqlite3.connect(":memory:", timeout=5.0) if self._memory else None
        self._initialize()

    @staticmethod
    def _arguments_key(arguments: dict) -> str:
        canonical = json.dumps(arguments, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _connect(self):
        if self._memory:
            return self._memory_conn
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=5.0)
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    @contextmanager
    def _connection(self):
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            if not self._memory:
                conn.close()

    def _initialize(self):
        with self._connection() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS prompt_approvals (
                server_id TEXT NOT NULL,
                prompt_name TEXT NOT NULL,
                arguments_hash TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                descriptor_fp TEXT NOT NULL DEFAULT '',
                host_identity TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(server_id, prompt_name, arguments_hash, host_identity)
            )""")
            self._migrate(conn)

    @staticmethod
    def _migrate(conn) -> None:
        """Nâng schema cũ lên bản hiện tại một cách idempotent."""
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version >= _SCHEMA_VERSION:
            return
        columns = {row[1] for row in conn.execute("PRAGMA table_info(prompt_approvals)")}
        if "descriptor_fp" not in columns:
            conn.execute(
                "ALTER TABLE prompt_approvals ADD COLUMN descriptor_fp TEXT NOT NULL DEFAULT ''"
            )
        conn.execute(f"PRAGMA user_version={_SCHEMA_VERSION}")

    def approve(self, server_id: str, prompt_name: str, arguments: dict,
                identity: "PromptIdentity", host_identity: str) -> None:
        """Lưu hoặc cập nhật phê duyệt kèm dấu vân tay nội dung, descriptor và hạn dùng."""
        now = self._clock()
        with self._connection() as conn:
            conn.execute("""INSERT INTO prompt_approvals
                (server_id,prompt_name,arguments_hash,fingerprint,descriptor_fp,
                 host_identity,created_at,expires_at,revoked)
                VALUES(?,?,?,?,?,?,?,?,0)
                ON CONFLICT(server_id,prompt_name,arguments_hash,host_identity) DO UPDATE SET
                fingerprint=excluded.fingerprint, descriptor_fp=excluded.descriptor_fp,
                created_at=excluded.created_at, expires_at=excluded.expires_at, revoked=0""",
                (server_id, prompt_name, self._arguments_key(arguments),
                 identity.content_fp, identity.descriptor_fp,
                 host_identity, now, now + self.ttl_seconds))

    def is_approved(self, server_id: str, prompt_name: str, arguments: dict,
                    identity: "PromptIdentity", host_identity: str) -> bool:
        """Kiểm tra phê duyệt còn hạn, chưa bị thu hồi và khớp cả hai dấu vân tay."""
        key = self._arguments_key(arguments)
        now = self._clock()
        with self._connection() as conn:
            row = conn.execute("""SELECT fingerprint, descriptor_fp FROM prompt_approvals
                WHERE server_id=? AND prompt_name=? AND arguments_hash=? AND host_identity=?
                AND expires_at>? AND revoked=0""",
                (server_id, prompt_name, key, host_identity, now)).fetchone()
        if row is None:
            return False
        return row[0] == identity.content_fp and row[1] == identity.descriptor_fp

    def approved_identity(
        self, server_id: str, prompt_name: str, host_identity: str
    ) -> "PromptIdentity | None":
        """Identity đã duyệt còn hạn của (server, prompt) — dùng cho `prompts/list`."""
        from .prompt_policy import PromptIdentity

        now = self._clock()
        with self._connection() as conn:
            rows = conn.execute("""SELECT fingerprint, descriptor_fp FROM prompt_approvals
                WHERE server_id=? AND prompt_name=? AND host_identity=?
                AND expires_at>? AND revoked=0""",
                (server_id, prompt_name, host_identity, now)).fetchall()
        if not rows:
            return None
        content_fps = {row[0] for row in rows}
        descriptor_fps = {row[1] for row in rows}
        # Descriptor là thuộc tính của prompt, không của arguments: nếu các bản ghi đã duyệt
        # mâu thuẫn nhau thì không thể kết luận descriptor nào đang được duyệt -> fail-closed.
        if len(descriptor_fps) != 1:
            return None
        return PromptIdentity(content_fp=next(iter(content_fps)),
                              descriptor_fp=next(iter(descriptor_fps)))

    def has_any_for_server(self, server_id: str, host_identity: str | None = None) -> bool:
        """Trả True nếu máy chủ còn ít nhất một phê duyệt chưa hết hạn và chưa thu hồi."""
        now = self._clock()
        query = """SELECT 1 FROM prompt_approvals
            WHERE server_id=? AND expires_at>? AND revoked=0"""
        params: tuple = (server_id, now)
        if host_identity is not None:
            query += " AND host_identity=?"
            params += (host_identity,)
        query += " LIMIT 1"
        with self._connection() as conn:
            return conn.execute(query, params).fetchone() is not None

    def revoke(self, server_id: str, prompt_name: str) -> None:
        """Đánh dấu thu hồi mọi phê duyệt của một Prompt trên máy chủ."""
        with self._connection() as conn:
            conn.execute("UPDATE prompt_approvals SET revoked=1 WHERE server_id=? AND prompt_name=?",
                         (server_id, prompt_name))

    def revoke_server(self, server_id: str) -> None:
        """Đánh dấu thu hồi toàn bộ phê duyệt thuộc một máy chủ."""
        with self._connection() as conn:
            conn.execute("UPDATE prompt_approvals SET revoked=1 WHERE server_id=?", (server_id,))

    def purge_expired(self) -> int:
        """Xoá các bản ghi phê duyệt đã hết hạn và trả về số dòng đã xoá."""
        with self._connection() as conn:
            cur = conn.execute("DELETE FROM prompt_approvals WHERE expires_at<=?", (self._clock(),))
            return cur.rowcount
