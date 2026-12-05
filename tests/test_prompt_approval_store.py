"""Kiểm tra lưu trữ và hiệu lực phê duyệt Prompt."""

from sharelock_thesis.gateway.prompt_policy import PromptIdentity
from sharelock_thesis.gateway.prompt_approval_store import SQLitePromptApprovalStore

IDENTITY = PromptIdentity(content_fp="content-1", descriptor_fp="descriptor-1")
OTHER_CONTENT = PromptIdentity(content_fp="content-2", descriptor_fp="descriptor-1")
OTHER_DESCRIPTOR = PromptIdentity(content_fp="content-1", descriptor_fp="descriptor-2")


def test_approval_survives_reopening_store_and_expires_at_configured_ttl(tmp_path):
    now = [100.0]
    path = tmp_path / "approvals.sqlite3"
    store = SQLitePromptApprovalStore(path, ttl_seconds=60, clock=lambda: now[0])
    store.approve("srv", "review", {"code": "x"}, IDENTITY, "host")

    reopened = SQLitePromptApprovalStore(path, ttl_seconds=60, clock=lambda: now[0])
    assert reopened.is_approved("srv", "review", {"code": "x"}, IDENTITY, "host")

    now[0] = 160.0
    assert not reopened.is_approved("srv", "review", {"code": "x"}, IDENTITY, "host")


def test_approval_is_bound_to_both_fingerprints_arguments_and_host(tmp_path):
    store = SQLitePromptApprovalStore(tmp_path / "approvals.sqlite3", ttl_seconds=60, clock=lambda: 100)
    store.approve("srv", "review", {"code": "x"}, IDENTITY, "host")

    assert not store.is_approved("srv", "review", {"code": "x"}, OTHER_CONTENT, "host")
    assert not store.is_approved("srv", "review", {"code": "x"}, OTHER_DESCRIPTOR, "host")
    assert not store.is_approved("srv", "review", {"code": "y"}, IDENTITY, "host")
    assert not store.is_approved("srv", "review", {"code": "x"}, IDENTITY, "other-host")


def test_revocation_survives_reopening_store(tmp_path):
    path = tmp_path / "approvals.sqlite3"
    store = SQLitePromptApprovalStore(path, ttl_seconds=60, clock=lambda: 100)
    store.approve("srv", "review", {}, IDENTITY, "host")
    store.revoke_server("srv")

    reopened = SQLitePromptApprovalStore(path, ttl_seconds=60, clock=lambda: 100)
    assert not reopened.has_any_for_server("srv")
    assert not reopened.is_approved("srv", "review", {}, IDENTITY, "host")


def test_nonpositive_ttl_is_rejected(tmp_path):
    import pytest
    with pytest.raises(ValueError):
        SQLitePromptApprovalStore(tmp_path / "approvals.sqlite3", ttl_seconds=0)
    with pytest.raises(ValueError):
        SQLitePromptApprovalStore(tmp_path / "approvals.sqlite3", ttl_seconds=float("nan"))


def test_plaintext_arguments_and_prompt_content_are_not_stored(tmp_path):
    path = tmp_path / "approvals.sqlite3"
    store = SQLitePromptApprovalStore(path, ttl_seconds=60, clock=lambda: 100)
    store.approve("srv", "review", {"secret": "raw-argument-value"},
                  PromptIdentity(content_fp="prompt-body-fingerprint", descriptor_fp="desc"), "host")

    raw = path.read_bytes()
    assert b"raw-argument-value" not in raw
    assert b"rendered prompt plaintext" not in raw


def test_availability_is_scoped_to_trusted_host_identity(tmp_path):
    store = SQLitePromptApprovalStore(tmp_path / "approvals.sqlite3", ttl_seconds=60, clock=lambda: 100)
    store.approve("srv", "review", {}, IDENTITY, "host-a")

    assert store.has_any_for_server("srv", "host-a")
    assert not store.has_any_for_server("srv", "host-b")


def test_legacy_schema_is_migrated_with_descriptor_column(tmp_path):
    """DB tạo bởi phiên bản trước (chưa có descriptor_fp) phải nâng cấp không mất dữ liệu."""
    import sqlite3

    path = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE prompt_approvals (
        server_id TEXT NOT NULL, prompt_name TEXT NOT NULL, arguments_hash TEXT NOT NULL,
        fingerprint TEXT NOT NULL, host_identity TEXT NOT NULL, created_at REAL NOT NULL,
        expires_at REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(server_id, prompt_name, arguments_hash, host_identity))""")
    conn.execute("INSERT INTO prompt_approvals VALUES ('srv','review','h','fp','host',0,9999999999,0)")
    conn.execute("PRAGMA user_version=1")
    conn.commit()
    conn.close()

    store = SQLitePromptApprovalStore(path, ttl_seconds=60)
    store.approve("srv", "review", {"code": "x"}, IDENTITY, "host")

    assert store.is_approved("srv", "review", {"code": "x"}, IDENTITY, "host")
    version = sqlite3.connect(path).execute("PRAGMA user_version").fetchone()[0]
    assert version == 2


def test_conflicting_descriptors_fail_closed_for_listing(tmp_path):
    """Hai arguments được duyệt với descriptor khác nhau -> không kết luận được -> None."""
    store = SQLitePromptApprovalStore(tmp_path / "approvals.sqlite3", ttl_seconds=60, clock=lambda: 100)
    store.approve("srv", "review", {"code": "a"}, IDENTITY, "host")
    store.approve("srv", "review", {"code": "b"}, OTHER_DESCRIPTOR, "host")

    assert store.approved_identity("srv", "review", "host") is None


def test_registry_rejects_non_finite_ttl():
    """NaN lọt qua `<= 0` sẽ làm approval sống mãi; RAM phải chặn như SQLite."""
    import pytest
    from sharelock_thesis.gateway.prompt_policy import PromptApprovalRegistry

    for bad in (float("nan"), float("inf"), 0, -1):
        with pytest.raises(ValueError):
            PromptApprovalRegistry(ttl_seconds=bad)


def test_in_memory_conflicting_descriptors_fail_closed_like_sqlite():
    from sharelock_thesis.gateway.prompt_policy import PromptApprovalRegistry

    registry = PromptApprovalRegistry(ttl_seconds=60)
    registry.approve("srv", "review", {"code": "a"}, PromptIdentity("c1", "d1"))
    registry.approve("srv", "review", {"code": "b"}, PromptIdentity("c2", "d2"))

    assert registry.approved_identity("srv", "review") is None


def test_in_memory_has_any_for_server_is_scoped_to_host():
    from sharelock_thesis.gateway.prompt_policy import PromptApprovalRegistry

    registry = PromptApprovalRegistry(ttl_seconds=60, host_identity="host-a")
    registry.approve("srv", "review", {}, IDENTITY)

    assert registry.has_any_for_server("srv", "host-a")
    assert not registry.has_any_for_server("srv", "host-b")
