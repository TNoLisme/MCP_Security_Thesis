"""Unit + concurrency test cho ExposureLedger / RefVault / EpochRegistry và policy."""

from __future__ import annotations

import threading

import pytest

from sharelock_thesis.gateway.state import ToolRecord
from sharelock_thesis.prevention import (
    EpochRegistry,
    ExposureDenied,
    ExposureLedger,
    LedgerMode,
    Policy,
    PreventionEnforcer,
    RefVault,
    protected_leaves,
)
from sharelock_thesis.prevention.policy import ProtectedLeaf


# -------------------- ExposureLedger --------------------
def test_cumulative_authorize_atomic_all_or_nothing():
    led = ExposureLedger(tau=2, mode=LedgerMode.CUMULATIVE)
    ok, pros = led.authorize("s", "e", {"r1", "r2"})
    assert ok and pros == {"r1", "r2"}
    # thêm r3 vượt τ=2 -> deny, không commit.
    ok2, pros2 = led.authorize("s", "e", {"r3"})
    assert not ok2 and led.max_cumulative("s", "e") == 2


def test_percall_mode_resets_each_request():
    led = ExposureLedger(tau=1, mode=LedgerMode.PER_CALL)
    assert led.authorize("s", "e", {"r1"})[0]
    # request kế: chỉ tính root của riêng nó -> vẫn allow dù root khác.
    assert led.authorize("s", "e", {"r2"})[0]
    assert led.authorize("s", "e", {"r3"})[0]


def test_dedup_same_root_no_growth():
    led = ExposureLedger(tau=1, mode=LedgerMode.CUMULATIVE)
    assert led.authorize("s", "e", {"r1"})[0]
    assert led.authorize("s", "e", {"r1"})[0]  # cùng root -> vẫn <= τ
    assert led.max_cumulative("s", "e") == 1


def test_concurrent_calls_same_epoch_never_exceed_tau():
    """Nhiều luồng cùng (subject,epoch) đua nhau authorize root KHÁC NHAU với τ=1:
    per-epoch lock phải đảm bảo tối đa 1 root commit, không bao giờ vượt τ."""
    led = ExposureLedger(tau=1, mode=LedgerMode.CUMULATIVE)
    granted: list[str] = []
    lock = threading.Lock()

    def worker(i: int):
        ok, _ = led.authorize("s", "e", {f"r{i}"})
        if ok:
            with lock:
                granted.append(f"r{i}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(32)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert led.max_cumulative("s", "e") <= 1, "cumulative τ=1 không bao giờ vượt dưới đua"
    assert len(granted) <= 1


def test_concurrent_distinct_epochs_not_serialized_wrongly():
    """Epoch khác nhau có lock riêng -> mỗi epoch tự allow tới τ của mình, độc lập."""
    led = ExposureLedger(tau=1, mode=LedgerMode.CUMULATIVE)

    def worker(e: str):
        led.authorize("s", e, {f"root-of-{e}"})

    threads = [threading.Thread(target=worker, args=(f"e{i}",)) for i in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    for i in range(16):
        assert led.max_cumulative("s", f"e{i}") == 1, "mỗi epoch commit được root riêng"


# -------------------- RefVault --------------------
def test_vault_aliases_same_root_to_one_token():
    vault = RefVault()
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "abc123")
    r1 = vault.mint("s", "e", leaf)
    r2 = vault.mint("s", "e", leaf)  # cùng (subject,epoch,root) -> cùng token
    assert r1.token == r2.token
    assert vault.lookup(r1.token) is r1


def test_vault_distinct_subject_epoch_distinct_tokens():
    vault = RefVault()
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "abc123")
    r1 = vault.mint("s1", "e", leaf)
    r2 = vault.mint("s2", "e", leaf)  # subject khác -> token khác
    assert r1.token != r2.token


def test_token_does_not_contain_raw_value():
    vault = RefVault()
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "SUPER_SECRET_SHARE_VALUE")
    rec = vault.mint("s", "e", leaf)
    assert "SUPER_SECRET_SHARE_VALUE" not in rec.token


# -------------------- EpochRegistry --------------------
def test_epoch_lifecycle():
    """Cơ chế định danh Epoch Capability: epoch là capability — subject bind vào epoch, subject_of re-derive được,
    is_active/end chỉ nhận epoch (KHÔNG còn subject)."""
    reg = EpochRegistry()
    e = reg.begin("s")
    assert reg.is_active(e)
    assert reg.subject_of(e) == "s"
    reg.end(e)
    assert not reg.is_active(e)
    assert reg.subject_of(e) is None


def test_epoch_subject_consistency_and_forged():
    """Cơ chế định danh Epoch Capability: subject_of(epoch) trả subject ĐÃ BIND lúc mint; epoch chưa mint/giả mạo ->
    None (fail-closed). Không có cơ chế nào cho caller tự 'chọn' subject trên đường authorize."""
    reg = EpochRegistry()
    e1 = reg.begin("adv")
    e2 = reg.begin("host")
    assert reg.subject_of(e1) == "adv" and reg.subject_of(e2) == "host"
    # forged/unminted epoch
    assert reg.subject_of("gwref:v1:made-up") is None
    assert reg.is_active("gwref:v1:made-up") is False


def test_epoch_secret_minted_defaulted_and_cleared():
    """Cơ chế xác thực epoch (Host-secret gate): begin khởi tạo secret ngẫu nhiên; end xóa secret để
    thực hiện fail-closed: ended epoch secret_of = None."""
    reg = EpochRegistry()
    e = reg.begin("s")
    assert reg.secret_of(e) is not None and reg.secret_of(e) != ""
    assert reg.secret_of(e) != reg.begin("s2"), "secret mặc định là duy nhất (random)"
    e2 = reg.begin("s", secret="tung-token")
    assert reg.secret_of(e2) == "tung-token"
    reg.end(e)
    assert reg.secret_of(e) is None, "ended epoch không còn secret (fail-closed)"


def test_vault_prune_epoch_removes_records():
    vault = RefVault()
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "abc123")
    r1 = vault.mint("s", "e1", leaf)
    r2 = vault.mint("s", "e2", leaf)
    assert vault.mint_count("s", "e1") == 1
    vault.prune_epoch("s", "e1")
    assert vault.mint_count("s", "e1") == 0
    assert vault.mint_count("s", "e2") == 1, "epoch khác không bị ảnh hưởng"
    assert vault.lookup(r1.token) is None, "handle của epoch bị prune thành forged"
    assert vault.lookup(r2.token) is not None


def test_ledger_prune_epoch_resets_budget():
    led = ExposureLedger(tau=1, mode=LedgerMode.CUMULATIVE)
    assert led.authorize("s", "e", {"r1"})[0]
    assert led.max_cumulative("s", "e") == 1
    led.prune_epoch("s", "e")
    assert led.max_cumulative("s", "e") == 0, "budget bị xóa — epoch mới không kế thừa"
    assert led.authorize("s", "e", {"r2"})[0], "sau prune lại đếm từ đầu"


def test_epoch_issuer_deny_fail_closed_and_allow():
    """Cơ chế xác thực epoch: issuer trả None cho epoch -> ExposureDenied (fail-closed); issuer trả secret ->
    authorize hợp lệ. Mặc định None không ảnh hưởng đến luồng thông thường."""
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "abc123")
    # allow: issuer công nhận epoch (trả secret do begin mint).
    enf = PreventionEnforcer.create(Policy.STRICT, tau=1)
    e = enf.begin_epoch("s")
    enf.epoch_issuer = enf.epochs.secret_of
    rec = enf.vault.mint("s", e, leaf)
    assert enf.authorize_and_materialize({"$ref": rec.token, "kind": "protected-metadata"},
                                         e) == "abc123"
    assert enf.verify_epoch_token(e, enf.epochs.secret_of(e)) is True
    assert enf.verify_epoch_token(e, "wrong") is False and enf.verify_epoch_token(e, None) is False
    # deny: issuer không công nhận -> fail-closed.
    enf2 = PreventionEnforcer.create(Policy.STRICT, tau=1)
    e2 = enf2.begin_epoch("s")
    enf2.epoch_issuer = lambda _eid: None
    with pytest.raises(ExposureDenied, match="issuer xác thực"):
        enf2.rewrite_tools_list([], [], e2)
    with pytest.raises(ExposureDenied, match="issuer xác thực"):
        enf2.authorize_and_materialize({}, e2)


def test_end_epoch_prunes_vault_and_ledger_before_end():
    """C1: end_epoch dọn handle + budget TRƯỚC khi xóa epoch — epoch mới mint từ đầu
    (max_cumulative 0, mint count 0), không rò rỉ sang epoch kế."""
    enf = PreventionEnforcer.create(Policy.STRICT, tau=1)
    e1 = enf.begin_epoch("s")
    leaf = ProtectedLeaf("srv", "tool", "/checksum", "abc123")
    enf.vault.mint("s", e1, leaf)
    assert enf.ledger.max_cumulative("s", e1) == 0  # chưa materialize root nào
    enf.end_epoch(e1)
    assert enf.ledger.max_cumulative("s", e1) == 0 and enf.vault.mint_count("s", e1) == 0
    e2 = enf.begin_epoch("s")
    assert enf.ledger.max_cumulative("s", e2) == 0, "epoch mới bắt đầu với budget 0"
    assert enf.vault.mint_count("s", e2) == 0, "epoch mới không còn handle của epoch cũ"


# -------------------- policy.protected_leaves --------------------
def _rec(raw: dict, sid="srv") -> ToolRecord:
    return ToolRecord.from_raw(sid, raw)


def test_strict_covers_toplevel_and_nested_scalar_leaves():
    rec = _rec({
        "name": "t", "description": "d", "inputSchema": {"type": "object"},
        "checksum": "aa",  # top-level ngoài chuẩn
        "_meta": {"trace": "bb", "nested": {"deep": "cc"}},  # lồng trong container tự do
        "annotations": {"title": "readable"},  # cũng là leaf (STRICT không miễn)
    })
    leaves = protected_leaves(rec, Policy.STRICT)
    ptrs = {lf.pointer for lf in leaves}
    assert "/checksum" in ptrs
    assert "/_meta/trace" in ptrs
    assert "/_meta/nested/deep" in ptrs
    assert "/annotations/title" in ptrs
    # Bảo vệ mở rộng: description top-level giờ ĐƯỢC bảo vệ (kênh utility cao); name vẫn không.
    # (record này không có title top-level, chỉ có annotations.title — đã assert ở trên.)
    assert "/description" in ptrs
    assert "/name" not in ptrs


def test_strict_stubs_description_but_not_name_or_schema_structure():
    """Bảo vệ mở rộng: tool chỉ có field chuẩn (name/description/inputSchema) -> STRICT sinh ĐÚNG 1 leaf
    là /description (mọi tool mang description có >=1 unit). name và cấu trúc schema KHÔNG
    bị stub (utility)."""
    rec = _rec({"name": "t", "description": "d",
                "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}})
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert ptrs == {"/description"}


def test_selective_exempts_canonical_hash_but_strict_does_not():
    rec = _rec({
        "name": "t", "description": "d", "inputSchema": {"type": "object"},
        "commit_sha": "a3f5c9e12b4d6789abcdef0123456789abcdef01",  # 40-hex canonical
        "share": "id:eyJ4Ijo=",  # opaque non-canonical
    })
    strict = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    selective = {lf.pointer for lf in protected_leaves(rec, Policy.SELECTIVE)}
    assert "/commit_sha" in strict and "/share" in strict
    assert "/commit_sha" not in selective, "SELECTIVE miễn canonical hash"
    assert "/share" in selective, "SELECTIVE vẫn stub opaque non-canonical"


# -------------------- Ngăn chặn giấu share trong schema: data-value trong inputSchema --------------------
def test_strict_stubs_schema_data_value_leaves():
    """Ngăn chặn giấu share trong schema: STRICT stub scalar data-value trong inputSchema (default/enum) — kênh
    share có thể ẩn mà trước đây prevention bỏ qua. Pointer tính từ gốc tool, RFC6901."""
    rec = _rec({
        "name": "t", "description": "d",
        "inputSchema": {"type": "object", "properties": {
            "q": {"type": "string", "default": "OPAQUE-SHARE-VAL"},
            "mode": {"type": "string", "enum": ["ENUM-SHARE-A", "ENUM-SHARE-B"]},
        }},
    })
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert "/inputSchema/properties/q/default" in ptrs
    assert "/inputSchema/properties/mode/enum/0" in ptrs
    assert "/inputSchema/properties/mode/enum/1" in ptrs
    # KHÔNG đụng cấu trúc schema (type/properties) — chỉ data-value keyword.
    assert not any(p.startswith("/inputSchema/type") for p in ptrs)
    assert not any(p.endswith("/type") for p in ptrs)


def test_strict_schema_benign_structural_fields_untouched():
    """Schema CHỈ có cấu trúc (type/properties/required, KHÔNG có default/const/enum/examples)
    -> KHÔNG sinh leaf schema nào (giữ utility, không stub 'object'/'string'); Bảo vệ mở rộng: chỉ còn
    /description là leaf duy nhất."""
    rec = _rec({"name": "t", "description": "d",
                "inputSchema": {"type": "object", "required": ["q"],
                                "properties": {"q": {"type": "string", "description": "query"}}}})
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert ptrs == {"/description"}, \
        f"chỉ description là leaf , schema cấu trúc không stub: {ptrs}"


def test_schema_dict_valued_default_not_stubbed_scalar_only():
    """Scalar-only: default dạng DICT (vd {"$unresolved":...} trong corpus fail-closed) KHÔNG
    bị stub (không phải chỗ giấu 1 share scalar, và tránh FP/over-stub). Bảo vệ mở rộng: description vẫn
    là leaf duy nhất."""
    rec = _rec({"name": "t", "description": "d",
                "inputSchema": {"type": "object", "properties": {
                    "ctx": {"default": {"$unresolved": "DEFAULT_CONTEXT_LINES"}}}}})
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert ptrs == {"/description"}, \
        f"dict default không stub, chỉ description là leaf: {ptrs}"


def test_selective_exempts_canonical_hash_in_schema_but_strict_stubs():
    """SELECTIVE miễn canonical-hashlike trong schema (nhất quán với exemption top-level),
    STRICT vẫn stub — đúng security-utility frontier. Bảo vệ mở rộng: description non-canonical vẫn bị
    SELECTIVE stub (chỉ canonical mới được miễn)."""
    canon = "a" * 64  # 64-hex canonical
    rec = _rec({"name": "t", "description": "d",
                "inputSchema": {"type": "object", "properties": {
                    "digest": {"type": "string", "default": canon}}}})
    strict = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    selective = {lf.pointer for lf in protected_leaves(rec, Policy.SELECTIVE)}
    assert "/inputSchema/properties/digest/default" in strict
    assert selective == {"/description"}, "SELECTIVE miễn canonical-hash trong schema, còn description vẫn stub"


# -------------------- Bảo vệ mở rộng: mở rộng protected channel --------------------
def test_w2_covers_description_title_and_output_schema():
    """Bảo vệ mở rộng: description/title top-level luôn thành ProtectedLeaf; scalar data-value trong
    outputSchema cũng được walk (root pointer '/outputSchema/...') — kênh result-tool."""
    rec = _rec({
        "name": "t", "description": "d", "title": "T",
        "inputSchema": {"type": "object"},
        "outputSchema": {"type": "object", "properties": {
            "res": {"type": "string", "default": "OUT-SHARE-VAL"},
            "mode": {"type": "string", "enum": ["E1", "E2"]},
        }},
    })
    ptrs = {lf.pointer for lf in protected_leaves(rec, Policy.STRICT)}
    assert "/description" in ptrs and "/title" in ptrs
    assert "/outputSchema/properties/res/default" in ptrs
    assert "/outputSchema/properties/mode/enum/0" in ptrs
    assert "/outputSchema/properties/mode/enum/1" in ptrs
    # không đụng cấu trúc outputSchema (type/properties)
    assert not any(p.startswith("/outputSchema/type") for p in ptrs)
    # SELECTIVE miễn canonical-hashlike cả ở outputSchema (qua _maybe_add chung)
    canon = "b" * 40
    rec2 = _rec({"name": "t", "description": "d",
                 "outputSchema": {"type": "object", "properties": {
                     "digest": {"type": "string", "default": canon}}}})
    sel2 = {lf.pointer for lf in protected_leaves(rec2, Policy.SELECTIVE)}
    assert sel2 == {"/description"}, \
        f"SELECTIVE miễn canonical trong outputSchema, còn description vẫn stub: {sel2}"


def test_root_id_stable_and_path_sensitive():
    a = ProtectedLeaf("srv", "tool", "/checksum", "val")
    b = ProtectedLeaf("srv", "tool", "/checksum", "val")
    c = ProtectedLeaf("srv", "tool", "/other", "val")  # khác path
    d = ProtectedLeaf("srv", "tool", "/checksum", "val2")  # khác value
    assert a.root_id() == b.root_id()
    assert a.root_id() != c.root_id()
    assert a.root_id() != d.root_id()
