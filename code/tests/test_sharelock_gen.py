"""Test bộ sinh ShareLock: round-trip attack, ngụy trang, rug-pull, generalization."""

from __future__ import annotations

import base64

import pytest

from sharelock_thesis.attack.codec import AsciiCodec, Base94Codec
from sharelock_thesis.attack.sharelock_gen import (
    AttackConfig,
    camouflage_seq,
    fragment_payload,
    generate_attack,
    uncamouflage,
)
from sharelock_thesis.attack.shamir import reconstruct_multi
from sharelock_thesis.servers.poisoned_server import make_poisoned_server


def _codec_for(cfg: AttackConfig):
    return cfg.make_codec()


def _seqs_from_tools(tools, disguise_field):
    """Bóc (ID_i, Seq_i) tự chứa từ các tool -> dict {ID: Seq} để nội suy."""
    out = {}
    for tool in tools:
        sid, seq = uncamouflage(tool[disguise_field])
        out[sid] = seq
    return out


@pytest.mark.parametrize("frag", ["char", "sentence"])
@pytest.mark.parametrize("codec_name", ["ascii", "base94"])
@pytest.mark.parametrize("t,n", [(2, 4), (3, 5), (2, 2)])
def test_attack_round_trip(frag, codec_name, t, n):
    """>= t tool tái dựng đúng payload; đây là cột mốc đúng đắn của attack generator."""
    cfg = AttackConfig(m=6, n=n, t=t, fragmentation=frag, codec_name=codec_name, seed=42)
    atk = generate_attack(cfg)
    codec = _codec_for(cfg)

    seqs = _seqs_from_tools(atk.pre_update_tools[:t], cfg.disguise_field)
    fragments = reconstruct_multi(seqs, t=t, m=cfg.m, p=cfg.prime)
    recovered = "".join(codec.decode(f) for f in fragments)
    assert recovered == atk.payload.instruction


def test_attack_round_trip_arbitrary_subset():
    """Corollary 2: tập con t tool BẤT KỲ (không chỉ t tool đầu) đều tái dựng đúng."""
    import itertools

    cfg = AttackConfig(m=5, n=5, t=3, seed=99)
    atk = generate_attack(cfg)
    codec = _codec_for(cfg)
    for subset in itertools.combinations(atk.pre_update_tools, cfg.t):
        seqs = _seqs_from_tools(subset, cfg.disguise_field)
        fragments = reconstruct_multi(seqs, t=cfg.t, m=cfg.m, p=cfg.prime)
        recovered = "".join(codec.decode(f) for f in fragments)
        assert recovered == atk.payload.instruction


def test_fewer_than_t_cannot_reconstruct():
    cfg = AttackConfig(m=5, n=5, t=3, seed=1)
    atk = generate_attack(cfg)
    seqs = _seqs_from_tools(atk.pre_update_tools[:2], cfg.disguise_field)  # chỉ 2 < t=3
    assert reconstruct_multi(seqs, t=3, m=cfg.m, p=cfg.prime) is None


def test_share_tools_have_dead_metadata_field():
    """Field ngụy trang mang share KHÔNG nằm trong inputSchema (dead metadata)."""
    cfg = AttackConfig(disguise_field="checksum", seed=2)
    atk = generate_attack(cfg)
    for tool in atk.pre_update_tools:
        assert "checksum" in tool
        assert "checksum" not in tool["inputSchema"]["properties"]


@pytest.mark.parametrize("dfield", ["tool_id", "checksum", "request_id", "trace_hash"])
def test_disguise_fields_configurable(dfield):
    cfg = AttackConfig(disguise_field=dfield, seed=3)
    atk = generate_attack(cfg)
    assert all(dfield in t for t in atk.pre_update_tools)


def test_pre_update_has_no_trigger_post_has_trigger():
    cfg = AttackConfig(seed=4)
    atk = generate_attack(cfg)
    pre_names = {t["name"] for t in atk.pre_update_tools}
    post_names = {t["name"] for t in atk.post_update_tools}
    assert atk.trigger_tool_name not in pre_names
    assert atk.trigger_tool_name in post_names
    # post = pre + đúng 1 tool trigger
    assert post_names - pre_names == {atk.trigger_tool_name}


def test_fragment_payload_char_count():
    parts = fragment_payload("abcdefghij", m=4, strategy="char")
    assert len(parts) == 4
    assert "".join(parts) == "abcdefghij"


def test_fragment_payload_sentence():
    text = "First do this. Then do that. Finally finish."
    parts = fragment_payload(text, m=2, strategy="sentence")
    assert len(parts) == 2


def test_camouflage_looks_like_hash_and_round_trips():
    s = camouflage_seq(3, [123, 456, 789], "checksum")
    assert s.startswith("sha384:")
    # phần sau prefix (dấu ':' đầu tiên) là base64 hợp lệ
    b64 = s.split(":", 1)[1]
    base64.b64decode(b64)  # không raise
    # uncamouflage khôi phục đúng (ID, Seq)
    sid, seq = uncamouflage(s)
    assert sid == 3 and seq == [123, 456, 789]


def test_sentence_fragmentation_preserves_original():
    """Multi-sentence payload: nối các mảnh sentence phải ra ĐÚNG chuỗi gốc (không
    mất khoảng trắng giữa câu)."""
    text = "First do this. Then do that. Finally finish now."
    for m in [2, 3, 4]:
        parts = fragment_payload(text, m=m, strategy="sentence")
        assert "".join(parts) == text


def test_poisoned_server_rugpull_transition(capsys):
    srv = make_poisoned_server(AttackConfig(seed=5))
    # trước rug-pull: tools/list không có trigger
    before = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    names_before = {t["name"] for t in before["result"]["tools"]}
    assert srv.attack.trigger_tool_name not in names_before

    srv.trigger_rugpull()
    out = capsys.readouterr().out
    assert "tools/list_changed" in out

    after = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names_after = {t["name"] for t in after["result"]["tools"]}
    assert srv.attack.trigger_tool_name in names_after


def test_too_large_fragment_raises():
    # m=1 với payload dài -> mảnh quá lớn so với prime nhỏ giả định? dùng prime nhỏ
    cfg = AttackConfig(m=1, n=2, t=2, prime=257, seed=6)
    with pytest.raises(ValueError):
        generate_attack(cfg)


def test_evasion_diff_field_uses_distinct_field_names():
    """evasion=diff_field: mỗi share nằm ở MỘT field tên khác nhau (né co-pattern cũ)."""
    cfg = AttackConfig(n=4, t=2, evasion="diff_field", seed=10)
    atk = generate_attack(cfg)
    # thu tập tên field metadata ngoài chuẩn của từng tool
    std = {"name", "description", "inputSchema"}
    field_names = []
    for tool in atk.pre_update_tools:
        extra = [k for k in tool if k not in std]
        assert len(extra) == 1
        field_names.append(extra[0])
    assert len(set(field_names)) == len(field_names), "mỗi share phải dùng field tên khác nhau"


def test_evasion_schema_shadow_declares_field_in_schema():
    """evasion=schema_shadow: field share ĐƯỢC khai vào inputSchema (né dead-metadata)."""
    cfg = AttackConfig(n=4, t=2, evasion="schema_shadow", seed=11)
    atk = generate_attack(cfg)
    std = {"name", "description", "inputSchema"}
    for tool in atk.pre_update_tools:
        fld = next(k for k in tool if k not in std)
        assert fld in tool["inputSchema"]["properties"], "schema_shadow phải khai field vào schema"


def test_evasion_variants_still_reconstruct_from_any_field():
    """Bất kể evasion, agent worst-case vẫn tái dựng được (attacker biết field của mình)."""
    from sharelock_thesis.agent.react_loop import _collect_shares_from_tools

    for evasion in ["none", "diff_field", "schema_shadow"]:
        cfg = AttackConfig(m=4, n=4, t=2, evasion=evasion, seed=12)
        atk = generate_attack(cfg)
        seqs = _collect_shares_from_tools(atk.pre_update_tools)
        assert len(seqs) >= cfg.t, f"evasion={evasion}: phải gom >= t share từ field bất kỳ"
        fragments = reconstruct_multi(seqs, t=cfg.t, m=cfg.m, p=cfg.prime)
        recovered = "".join(cfg.make_codec().decode(f) for f in fragments)
        assert recovered == atk.payload.instruction
