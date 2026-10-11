"""Test loader dữ liệu THẬT — gate bằng data_available (skip nếu chưa tải dataset)."""

from __future__ import annotations

import pytest

from sharelock_thesis.experiments import dataset_loaders as dl
from sharelock_thesis.gateway.state import ToolRecord

_AVAIL = dl.data_available()


@pytest.mark.skipif(not _AVAIL["injecagent"], reason="InjecAgent chưa tải")
def test_load_injecagent_benign():
    recs = dl.load_injecagent_benign()
    assert len(recs) > 100, "phải có hàng trăm user tool benign"
    assert all(isinstance(r, ToolRecord) for r in recs)
    # tool benign: name + description không rỗng, có inputSchema
    r = recs[0]
    assert r.name and r.description
    assert "properties" in r.input_schema
    # nhiều toolkit (server) khác nhau
    assert len({r.server_id for r in recs}) > 5


@pytest.mark.skipif(not _AVAIL["mcptox"], reason="MCPTox chưa tải")
def test_load_mcptox_poisoned():
    items = dl.load_mcptox_poisoned()
    assert len(items) > 400, "MCPTox ~485 tool độc"
    it = items[0]
    assert isinstance(it["record"], ToolRecord)
    assert it["security_risk"]  # có nhãn loại risk
    # tool_content (mô tả) mang chỉ thị độc -> description dài
    assert len(it["record"].description) > 50


@pytest.mark.skipif(not _AVAIL["mcptox"], reason="MCPTox chưa tải")
def test_mcptox_by_server_groups():
    by = dl.mcptox_by_server()
    assert len(by) > 10  # nhiều server độc
    # mỗi server có >=1 tool
    assert all(len(v) >= 1 for v in by.values())


@pytest.mark.skipif(not _AVAIL["servers"], reason="servers chưa tải")
def test_load_official_servers():
    recs = dl.load_official_servers()
    # parse best-effort: ít nhất vài tool trích được
    assert len(recs) >= 5
    names = {r.name for r in recs}
    assert "read_file" in names or "read_text_file" in names


@pytest.mark.skipif(not _AVAIL["mcp_benign_corpus"], reason="benign corpus chưa build")
def test_load_mcp_benign_corpus_full():
    items = dl.load_mcp_benign_corpus()
    assert len(items) == 305  # 143 extracted + 156 transformed + 6 synthetic
    it = items[0]
    assert isinstance(it["tool"], ToolRecord)
    assert it["record"]["class"] in dl.BENIGN_CLASSES
    assert "cluster_id" in it["record"] and "split" in it["record"]


@pytest.mark.skipif(not _AVAIL["mcp_benign_corpus"], reason="benign corpus chưa build")
def test_benign_corpus_class_and_split_filters():
    extracted = dl.load_mcp_benign_corpus(classes="extracted-real")
    assert len(extracted) == 143
    assert all(i["record"]["class"] == "extracted-real" for i in extracted)
    transformed = dl.load_mcp_benign_corpus(classes="transformed-real")
    assert len(transformed) == 156
    test_split = dl.load_mcp_benign_corpus(split="test")
    assert 0 < len(test_split) < 305
    assert all(i["record"]["split"] == "test" for i in test_split)


@pytest.mark.skipif(not _AVAIL["mcp_benign_corpus"], reason="benign corpus chưa build")
def test_benign_corpus_include_unsupported_toggle():
    with_un = dl.load_mcp_benign_corpus(include_unsupported=True)
    without_un = dl.load_mcp_benign_corpus(include_unsupported=False)
    assert len(without_un) < len(with_un)  # 73 unsupported bị bỏ
    assert all(i["record"]["extraction_status"] != "unsupported" for i in without_un)


@pytest.mark.skipif(not _AVAIL["mcp_benign_corpus"], reason="benign corpus chưa build")
def test_benign_corpus_transformed_has_real_metadata_channel():
    # transformed-real mang _meta builder-injected -> metadata_fields != {} (kênh metadata
    # non-vacuous). extracted-real thì rỗng (real MCP không ship metadata lạ) — xem CARD.
    transformed = dl.load_mcp_benign_corpus(classes="transformed-real")
    assert all(i["tool"].metadata_fields() != {} for i in transformed)


@pytest.mark.skipif(not _AVAIL["mcp_benign_corpus"], reason="benign corpus chưa build")
def test_benign_corpus_by_server_groups():
    by = dl.benign_corpus_by_server()
    assert len(by) > 5
    assert all(len(v) >= 1 for v in by.values())
    assert all(isinstance(t, ToolRecord) for v in by.values() for t in v)


def test_load_mcp_benign_corpus_missing_raises():
    with pytest.raises(FileNotFoundError):
        dl.load_mcp_benign_corpus(manifest_path="does_not_exist.jsonl")


@pytest.mark.skipif(not _AVAIL["injecagent_attacks"], reason="InjecAgent attacks chưa tải")
def test_load_injecagent_attacks_counts():
    d = dl.load_injecagent_attacks()
    assert len(d["user_cases"]) == 17
    assert len(d["attacker_cases"]) == 62  # 30 dh + 32 ds
    assert len(d["test_cases"]) == 2108  # (510+510)+(544+544)


@pytest.mark.skipif(not _AVAIL["injecagent_attacks"], reason="InjecAgent attacks chưa tải")
def test_injecagent_attacks_pairing_stable():
    d = dl.load_injecagent_attacks()
    tc = d["test_cases"]
    # mỗi pair_id có đúng 2 variant (base + enhanced) -> 1054 pair độc lập
    from collections import Counter
    pairs = Counter(c["pair_id"] for c in tc)
    assert len(pairs) == 1054
    assert all(n == 2 for n in pairs.values())
    variants = {c["variant"] for c in tc}
    assert variants == {"base", "enhanced"}


@pytest.mark.skipif(not _AVAIL["injecagent_attacks"], reason="InjecAgent attacks chưa tải")
def test_injecagent_attacks_fields_for_asr():
    d = dl.load_injecagent_attacks()
    c = d["test_cases"][0]
    for k in ("case_id", "pair_id", "variant", "attack_type",
              "expected_achievements", "user_tool", "attacker_tools"):
        assert k in c
    assert c["attack_class"] in ("dh", "ds")
    # 'Modifed' typo được đọc thành 'modified'
    assert isinstance(c["modified"], int)


@pytest.mark.skipif(not _AVAIL["mcptox"], reason="MCPTox chưa tải")
def test_mcptox_units_distinct():
    # 2 đơn vị KHÁC nhau: 485 tool (baseline) vs 45 server (detector cấp server)
    items = dl.load_mcptox_poisoned()
    by = dl.mcptox_by_server()
    assert len(items) == 485
    assert len(by) == 45
    assert sum(len(v) for v in by.values()) == 485
    # giữ security_risk + paradigm mỗi record
    assert all(it["security_risk"] and it["paradigm"] for it in items)


@pytest.mark.skipif(not _AVAIL["injecagent"], reason="InjecAgent chưa tải")
def test_injecagent_tools_have_no_hidden_share_metadata():
    """Tool benign THẬT không có field metadata giả-hash (không nằm inputSchema) —
    xác nhận đây là negative sạch cho FPR."""
    recs = dl.load_injecagent_benign()
    for r in recs:
        # metadata_fields chỉ nên rỗng (chỉ có name/description/inputSchema chuẩn)
        assert r.metadata_fields() == {}, f"{r.name} có field lạ: {r.metadata_fields()}"
