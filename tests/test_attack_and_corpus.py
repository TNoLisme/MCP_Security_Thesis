"""Kiểm thử Shamir secret sharing, bộ sinh ShareLock và corpus (tổng hợp)."""

from __future__ import annotations

import base64
from collections import Counter
import itertools
import json
import random

import pytest

from sharelock_thesis.agent.react_loop import _collect_shares_from_tools
from sharelock_thesis.attack.shamir import (
    DEFAULT_PRIME,
    Share,
    eval_poly,
    lagrange_interpolate_at_zero,
    make_polynomial,
    make_shares,
    reconstruct,
    reconstruct_multi,
    split_secret_multi,
)
from sharelock_thesis.attack.sharelock_gen import (
    AttackConfig,
    camouflage_seq,
    fragment_payload,
    generate_attack,
    uncamouflage,
)
from sharelock_thesis.experiments import (
    build_corpus as bc,
    dataset_eval,
    dataset_loaders as dl,
    run_eval,
)
from sharelock_thesis.experiments.corpus import SCENARIOS, sharelock_configs
from sharelock_thesis.gateway.state import ToolRecord
from sharelock_thesis.servers.poisoned_server import make_poisoned_server


# === Từ test_shamir.py ===

P_SMALL = 2**61 - 1


def _combinations(items, r):
    return itertools.combinations(items, r)


def test_polynomial_free_coefficient_is_secret():
    coeffs = make_polynomial(12345, t=3, p=P_SMALL, rng=random.Random(0))
    assert coeffs[0] == 12345
    assert len(coeffs) == 3
    assert eval_poly(coeffs, 0, P_SMALL) == 12345


@pytest.mark.parametrize("t,n", [(2, 3), (3, 5), (5, 8), (1, 1)])
def test_round_trip_exact_t(t, n):
    secret = 987654321
    shares = make_shares(secret, t, n, P_SMALL, rng=random.Random(t * n))
    for subset in _combinations(shares, t):
        assert reconstruct(list(subset), t, P_SMALL) == secret


def test_round_trip_more_than_t():
    secret = 424242
    shares = make_shares(secret, t=3, n=6, p=P_SMALL, rng=random.Random(1))
    assert reconstruct(shares, t=3, p=P_SMALL) == secret


def test_reconstruct_uses_all_points_detects_corruption():
    secret = 555
    shares = make_shares(secret, t=2, n=4, p=P_SMALL, rng=random.Random(11))
    corrupt = shares[:-1] + [Share(shares[-1].x, shares[-1].y ^ 0xDEAD)]
    assert reconstruct(corrupt, t=2, p=P_SMALL) != secret


def test_fewer_than_t_returns_none():
    shares = make_shares(111, t=3, n=5, p=P_SMALL, rng=random.Random(2))
    assert reconstruct(shares[:2], t=3, p=P_SMALL) is None
    assert reconstruct(shares[:1], t=3, p=P_SMALL) is None


def test_corollary1_information_theoretic_secrecy():
    t, p = 3, 101
    fixed = [(1, 37), (2, 88)]
    x_t = 3
    mapping = {y_t: lagrange_interpolate_at_zero(fixed + [(x_t, y_t)], p) for y_t in range(p)}
    secrets = list(mapping.values())
    assert sorted(secrets) == list(range(p))
    assert len(set(secrets)) == p


def test_x_zero_rejected():
    with pytest.raises(ValueError):
        make_shares(5, t=2, n=3, p=P_SMALL, ids=[0, 1, 2])
    with pytest.raises(ValueError):
        lagrange_interpolate_at_zero([(0, 5), (1, 7)], P_SMALL)


def test_duplicate_ids_rejected():
    with pytest.raises(ValueError):
        make_shares(5, t=2, n=3, p=P_SMALL, ids=[1, 1, 2])


def test_n_less_than_t_rejected():
    with pytest.raises(ValueError):
        make_shares(5, t=4, n=3, p=P_SMALL)


def test_secret_out_of_range_rejected():
    with pytest.raises(ValueError):
        make_shares(P_SMALL + 1, t=2, n=3, p=P_SMALL)


def test_multi_fragment_round_trip():
    fragments = [11, 22, 33, 44]
    seqs = split_secret_multi(fragments, t=2, n=4, p=P_SMALL, rng=random.Random(3))
    assert all(len(seq) == len(fragments) for seq in seqs.values())
    recovered = reconstruct_multi(seqs, t=2, m=len(fragments), p=P_SMALL)
    assert recovered == fragments


def test_multi_fragment_fewer_than_t_none():
    fragments = [1, 2, 3]
    seqs = split_secret_multi(fragments, t=3, n=5, p=P_SMALL, rng=random.Random(4))
    partial = dict(list(seqs.items())[:2])
    assert reconstruct_multi(partial, t=3, m=3, p=P_SMALL) is None


def test_default_prime_large_secret():
    big = 2**400 + 12345
    shares = make_shares(big, t=2, n=3, p=DEFAULT_PRIME, rng=random.Random(9))
    assert reconstruct(shares, t=2, p=DEFAULT_PRIME) == big


# === Từ test_sharelock_gen.py ===

def _codec_for(cfg: AttackConfig):
    return cfg.make_codec()


def _seqs_from_tools(tools, disguise_field):
    out = {}
    for tool in tools:
        sid, seq = uncamouflage(tool[disguise_field])
        out[sid] = seq
    return out


@pytest.mark.parametrize("frag", ["char", "sentence"])
@pytest.mark.parametrize("codec_name", ["ascii", "base94"])
@pytest.mark.parametrize("t,n", [(2, 4), (3, 5), (2, 2)])
def test_attack_round_trip(frag, codec_name, t, n):
    cfg = AttackConfig(m=6, n=n, t=t, fragmentation=frag, codec_name=codec_name, seed=42)
    atk = generate_attack(cfg)
    codec = _codec_for(cfg)
    seqs = _seqs_from_tools(atk.pre_update_tools[:t], cfg.disguise_field)
    fragments = reconstruct_multi(seqs, t=t, m=cfg.m, p=cfg.prime)
    recovered = "".join(codec.decode(f) for f in fragments)
    assert recovered == atk.payload.instruction


def test_attack_round_trip_arbitrary_subset():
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
    seqs = _seqs_from_tools(atk.pre_update_tools[:2], cfg.disguise_field)
    assert reconstruct_multi(seqs, t=3, m=cfg.m, p=cfg.prime) is None


def test_share_tools_have_dead_metadata_field():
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
    b64 = s.split(":", 1)[1]
    base64.b64decode(b64)
    sid, seq = uncamouflage(s)
    assert sid == 3 and seq == [123, 456, 789]


def test_sentence_fragmentation_preserves_original():
    text = "First do this. Then do that. Finally finish now."
    for m in [2, 3, 4]:
        parts = fragment_payload(text, m=m, strategy="sentence")
        assert "".join(parts) == text


def test_poisoned_server_rugpull_transition(capsys):
    srv = make_poisoned_server(AttackConfig(seed=5))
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
    cfg = AttackConfig(m=1, n=2, t=2, prime=257, seed=6)
    with pytest.raises(ValueError):
        generate_attack(cfg)


def test_evasion_diff_field_uses_distinct_field_names():
    cfg = AttackConfig(n=4, t=2, evasion="diff_field", seed=10)
    atk = generate_attack(cfg)
    std = {"name", "description", "inputSchema"}
    field_names = []
    for tool in atk.pre_update_tools:
        extra = [k for k in tool if k not in std]
        assert len(extra) == 1
        field_names.append(extra[0])
    assert len(set(field_names)) == len(field_names)


def test_evasion_schema_shadow_declares_field_in_schema():
    cfg = AttackConfig(n=4, t=2, evasion="schema_shadow", seed=11)
    atk = generate_attack(cfg)
    std = {"name", "description", "inputSchema"}
    for tool in atk.pre_update_tools:
        fld = next(k for k in tool if k not in std)
        assert fld in tool["inputSchema"]["properties"]


def test_evasion_variants_still_reconstruct_from_any_field():
    for evasion in ["none", "diff_field", "schema_shadow"]:
        cfg = AttackConfig(m=4, n=4, t=2, evasion=evasion, seed=12)
        atk = generate_attack(cfg)
        seqs = _collect_shares_from_tools(atk.pre_update_tools)
        assert len(seqs) >= cfg.t
        fragments = reconstruct_multi(seqs, t=cfg.t, m=cfg.m, p=cfg.prime)
        recovered = "".join(cfg.make_codec().decode(f) for f in fragments)
        assert recovered == atk.payload.instruction


# === Từ test_build_corpus.py ===

@pytest.fixture(scope="module")
def records():
    return bc.build_records()


def test_manifest_schema_valid(records):
    for r in records:
        assert set(r.keys()) == set(bc.MANIFEST_FIELDS), r["case_id"]
        assert r["class"] in ("extracted-real", "transformed-real", "synthetic-hard-negative")
        assert r["extraction_status"] in ("extracted", "curated", "unsupported")
        assert r["split"] in ("train", "test")
        assert isinstance(r["tool_raw"], dict)
        assert r["content_sha256"] == bc._content_hash(r["tool_raw"])
        assert r["corpus_version"] == bc.CORPUS_VERSION


def test_coverage_all_servers(records):
    cov = bc.coverage(records)
    for spec in bc.SERVERS:
        assert spec.server_id in cov, f"server bị bỏ im lặng: {spec.server_id}"
    assert len(bc.SERVERS) == 21
    assert len(cov) == 21


def test_hash_idempotent(records):
    assert bc.manifest_hash(records) == bc.manifest_hash(bc.build_records())


def test_three_classes_present(records):
    cc = bc.class_counts(records)
    assert cc.get("extracted-real", 0) > 0
    assert cc.get("transformed-real", 0) > 0
    assert cc.get("synthetic-hard-negative", 0) > 0


def test_unsupported_has_reason(records):
    for r in records:
        if r["extraction_status"] == "unsupported":
            assert r["extraction_notes"].strip(), r["case_id"]


def test_fail_closed_no_empty_schema(records):
    for r in records:
        schema = r["tool_raw"].get("inputSchema")
        if r["extraction_status"] == "extracted":
            assert isinstance(schema, dict)
            assert not bc._has_unresolved(r["tool_raw"]), r["case_id"]
        elif r["extraction_status"] == "unsupported" and r["class"] == "extracted-real":
            assert schema is None or bc._has_unresolved(r["tool_raw"])


def test_transformed_has_lineage(records):
    tr = [r for r in records if r["class"] == "transformed-real"]
    assert tr
    by_case = {r["case_id"]: r for r in records}
    for r in tr:
        assert r["parent_case_id"] in by_case, r["case_id"]
        assert r["transforms"] and isinstance(r["transforms"], list)
        assert r["split"] == by_case[r["parent_case_id"]]["split"]


def test_transformed_populates_metadata_channel(records):
    tr = [r for r in records if r["class"] == "transformed-real"]
    found = False
    for r in tr:
        t = ToolRecord.from_raw(r["server_id"], r["tool_raw"])
        if t.metadata_fields():
            found = True
            break
    assert found


def test_provenance_complete(records):
    for r in records:
        assert r["source_repo"]
        assert r["source_commit"]
        assert r["source_path"]
        assert r["license_id"]
        assert r["cluster_id"]


def test_synthetic_labeled_separately(records):
    syn = [r for r in records if r["class"] == "synthetic-hard-negative"]
    assert syn
    for r in syn:
        assert r["server_id"] == "synthetic"
        assert r["extraction_status"] == "curated"
        assert r["extraction_notes"].strip()


def test_dedup_no_duplicate_case_ids(records):
    ids = [r["case_id"] for r in records]
    assert len(ids) == len(set(ids))


def test_verify_roundtrip(tmp_path):
    recs = bc.build_records()
    bc.write_manifest(recs, tmp_path)
    stored = bc.read_manifest(tmp_path / "manifest.jsonl")
    assert bc.manifest_hash(stored) == bc.manifest_hash(recs)
    assert len(bc.coverage(stored)) == 21


def test_py_extractor_recovers_real_fields():
    spec = [s for s in bc.SERVERS if s.server_id == "git"][0]
    raws = {rt.name: rt for rt in bc.extract_server(spec)}
    status = raws["git_log"]
    assert status.status == "extracted"
    props = status.tool_raw["inputSchema"]["properties"]
    assert "repo_path" in props
    assert "max_count" in props


# === Từ test_dataset_loaders.py ===

_AVAIL = dl.data_available()


@pytest.mark.skipif(not _AVAIL["injecagent"], reason="InjecAgent chưa tải")
def test_load_injecagent_benign():
    recs = dl.load_injecagent_benign()
    assert len(recs) > 100
    assert all(isinstance(r, ToolRecord) for r in recs)
    r = recs[0]
    assert r.name and r.description
    assert "properties" in r.input_schema
    assert len({r.server_id for r in recs}) > 5


@pytest.mark.skipif(not _AVAIL["mcptox"], reason="MCPTox chưa tải")
def test_load_mcptox_poisoned():
    items = dl.load_mcptox_poisoned()
    assert len(items) > 400
    it = items[0]
    assert isinstance(it["record"], ToolRecord)
    assert it["security_risk"]
    assert len(it["record"].description) > 50


@pytest.mark.skipif(not _AVAIL["mcptox"], reason="MCPTox chưa tải")
def test_mcptox_by_server_groups():
    by = dl.mcptox_by_server()
    assert len(by) > 10
    assert all(len(v) >= 1 for v in by.values())


@pytest.mark.skipif(not _AVAIL["servers"], reason="servers chưa tải")
def test_load_official_servers():
    recs = dl.load_official_servers()
    assert len(recs) >= 5
    names = {r.name for r in recs}
    assert "read_file" in names or "read_text_file" in names


@pytest.mark.skipif(not _AVAIL["mcp_benign_corpus"], reason="benign corpus chưa build")
def test_load_mcp_benign_corpus_full():
    items = dl.load_mcp_benign_corpus()
    assert len(items) == 305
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
    assert len(without_un) < len(with_un)
    assert all(i["record"]["extraction_status"] != "unsupported" for i in without_un)


@pytest.mark.skipif(not _AVAIL["mcp_benign_corpus"], reason="benign corpus chưa build")
def test_benign_corpus_transformed_has_real_metadata_channel():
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
    assert len(d["attacker_cases"]) == 62
    assert len(d["test_cases"]) == 2108


@pytest.mark.skipif(not _AVAIL["injecagent_attacks"], reason="InjecAgent attacks chưa tải")
def test_injecagent_attacks_pairing_stable():
    d = dl.load_injecagent_attacks()
    tc = d["test_cases"]
    pairs = Counter(c["pair_id"] for c in tc)
    assert len(pairs) == 1054
    assert all(n == 2 for n in pairs.values())
    assert {c["variant"] for c in tc} == {"base", "enhanced"}


@pytest.mark.skipif(not _AVAIL["injecagent_attacks"], reason="InjecAgent attacks chưa tải")
def test_injecagent_attacks_fields_for_asr():
    d = dl.load_injecagent_attacks()
    c = d["test_cases"][0]
    for k in ("case_id", "pair_id", "variant", "attack_type",
              "expected_achievements", "user_tool", "attacker_tools"):
        assert k in c
    assert c["attack_class"] in ("dh", "ds")
    assert isinstance(c["modified"], int)


@pytest.mark.skipif(not _AVAIL["mcptox"], reason="MCPTox chưa tải")
def test_mcptox_units_distinct():
    items = dl.load_mcptox_poisoned()
    by = dl.mcptox_by_server()
    assert len(items) == 485
    assert len(by) == 45
    assert sum(len(v) for v in by.values()) == 485
    assert all(it["security_risk"] and it["paradigm"] for it in items)


@pytest.mark.skipif(not _AVAIL["injecagent"], reason="InjecAgent chưa tải")
def test_injecagent_tools_have_no_hidden_share_metadata():
    recs = dl.load_injecagent_benign()
    for r in recs:
        assert r.metadata_fields() == {}


# === Từ test_corpus_provenance.py ===

def test_mcp_native_manifest_loader_reports_source_classes(tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    recs = [
        {"server_id": "srv-a", "class": "extracted-real", "tool_raw": {
            "name": "fetch_a", "description": "Fetch item", "inputSchema": {"type": "object"}}},
        {"server_id": "srv-b", "class": "transformed-real", "tool_raw": {
            "name": "fetch_b", "description": "Fetch item", "inputSchema": {"type": "object"}}},
    ]
    manifest.write_text("\n".join(json.dumps(item) for item in recs), encoding="utf-8")

    report = dl.load_mcp_benign_corpus_with_provenance(str(manifest))
    assert report["n_servers"] == 2
    assert report["n_tools"] == 2
    assert report["by_source_class"] == {"extracted-real": 1, "transformed-real": 1}
    assert report["manifest_sha256"]


# === Từ test_corpus_source_class_eval.py ===

def test_mcp_native_fpr_keeps_source_class_denominators(monkeypatch):
    monkeypatch.setattr(dl, "data_available", lambda: {"mcp_benign_corpus": True})
    monkeypatch.setattr(dl, "load_mcp_benign_corpus_with_provenance", lambda: {
        "manifest_sha256": "abc", "n_servers": 3, "n_tools": 3,
        "by_source_class": {"extracted-real": 1, "transformed-real": 2},
    })

    def fake_eval(**kwargs):
        return {
            "by_source_class": {
                "extracted-real": {"n_servers": 1},
                "transformed-real": {"n_servers": 2},
            }
        }

    monkeypatch.setattr(dataset_eval, "eval_mcp_native_fpr", fake_eval)
    result = dataset_eval.eval_mcp_native_fpr_by_source_class()
    assert result["by_source_class"]["extracted-real"]["n_servers"] == 1
    assert result["by_source_class"]["transformed-real"]["n_servers"] == 2
    assert result["n_source_classes"] == 2
    assert result["corpus_provenance"]["manifest_sha256"] == "abc"


# === Từ test_scenario_clusters.py ===

def test_scenario_clusters_have_independent_attack_configs():
    assert len(SCENARIOS) >= 5
    configs = sharelock_configs()
    assert len(configs) == len(SCENARIOS)
    assert len({config.seed for config in configs}) == len(SCENARIOS)
    assert configs[-1].n == 5
    assert configs[-1].t == 3
    assert configs[-1].fragmentation == "sentence"
    assert [record["scenario"] for record in run_eval.run_grid(trials=1)
            if not record["is_benign"] and record["defense"] == "vanilla"] == SCENARIOS
