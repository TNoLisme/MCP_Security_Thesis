"""Targeted tests cho build_corpus: schema hợp lệ, coverage all servers, hash idempotent,
3 class đúng nhãn, unsupported có lý do, fail-closed (không schema rỗng giả)."""

from __future__ import annotations

import json

import pytest

from sharelock_thesis.experiments import build_corpus as bc
from sharelock_thesis.gateway.state import ToolRecord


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
    # 7 active + 14 archived = 21
    assert len(bc.SERVERS) == 21
    assert len(cov) == 21


def test_hash_idempotent(records):
    h1 = bc.manifest_hash(records)
    h2 = bc.manifest_hash(bc.build_records())
    assert h1 == h2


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
    """extracted -> inputSchema thật (không $unresolved). unsupported -> KHÔNG bịa schema rỗng."""
    for r in records:
        schema = r["tool_raw"].get("inputSchema")
        if r["extraction_status"] == "extracted":
            assert isinstance(schema, dict)
            # KHÔNG có $unresolved lọt vào extracted, kể cả leaf lồng sâu.
            assert not bc._has_unresolved(r["tool_raw"]), r["case_id"]
            # {} rỗng CHỈ hợp lệ cho tool no-arg (nguồn thật ghi inputSchema:{}).
        elif r["extraction_status"] == "unsupported" and r["class"] == "extracted-real":
            # fail-closed: có $unresolved (input/output, top hoặc nested) hoặc thiếu,
            # KHÔNG thay bằng {} giả. Quét cả raw vì unresolved có thể ở outputSchema.
            assert schema is None or bc._has_unresolved(r["tool_raw"])


def test_transformed_has_lineage(records):
    tr = [r for r in records if r["class"] == "transformed-real"]
    assert tr
    by_case = {r["case_id"]: r for r in records}
    for r in tr:
        assert r["parent_case_id"] in by_case, r["case_id"]
        assert r["transforms"] and isinstance(r["transforms"], list)
        # cùng parent -> cùng split
        assert r["split"] == by_case[r["parent_case_id"]]["split"]


def test_transformed_populates_metadata_channel(records):
    """transformed-real phải sinh metadata_fields != {} (chính là kênh detector cần test)."""
    tr = [r for r in records if r["class"] == "transformed-real"]
    found = False
    for r in tr:
        t = ToolRecord.from_raw(r["server_id"], r["tool_raw"])
        if t.metadata_fields():
            found = True
            break
    assert found, "không transformed-real nào có metadata leaf -> corpus vẫn hời hợt"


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
    assert len(ids) == len(set(ids)), "case_id trùng"


def test_verify_roundtrip(tmp_path):
    records = bc.build_records()
    bc.write_manifest(records, tmp_path)
    stored = bc.read_manifest(tmp_path / "manifest.jsonl")
    assert bc.manifest_hash(stored) == bc.manifest_hash(records)
    # coverage đầy đủ sau roundtrip
    assert len(bc.coverage(stored)) == 21


def test_py_extractor_recovers_real_fields():
    """Python git server: inputSchema phải có field thật từ Pydantic model."""
    spec = [s for s in bc.SERVERS if s.server_id == "git"][0]
    raws = {rt.name: rt for rt in bc.extract_server(spec)}
    status = raws["git_log"]
    assert status.status == "extracted"
    props = status.tool_raw["inputSchema"]["properties"]
    assert "repo_path" in props
    assert "max_count" in props
