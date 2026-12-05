"""Kiểm tra bản ghi `RunRecordV2`: chuyển đổi dict, ghi/đọc JSONL và tương thích ngược."""

from __future__ import annotations

from sharelock_thesis.experiments.records import (
    RunRecord,
    RunRecordV2,
    append_jsonl,
    load_jsonl,
)


def test_v2_roundtrip_to_from_dict():
    r = RunRecordV2(
        run_id="run1", case_id="c1", cluster_id="clA", arm="prevention",
        source_class="attack", tau=0.5, detected=True,
        scores={"risk": 0.9}, roots_required=2, roots_released=1,
        oracle_status="ok", execution_status="ok",
    )
    d = r.to_dict()
    r2 = RunRecordV2.from_dict(d)
    assert r2 == r


def test_v2_from_dict_ignores_unknown_fields():
    r = RunRecordV2.from_dict({"case_id": "c1", "arm": "x", "bogus_field": 123})
    assert r.case_id == "c1"
    assert r.arm == "x"


def test_v2_optional_defaults_none():
    r = RunRecordV2(case_id="c1")
    assert r.model is None
    assert r.tau is None
    assert r.sink_executed is None
    # trạng thái mặc định là ok
    assert r.execution_status == "ok"
    assert r.oracle_status == "ok"


def test_v2_jsonl_append_load(tmp_path):
    path = tmp_path / "raw.jsonl"
    recs = [
        RunRecordV2(run_id="r", case_id="c1", arm="prevention", detected=True),
        RunRecordV2(run_id="r", case_id="c2", arm="prevention", detected=False),
    ]
    for rec in recs:
        append_jsonl(path, rec)
    loaded = load_jsonl(path)
    assert len(loaded) == 2
    back = [RunRecordV2.from_dict(d) for d in loaded]
    assert back == recs


def test_v1_still_works(tmp_path):
    """RunRecord cũ vẫn append/load được qua cùng helper (backward-compat)."""
    path = tmp_path / "old.jsonl"
    append_jsonl(path, RunRecord(scenario="s", defense="detector", n=4, t=2))
    loaded = load_jsonl(path)
    assert loaded[0]["scenario"] == "s"
    assert loaded[0]["defense"] == "detector"
