"""Kiểm tra xác minh tệp kết quả đã lưu mà không chạy lại mô phỏng hay gọi LLM."""
import json
from pathlib import Path
import shutil

import pytest

RESULTS = Path(__file__).resolve().parents[1] / "results"


@pytest.mark.parametrize("directory", ["campaign_final_postoracle_20261112",
                                      "context_policy_final_20261112",
                                      "context_challenge_final_20261112",
                                      "context_shadow_final_20261112"])
def test_verifies_frozen_artifacts_from_raw_records(directory):
    from sharelock_thesis.experiments.verify_artifacts import verify_artifact

    report = verify_artifact(RESULTS / directory)
    assert report["verified"] is True
    assert report["n_records"] == {"campaign_final_postoracle_20261112": 8000,
                                   "context_policy_final_20261112": 480,
                                   "context_challenge_final_20261112": 20,
                                   "context_shadow_final_20261112": 10}[directory]


@pytest.mark.parametrize("target", ["raw", "summary", "snapshot", "missing_attempt"])
def test_rejects_corrupted_artifacts(tmp_path, target):
    from sharelock_thesis.experiments.verify_artifacts import verify_artifact
    from sharelock_thesis.experiments.campaign_eval import summarize_records
    from hashlib import sha256

    directory = tmp_path / "run"
    shutil.copytree(RESULTS / "campaign_final_postoracle_20261112", directory)
    if target == "raw":
        with (directory / "records.jsonl").open("ab") as stream:
            stream.write(b"\n")
    elif target == "snapshot":
        (directory / "source_snapshot.zip").write_bytes(b"not a ZIP")
    else:
        path = directory / "summary.json"
        summary = json.loads(path.read_text())
        if target == "summary":
            summary["by_arm"]["both"]["asr"]["k"] = 1
        else:
            raw_path = directory / "records.jsonl"
            lines = raw_path.read_bytes().splitlines(keepends=True)[4:]
            raw_path.write_bytes(b"".join(lines))
            rows = [json.loads(line) for line in lines]
            summary.update(summarize_records(rows))
            summary["raw_sha256"] = sha256(raw_path.read_bytes()).hexdigest()
        path.write_text(json.dumps(summary), encoding="utf-8")
    with pytest.raises(ValueError):
        verify_artifact(directory)


def test_campaign_comparison_ignores_only_runtime_fields():
    from sharelock_thesis.experiments.verify_artifacts import compare_campaigns

    report = compare_campaigns(RESULTS / "campaign_final_postoracle_20261112",
                               RESULTS / "campaign_final_20x100_rerun_20261112")
    assert report["n_pairs"] == 8000
    assert report["same_outcomes"] is True
