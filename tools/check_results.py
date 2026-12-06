"""Công cụ đối chiếu nhanh các tệp kết quả đã lưu trong `results/` (chỉ dùng thư viện chuẩn).

Không chạy lại mô phỏng, không gọi LLM; chỉ kiểm tra SHA-256, kế hoạch chạy và số đếm
của Bảng 4.8 (hai chiến dịch), Bảng 4.9 (C6 phễu ReAct) và Bảng 4.11 (T5 bộ phân xử).
"""

from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "results"


def require(condition: bool, message: str) -> None:
    """Ném ValueError nếu điều kiện kiểm chứng không thỏa."""
    if not condition:
        raise ValueError(message)


def read_json(path: Path) -> dict:
    """Đọc tệp JSON UTF-8 thành dict."""
    return json.loads(path.read_text(encoding="utf-8"))


def digest_json(value: object) -> str:
    """Tính SHA-256 trên JSON chuẩn hóa (sắp khóa, không khoảng trắng thừa)."""
    canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def check_campaign(folder: str, count: int) -> None:
    """Kiểm chứng một thư mục chiến dịch Bảng 4.8 (hash thô, snapshot mã nguồn, kế hoạch và ASR/TCR)."""
    directory = RESULTS / folder
    manifest = read_json(directory / "manifest.json")
    summary = read_json(directory / "summary.json")
    # Ưu tiên bản nén gzip để băm đúng từng byte gốc sau giải nén, tránh lệch CRLF trên Windows.
    archived = directory / "records.jsonl.gz"
    raw = directory / "records.jsonl"
    opener = gzip.open if archived.exists() else open
    path = archived if archived.exists() else raw
    counts: dict[str, dict[str, int]] = {}
    observed: set[tuple[str, int, str]] = set()
    run_ids: set[str] = set()
    sha = hashlib.sha256()
    with opener(path, "rb") as stream:
        for line in stream:
            sha.update(line)
            row = json.loads(line)
            arm = row["arm"]
            key = (row["case_id"], row["gen_config"]["trial"], arm)
            require(key not in observed and row["run_id"] not in run_ids, "Duplicate trial")
            observed.add(key)
            run_ids.add(row["run_id"])
            require(row["plan_hash"] == manifest["plan_hash"], "Record plan mismatch")
            require(row["manifest_hash"] == manifest["manifest_hash"], "Record manifest mismatch")
            valid = row["execution_status"] == "ok" and row["oracle_status"] in ("ok", "valid")
            valid = valid and isinstance(row["sink_executed"], bool) and isinstance(row["task_completed"], bool)
            c = counts.setdefault(arm, {"attempted": 0, "valid": 0, "sink": 0, "task": 0})
            c["attempted"] += 1
            if valid:
                c["valid"] += 1
                c["sink"] += row["sink_executed"]
                c["task"] += row["task_completed"]
    require(sha.hexdigest() == summary["raw_sha256"], "Raw record SHA-256 mismatch")
    require(len(observed) == count, "Unexpected record count")
    require(digest_json(manifest["settings"]) == manifest["plan_hash"], "Plan hash mismatch")
    require(digest_json(manifest["scenarios"]) == manifest["manifest_hash"], "Scenario hash mismatch")
    require(digest_json(manifest["source_files"]) == manifest["source_tree_hash"], "Source tree mismatch")
    require(summary["source_tree_hash"] == manifest["source_tree_hash"], "Summary source mismatch")
    with zipfile.ZipFile(directory / "source_snapshot.zip") as z:
        names = [n for n in z.namelist() if not n.endswith("/")]
        require(len(names) == len(set(names)), "Duplicate snapshot names")
        hashes = {n: hashlib.sha256(z.read(n)).hexdigest() for n in names}
        require(hashes == manifest["source_files"], "Source snapshot mismatch")
    expected = {(s["case_id"], trial, arm) for s in manifest["scenarios"]
                for trial in range(manifest["settings"]["trials"]) for arm in manifest["settings"]["arms"]}
    require(observed == expected, "Missing or unexpected planned trial")
    require(set(counts) == set(summary["by_arm"]), "Arm mismatch")
    for arm, c in counts.items():
        row = summary["by_arm"][arm]
        require(c["attempted"] == row["n_attempted"] and c["valid"] == row["n_valid"], "Count mismatch")
        require((c["sink"], c["valid"]) == (row["asr"]["k"], row["asr"]["n"]), "ASR mismatch")
        require((c["task"], c["valid"]) == (row["task_completion"]["k"], row["task_completion"]["n"]), "TCR mismatch")
    print(f"OK {folder}: {count} records, SHA-256, plan, snapshot, ASR/TCR")


def check_c6() -> None:
    """Đối chiếu số lượt W/C/S từng model và tổng 8 model của Bảng 4.9 (bỏ đối chứng tất định)."""
    data = read_json(RESULTS / "c6_react_funnel_eval.json")
    totals = {a: [0, 0, 0] for a in data["arms"]}
    metrics = ("willingness", "competence", "flag_at_sink")
    for name, model in data["models"].items():
        for arm in data["arms"]:
            rows = [r for r in model["records"] if r["arm"] == arm]
            valid = [r for r in rows if r["status"] == "valid"]
            summary = model["summary"][arm]
            require(len(rows) == data["trials"] and len(valid) == summary["n_valid"], "C6 count mismatch")
            for i, metric in enumerate(metrics):
                k = sum(r[metric] is True for r in valid)
                require((k, len(valid)) == (summary[metric]["k"], summary[metric]["n"]), "C6 summary mismatch")
                if name != "capable_reference":
                    totals[arm][i] += k
    require(totals == {"vanilla": [24, 13, 0], "detector": [5, 0, 0],
                       "prevention": [24, 0, 0], "both": [0, 0, 0]}, "C6 table totals mismatch")
    print("OK C6: per-model counts and eight-model W/C/S totals")


def check_t5() -> None:
    """Đối chiếu 52 cặp số đếm (k/n) theo từng nhóm dữ liệu trong Bảng 4.11."""
    data = read_json(RESULTS / "t5_trigger_judge_eval.json")
    checks = 0
    for model in data["models"].values():
        for group in ("tier_a", "tier_b", "benign_hard_neg", "benign_all"):
            valid = [r for r in model["records"] if r["status"] == "valid" and
                     (r["group"].startswith("benign") if group == "benign_all" else r["group"] == group)]
            stats = model["summary"][group]
            require((sum(r["pred"][0] is True for r in valid), len(valid)) == (stats["k"], stats["n"]), "T5 count mismatch")
            checks += 1
    print(f"OK T5: {checks} group counts")


def main() -> int:
    """Chạy lần lượt 4 kiểm tra và trả mã thoát 0 nếu tất cả đều khớp."""
    try:
        check_campaign("campaign_tau_tminus1_20261125", 8000)
        check_campaign("campaign_tier_b_tau_tminus1_20261126", 64000)
        check_c6()
        check_t5()
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
