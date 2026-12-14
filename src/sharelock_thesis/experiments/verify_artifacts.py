"""Công cụ xác minh toàn vẹn chỉ đọc cho các artifact thực nghiệm đóng băng trong `results/` (Chương 4).

Đối chiếu băm SHA-256 của dữ liệu thô, `source_snapshot.zip`, kế hoạch chạy và số liệu
tổng hợp trong `summary.json` mà không thực thi lại mã nguồn trong snapshot.
"""
from __future__ import annotations

import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import zipfile

from .campaign_eval import _digest, summarize_records


def _read_raw_records(directory: Path) -> tuple[bytes, list[dict]]:
    """Ưu tiên bản nén giữ nguyên byte, dự phòng bản JSONL cũ."""
    archive = directory / "records.jsonl.gz"
    raw = gzip.decompress(archive.read_bytes()) if archive.exists() else (directory / "records.jsonl").read_bytes()
    return raw, [json.loads(line) for line in raw.splitlines() if line.strip()]


def verify_artifact(directory: str | Path) -> dict:
    """Kiểm tra mã băm, định danh giao thức, số lượt dự kiến và số liệu tổng hợp đã lưu."""
    directory = Path(directory)
    try:
        manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
        summary = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
        raw_bytes, records = _read_raw_records(directory)
        raw_hash = hashlib.sha256(raw_bytes).hexdigest()
        with zipfile.ZipFile(directory / "source_snapshot.zip") as archive:
            names = [n for n in archive.namelist() if not n.endswith("/")]
            if len(names) != len(set(names)):
                raise ValueError("duplicate source snapshot entries")
            actual = {n: hashlib.sha256(archive.read(n)).hexdigest() for n in names}
    except (OSError, json.JSONDecodeError, zipfile.BadZipFile, KeyError) as exc:
        raise ValueError(f"invalid artifact: {directory}") from exc
    if not actual or actual != manifest.get("source_files"):
        raise ValueError("source snapshot hash mismatch")
    if _digest(actual) != manifest.get("source_tree_hash"):
        raise ValueError("source tree hash mismatch")
    if raw_hash != summary.get("raw_sha256"):
        raise ValueError("raw records hash mismatch")
    plan = manifest.get("settings", manifest.get("plan", {}))
    if _digest(plan) != manifest.get("plan_hash"):
        raise ValueError("plan hash mismatch")
    manifest_hash = manifest.get("manifest_hash", manifest.get("input_manifest_hash"))
    ids = [r.get("run_id") for r in records]
    if not records or not all(ids) or len(ids) != len(set(ids)):
        raise ValueError("missing or duplicate run_id")
    if any(r.get("plan_hash") != manifest["plan_hash"] or r.get("manifest_hash") != manifest_hash
           for r in records):
        raise ValueError("record protocol identity mismatch")
    if summary.get("source_tree_hash") != manifest["source_tree_hash"]:
        raise ValueError("summary source tree hash mismatch")
    if "scenarios" in manifest:
        scenarios = manifest["scenarios"]
        if _digest(scenarios) != manifest_hash:
            raise ValueError("campaign manifest hash mismatch")
        expected = {(s["case_id"], t, a) for s in scenarios
                    for t in range(plan["trials"]) for a in plan["arms"]}
        observed = {(r["case_id"], r["gen_config"]["trial"], r["arm"]) for r in records}
        if len(records) != len(expected) or observed != expected:
            raise ValueError("campaign planned attempt mismatch")
        computed = summarize_records(records)
        if computed["by_arm"] != summary.get("by_arm"):
            raise ValueError("campaign summary mismatch")
    else:
        raise ValueError("unsupported artifact protocol")
    return {"verified": True, "n_records": len(records), "raw_sha256": raw_hash,
            "source_tree_hash": manifest["source_tree_hash"]}


def compare_campaigns(first: str | Path, second: str | Path) -> dict:
    """So sánh từng cặp kết quả, bỏ qua tên lượt chạy, thời gian và độ trễ."""
    verify_artifact(first)
    verify_artifact(second)
    manifests = [json.loads((Path(p) / "manifest.json").read_text(encoding="utf-8"))
                 for p in (first, second)]
    for field in ("plan_hash", "manifest_hash", "source_tree_hash"):
        if manifests[0][field] != manifests[1][field]:
            raise ValueError(f"campaign {field} mismatch")
    def outcomes(path):
        return {(r["case_id"], r["gen_config"]["trial"], r["arm"]):
                {k: v for k, v in r.items() if k not in ("run_id", "timestamp", "latency")}
                for r in _read_raw_records(Path(path))[1]}
    a, b = outcomes(first), outcomes(second)
    return {"n_pairs": len(a), "same_outcomes": a == b}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", nargs="+", type=Path)
    parser.add_argument("--compare", action="store_true", help="Compare two campaign runs")
    args = parser.parse_args()
    try:
        if args.compare:
            if len(args.directories) != 2:
                parser.error("--compare requires two directories")
            report = compare_campaigns(*args.directories)
            if not report["same_outcomes"]:
                raise ValueError("campaign outcomes differ")
        else:
            report = {str(p): verify_artifact(p) for p in args.directories}
    except (ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"verification failed: {exc}\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
