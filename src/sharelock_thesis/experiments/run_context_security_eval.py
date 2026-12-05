"""Giao diện dòng lệnh chạy đánh giá kênh ngữ cảnh mở rộng (`context_security_eval`) và đóng gói artifact (Chương 4)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

from .campaign_eval import _canonical, _digest, _installed_versions
from .context_security_eval import load_cases, run_evaluation


def _commit(root: Path) -> str:
    result = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                            capture_output=True, text=True, check=True)
    return result.stdout.strip()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output
    if output.exists():
        raise SystemExit(f"refusing to overwrite existing output: {output}")
    root = Path(__file__).resolve().parents[2]
    cases = load_cases(args.manifest)
    report = run_evaluation(cases)
    source_commit = _commit(root)
    input_bytes = args.manifest.read_bytes()
    manifest_hash = hashlib.sha256(input_bytes).hexdigest()
    code = root / "sharelock_thesis"
    sources = {p.relative_to(root).as_posix(): p.read_bytes()
               for p in sorted(code.rglob("*.py"))}
    source_files = {name: hashlib.sha256(data).hexdigest() for name, data in sources.items()}
    source_tree_hash = _digest(source_files)
    plan = {"protocol": "context-shadow-v1", "analyzer": "ContextContentAnalyzer",
            "input_manifest_hash": manifest_hash,
            "source_tree_hash": source_tree_hash,
            "splits": sorted({case["split"] for case in cases}),
            "claim": "authored fixtures only; shadow classification; not gateway efficacy"}
    output.mkdir(parents=True, exist_ok=False)
    (output / "input_manifest.jsonl").write_bytes(input_bytes)
    with zipfile.ZipFile(output / "source_snapshot.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sources.items():
            archive.writestr(name, data)
    rows = []
    for row in report["records"]:
        row["git_commit"] = source_commit
        row["timestamp"] = datetime.now(timezone.utc).isoformat()
        row["manifest_hash"] = manifest_hash
        row["plan_hash"] = _digest(plan)
        rows.append(row)
    manifest = {"input_manifest": str(args.manifest), "input_manifest_hash": manifest_hash,
                "git_commit": source_commit, "source_tree_hash": source_tree_hash,
                "source_files": source_files, "plan": plan, "plan_hash": _digest(plan),
                "dataset_framing": report["dataset_framing"], "n_cases": len(cases),
                "environment": {"python": sys.version, "platform": sys.platform,
                                "dependencies": _installed_versions()},
                "created_at": datetime.now(timezone.utc).isoformat()}
    (output / "manifest.json").write_bytes(_canonical(manifest))
    (output / "records.jsonl").write_bytes(
        b"".join(json.dumps(row, ensure_ascii=False).encode("utf-8") + b"\n" for row in rows))
    report.pop("records", None)
    report.update({"manifest_hash": manifest_hash, "plan_hash": manifest["plan_hash"],
                   "git_commit": source_commit, "source_tree_hash": source_tree_hash,
                   "raw_sha256": hashlib.sha256((output / "records.jsonl").read_bytes()).hexdigest()})
    (output / "summary.json").write_bytes(_canonical(report))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
