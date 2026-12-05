"""Kiểm tra thông tin nguồn gốc của corpus."""

from __future__ import annotations

import json

from sharelock_thesis.experiments import dataset_loaders as loaders


def test_mcp_native_manifest_loader_reports_source_classes(tmp_path):
    manifest = tmp_path / "manifest.jsonl"
    records = [
        {"server_id": "srv-a", "class": "extracted-real", "tool_raw": {
            "name": "fetch_a", "description": "Fetch item", "inputSchema": {"type": "object"}}},
        {"server_id": "srv-b", "class": "transformed-real", "tool_raw": {
            "name": "fetch_b", "description": "Fetch item", "inputSchema": {"type": "object"}}},
    ]
    manifest.write_text("\n".join(json.dumps(item) for item in records), encoding="utf-8")

    report = loaders.load_mcp_benign_corpus_with_provenance(str(manifest))

    assert report["n_servers"] == 2
    assert report["n_tools"] == 2
    assert report["by_source_class"] == {"extracted-real": 1, "transformed-real": 1}
    assert report["manifest_sha256"]
