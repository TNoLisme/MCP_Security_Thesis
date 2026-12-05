"""Kiểm tra đánh giá mẫu lành tính theo nhóm nguồn."""

from __future__ import annotations

from sharelock_thesis.experiments import dataset_eval
from sharelock_thesis.gateway.state import ToolRecord


def test_benign_fpr_reports_source_classes_separately(monkeypatch):
    clean_a = ToolRecord.from_raw("inj-a", {"name": "read_a", "description": "Read", "inputSchema": {"type": "object"}})
    clean_b = ToolRecord.from_raw("dojo-b", {"name": "read_b", "description": "Read", "inputSchema": {"type": "object"}})
    monkeypatch.setattr(dataset_eval.dl, "load_injecagent_benign", lambda: [clean_a])
    monkeypatch.setattr(dataset_eval.dl, "load_agentdojo_benign", lambda: [clean_b])
    monkeypatch.setattr(dataset_eval.dl, "load_official_servers", lambda: [])

    report = dataset_eval.eval_benign_fpr_by_source_class()

    assert report["by_source_class"]["injecagent"]["n_servers"] == 1
    assert report["by_source_class"]["agentdojo"]["n_servers"] == 1
    assert report["by_source_class"]["official_servers"]["n_servers"] == 0
    assert report["by_source_class"]["injecagent"]["fpr_server_level_ci"]["n"] == 1
