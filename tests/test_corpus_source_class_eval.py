"""Kiểm tra đánh giá corpus theo nhóm nguồn."""

from __future__ import annotations

from sharelock_thesis.experiments import dataset_eval
from sharelock_thesis.experiments import dataset_loaders


def test_mcp_native_fpr_keeps_source_class_denominators(monkeypatch):
    monkeypatch.setattr(dataset_loaders, "data_available", lambda: {"mcp_benign_corpus": True})
    monkeypatch.setattr(dataset_loaders, "load_mcp_benign_corpus_with_provenance", lambda: {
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
