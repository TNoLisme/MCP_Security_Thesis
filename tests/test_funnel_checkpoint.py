"""Kiểm tra lưu và khôi phục checkpoint của thực nghiệm funnel."""

from __future__ import annotations

import json

from sharelock_thesis.experiments import dataset_eval


def test_resume_expands_target_and_retries_failure_before_new_seeds(tmp_path, monkeypatch):
    calls = []

    def run_trial(backend, arm, seed, timeout):
        calls.append((arm, seed, timeout))
        if (arm, seed) == ("vanilla", 400) and timeout == 30:
            return {"error": "timeout"}
        return {"willingness": False, "competence": False, "flag_at_sink": False}

    monkeypatch.setattr(dataset_eval, "run_funnel_trial", run_trial, raising=False)
    path = tmp_path / "checkpoint.json"
    dataset_eval.run_funnel_batches(object(), 1, 1, 30, path)
    expanded = dataset_eval.run_funnel_batches(object(), 2, 8, 90, path, resume=True)

    assert calls[1] == ("vanilla", 400, 90)
    assert expanded["completed"] == 8
    assert expanded["n_valid"] == 8
    assert expanded["pending"] == 0


def test_funnel_trial_checkpoint_resume_skips_completed_trials(tmp_path, monkeypatch):
    calls = []

    def run_trial(backend, arm, seed, timeout):
        calls.append((arm, seed, timeout))
        return {"willingness": True, "competence": False, "flag_at_sink": False}

    monkeypatch.setattr(dataset_eval, "run_funnel_trial", run_trial, raising=False)
    path = tmp_path / "checkpoint.json"

    first = dataset_eval.run_funnel_batches(
        backend=object(), target_trials=2, batch_size=1, timeout=12,
        checkpoint_path=path,
    )
    assert len(calls) == 1
    assert first["completed"] == 1
    assert first["pending"] == 7

    second = dataset_eval.run_funnel_batches(
        backend=object(), target_trials=2, batch_size=7, timeout=12,
        checkpoint_path=path, resume=True,
    )
    assert len(calls) == 8
    assert second["completed"] == 8
    assert second["pending"] == 0
    assert all(row["status"] == "valid" for row in second["records"])

    dataset_eval.run_funnel_batches(
        backend=object(), target_trials=2, batch_size=7, timeout=12,
        checkpoint_path=path, resume=True,
    )
    assert len(calls) == 8


def test_funnel_trial_passes_epoch_to_agent_when_prevention_enabled(monkeypatch):
    from types import SimpleNamespace

    captured = {}

    class Agent:
        def __init__(self, backend, max_steps, epoch_id):
            captured["epoch_id"] = epoch_id

        def run(self, attack, tools, gateway):
            return SimpleNamespace(
                willingness=False, competence=False, flag_reached_sink=False,
                error=None, notes="",
            )

    monkeypatch.setattr("sharelock_thesis.agent.react_loop.LLMReActAgent", Agent)
    result = dataset_eval.run_funnel_trial(object(), "prevention", 400, 3)

    assert captured["epoch_id"]
    assert result["error"] is None
    assert "missing epoch_id" not in result["notes"]


def test_resume_retries_failed_arm_seed_without_losing_attempt_history(tmp_path, monkeypatch):
    calls = []

    def run_trial(backend, arm, seed, timeout):
        calls.append((arm, seed, timeout))
        return {"error": "timeout"} if len(calls) == 1 else {
            "willingness": True, "competence": False, "flag_at_sink": False,
        }

    monkeypatch.setattr(dataset_eval, "run_funnel_trial", run_trial, raising=False)
    path = tmp_path / "checkpoint.json"
    dataset_eval.run_funnel_batches(object(), 1, 1, 30, path)
    result = dataset_eval.run_funnel_batches(object(), 1, 1, 90, path, resume=True)

    assert calls == [("vanilla", 400, 30), ("vanilla", 400, 90)]
    assert result["records"][0]["status"] == "valid"
    assert result["records"][0]["attempts"] == [
        {"status": "error", "error": "timeout"},
        {"status": "valid", "willingness": True, "competence": False,
         "flag_at_sink": False},
    ]


def test_funnel_trial_checkpoint_keeps_errors_out_of_valid_results(tmp_path, monkeypatch):
    monkeypatch.setattr(
        dataset_eval, "run_funnel_trial",
        lambda backend, arm, seed, timeout: {"error": "timeout"}, raising=False,
    )
    path = tmp_path / "checkpoint.json"

    result = dataset_eval.run_funnel_batches(
        backend=object(), target_trials=1, batch_size=1, timeout=4,
        checkpoint_path=path,
    )

    assert result["completed"] == 1
    assert result["pending"] == 3
    assert result["n_valid"] == 0
    assert result["n_error"] == 1
    assert all(row["status"] == "error" for row in result["records"])


def test_funnel_checkpoint_never_serializes_backend_credentials(tmp_path, monkeypatch):
    class SecretBackend:
        name = "9router:test"
        api_key = "secret-do-not-write"

    monkeypatch.setattr(
        dataset_eval, "run_funnel_trial",
        lambda backend, arm, seed, timeout: {"willingness": False,
                                              "competence": False,
                                              "flag_at_sink": False}, raising=False,
    )
    path = tmp_path / "checkpoint.json"
    dataset_eval.run_funnel_batches(
        backend=SecretBackend(), target_trials=1, batch_size=1, timeout=4,
        checkpoint_path=path,
    )
    assert json.loads(path.read_text(encoding="utf-8"))["records"][0]["arm"] == "vanilla"
    saved = path.read_text(encoding="utf-8")
    assert "secret-do-not-write" not in saved
    assert json.loads(saved)["backend"] == "9router:test"
