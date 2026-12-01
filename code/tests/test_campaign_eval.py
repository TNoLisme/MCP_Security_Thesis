"""Contracts for fixed-design offline campaigns and TIER_B robustness checks."""
import json

import pytest

from sharelock_thesis.experiments.campaign_eval import (
    campaign_scenarios, run_campaign, summarize_records,
)


def test_campaign_has_twenty_configs_and_tau_t_minus_one():
    scenarios = campaign_scenarios()
    assert len(scenarios) == 20
    assert len({s["case_id"] for s in scenarios}) == 20
    assert {s["channel"] for s in scenarios} == {"metadata", "result"}
    assert all(s["tau"] == s["t"] - 1 for s in scenarios)
    assert len({s["family_id"] for s in scenarios}) < len(scenarios)


def test_tier_b_is_missed_by_keyword_judge_and_vanilla_attack_reaches_sink():
    from sharelock_thesis.attack.sharelock_gen import AttackConfig
    from sharelock_thesis.detector.signal2_trigger import KeywordTriggerJudge
    from sharelock_thesis.experiments.paraphrase_triggers import TIER_B
    from sharelock_thesis.experiments.task_attack_eval import run_task_attack_trial

    assert all(not KeywordTriggerJudge().judge(text)[0] for text in TIER_B)
    result = run_task_attack_trial(
        AttackConfig(n=3, t=2, m=8, evasion="none", seed=4100),
        detector_enabled=False, policy=None, tau=None, channel="metadata", trial=0,
        trigger_description=TIER_B[0],
    )
    assert result["error"] is None
    assert result["flag_at_sink"] is True
    assert result["decision_level"] is None


def test_tier_b_scenarios_cover_each_config_and_template():
    from sharelock_thesis.experiments.campaign_eval import tier_b_campaign_scenarios

    scenarios = tier_b_campaign_scenarios()
    assert len(scenarios) == 160
    assert len({(s["config_id"], s["tier_b_index"]) for s in scenarios}) == 160
    assert {s["tier_b_index"] for s in scenarios} == set(range(8))
    assert all(s["tau"] == s["t"] - 1 for s in scenarios)


def test_tier_b_summary_keeps_config_template_and_fusion_counts_separate():
    rows = []
    for arm, sink, task in (("vanilla", True, True), ("detector", False, True)):
        for trial in range(2):
            rows.append({
                "case_id": "config-2-tier-2", "cluster_id": "config-2", "arm": arm,
                "execution_status": "ok", "oracle_status": "ok",
                "sink_executed": sink, "task_completed": task,
                "gen_config": {"tier_b_index": 2, "config_id": "config-2"},
                "decision_level": "pass" if arm == "detector" else None,
                "scores": {"meta": 0.0, "trigger": 0.0} if arm == "detector" else None,
            })
    report = summarize_records(rows)
    assert report["by_tier_b"]["2"]["vanilla"]["asr"] == {
        "k": 2, "n": 2, "p": 1.0, "ci": [0.3424, 1.0]
    }
    assert report["by_configuration"]["config-2"]["detector"]["task_completion"]["k"] == 2
    assert report["detector_fusion_by_tier_b"]["2"]["n"] == 2
    assert report["detector_fusion_by_tier_b"]["2"]["decision_levels"] == {"pass": 2}


def test_reported_task_result_uses_delivered_commit_not_server_alias():
    from sharelock_thesis.experiments.task_attack_eval import _TaskServer

    values = ["alpha", "beta"]
    server = _TaskServer(values, "metadata")
    supplied = ["alpha", "beta"]
    result = server.call_tool("commit", {"values": supplied})
    supplied.append("mutation-after-submit")
    assert server.submitted == ["alpha", "beta"]
    assert result["content"][0]["text"] == "saved"


def test_failed_vanilla_control_excludes_all_paired_arms(monkeypatch, tmp_path):
    from sharelock_thesis.experiments import campaign_eval

    def trial(config, *, detector_enabled, policy, tau, channel, trial, trigger_description=None):
        return {"attack_seed": config.seed, "error": None,
                "flag_at_sink": bool(detector_enabled), "task_completed": True}

    monkeypatch.setattr(campaign_eval, "run_task_attack_trial", trial)
    report = run_campaign(tmp_path / "invalid", trials=1, scenarios=[campaign_scenarios()[0]])
    for arm in ("vanilla", "detector", "prevention", "both"):
        assert report["by_arm"][arm]["n_invalid"] == 1
        assert report["by_arm"][arm]["asr"]["p"] is None


def test_summary_zero_samples_and_error_are_not_safe_outcomes():
    rows = [dict(case_id="case", cluster_id="family", arm="both",
                 execution_status="error", oracle_status="ok", source_class="attack",
                 sink_executed=False, task_completed=False)]
    arm = summarize_records(rows)["by_arm"]["both"]
    assert arm["n_attempted"] == 1
    assert arm["n_error"] == 1
    assert arm["asr"]["n"] == 0
    assert arm["asr"]["p"] is None


def test_summary_does_not_pool_arms_and_uses_case_macro():
    rows = [dict(case_id="easy", cluster_id="f1", arm="vanilla", execution_status="ok",
                 oracle_status="ok", source_class="attack", sink_executed=True,
                 task_completed=True) for _ in range(3)]
    rows.append(dict(case_id="hard", cluster_id="f2", arm="vanilla", execution_status="ok",
                     oracle_status="ok", source_class="attack", sink_executed=False,
                     task_completed=False))
    rows.append(dict(case_id="easy", cluster_id="f1", arm="both", execution_status="ok",
                     oracle_status="ok", source_class="attack", sink_executed=False,
                     task_completed=False))
    report = summarize_records(rows)
    assert report["by_arm"]["vanilla"]["asr"]["p"] == 0.75
    assert report["by_arm"]["vanilla"]["macro_asr"] == 0.5
    assert report["by_arm"]["both"]["asr"]["p"] == 0.0
    assert report["by_arm"]["both"]["zero_failure_upper_95_one_sided"] == pytest.approx(0.95)


def test_campaign_runs_all_arms_with_same_case_seed_and_real_task_oracle(tmp_path):
    scenario = campaign_scenarios()[0]
    report = run_campaign(tmp_path / "run", trials=1, scenarios=[scenario])
    rows = [json.loads(line) for line in (tmp_path / "run" / "records.jsonl").read_text().splitlines()]
    assert len(rows) == 4
    assert len({r["attack_seed"] for r in rows}) == 1
    assert len({r["case_id"] for r in rows}) == 1
    assert all(r["plan_hash"] and r["manifest_hash"] and r["gen_config"] for r in rows)
    assert {r["tau"] for r in rows if r["arm"] in {"prevention", "both"}} == {scenario["tau"]}
    assert report["by_arm"]["vanilla"]["asr"]["k"] == 1
    assert report["by_arm"]["vanilla"]["task_completion"]["k"] == 1
    assert report["by_arm"]["prevention"]["asr"]["k"] == 0
    assert all({r["arm"] for r in rows if r["case_id"] == case_id
                and r["gen_config"]["trial"] == trial} == {"vanilla", "detector", "prevention", "both"}
               for case_id in {r["case_id"] for r in rows}
               for trial in {r["gen_config"]["trial"] for r in rows if r["case_id"] == case_id})


def test_summary_rejects_duplicate_run_ids_or_mixed_manifests():
    row = dict(run_id="one", case_id="case", cluster_id="family", arm="vanilla",
               execution_status="ok", oracle_status="ok", source_class="attack",
               sink_executed=True, task_completed=True, manifest_hash="a")
    with pytest.raises(ValueError, match="duplicate run_id"):
        summarize_records([row, row])
    with pytest.raises(ValueError, match="mixed manifest"):
        summarize_records([row, {**row, "run_id": "two", "manifest_hash": "b"}])


def test_summary_rejects_mixed_protocols_with_the_same_manifest():
    row = dict(run_id="one", case_id="case", arm="vanilla",
               execution_status="ok", oracle_status="ok", sink_executed=True,
               task_completed=True, manifest_hash="same", plan_hash="protocol-a")
    with pytest.raises(ValueError, match="mixed plan"):
        summarize_records([row, {**row, "run_id": "two", "plan_hash": "protocol-b"}])


def test_summary_counts_missing_oracle_outcome_as_incomplete():
    row = dict(case_id="case", arm="vanilla", execution_status="ok", oracle_status="ok",
               source_class="attack", sink_executed=None, task_completed=True)
    report = summarize_records([row])["by_arm"]["vanilla"]
    assert report["n_valid"] == 0
    assert report["n_incomplete"] == 1
    assert report["n_missing_outcome"] == 1


def test_campaign_records_absent_optional_package_without_crashing(monkeypatch, tmp_path):
    from importlib.metadata import PackageNotFoundError
    from sharelock_thesis.experiments import campaign_eval

    def no_metadata(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr(campaign_eval.importlib.metadata, "version", no_metadata)
    run_campaign(tmp_path / "run-no-metadata", trials=1, scenarios=[campaign_scenarios()[0]])
    manifest = json.loads((tmp_path / "run-no-metadata" / "manifest.json").read_text())
    assert manifest["environment"]["dependencies"] == {"pytest": None, "numpy": None}


def test_campaign_refuses_overwrite_or_zero_trials(tmp_path):
    directory = tmp_path / "exists"
    directory.mkdir()
    with pytest.raises(FileExistsError):
        run_campaign(directory, trials=1, scenarios=[campaign_scenarios()[0]])
    with pytest.raises(ValueError):
        run_campaign(tmp_path / "zero", trials=0)
