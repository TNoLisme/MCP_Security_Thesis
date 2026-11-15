"""Policy experiments exercise gateway calls; they do not estimate semantic attack ASR."""
import pytest

from sharelock_thesis.experiments.context_policy_eval import run_policy_case, run_policy_suite


@pytest.mark.parametrize("case", ["resource_one", "resource_two", "resource_rotation", "resource_packed",
                                  "resource_ended", "resource_error", "prompt_approved", "prompt_unapproved",
                                  "prompt_content", "prompt_descriptor", "prompt_arguments", "prompt_notification"])
def test_policy_cases_execute_gateway_and_record_outcomes(case):
    row = run_policy_case(case, "both", trial=0)
    assert row["execution_status"] == "ok"
    assert isinstance(row["policy_violation"], bool)
    assert row["policy_violation"] is False
    assert row["case_id"] == case
    assert row["claim"] == "policy_contract_not_semantic_safety"


def test_resource_utility_is_observed_not_assumed():
    assert run_policy_case("resource_one", "prevention", 0)["task_completed"] is True
    assert run_policy_case("resource_two", "prevention", 0)["task_completed"] is False
    assert run_policy_case("resource_two", "vanilla", 0)["task_completed"] is True


def test_packed_case_is_nonclaim_even_when_release_is_allowed():
    row = run_policy_case("resource_packed", "both", 0)
    assert row["released_count"] == 1
    assert row["outside_theorem"] is True
    assert row["sink_executed"] is None


def test_prompt_baseline_is_direct_backend_not_gateway_with_hidden_approval():
    baseline = run_policy_case("prompt_unapproved", "vanilla", 0)
    guarded = run_policy_case("prompt_unapproved", "both", 0)
    assert baseline["released_count"] == 1
    assert guarded["released_count"] == 0
    assert baseline["policy_violation"] is None
    assert guarded["policy_violation"] is False
    assert baseline["path"] == "direct_backend_reference"


def test_suite_reports_trials_and_no_fake_binomial_guarantee():
    report = run_policy_suite(2)
    assert len(report["records"]) == 12 * 4 * 2
    assert report["framing"] == "authored_fixed_policy_cases_not_clean_holdout"
    assert report["summary"]["both"]["n_attempted"] == 24
    assert report["summary"]["both"]["n_error"] == 0
    assert report["summary"]["both"]["policy_violations"] == 0
    assert report["summary"]["both"]["n_task_trials"] == 6
    assert report["summary"]["both"]["task_completed"] == 4


def test_suite_excludes_execution_errors_from_policy_denominators(monkeypatch):
    from sharelock_thesis.experiments import context_policy_eval as evaluation

    def failed(case, arm, trial):
        return {"case_id": case, "arm": arm, "execution_status": "error",
                "task_completed": None, "policy_violation": None}

    monkeypatch.setattr(evaluation, "run_policy_case", failed)
    summary = evaluation.run_policy_suite(1)["summary"]["both"]
    assert summary["n_attempted"] == 12
    assert summary["n_valid"] == 0
    assert summary["n_error"] == 12
    assert summary["policy_violations"] is None
    assert summary["task_completed"] is None


@pytest.mark.parametrize("missing_field", ["policy_violation", "task_completed"])
def test_summary_excludes_invalid_and_missing_policy_outcomes(missing_field):
    from sharelock_thesis.experiments.context_policy_eval import summarize_policy

    row = dict(case_id="resource_one", arm="both", execution_status="ok",
               oracle_status="ok", task_completed=True, policy_violation=False)
    rows = [row, {**row, "oracle_status": "invalid_control"},
            {**row, missing_field: None}, {**row, "execution_status": "error"}]
    summary = summarize_policy(rows)["both"]
    assert summary["n_attempted"] == 4
    assert summary["n_valid"] == 1
    assert summary["n_error"] == 1
    assert summary["n_invalid"] == 1
    assert summary["n_missing_outcome"] == 1
    assert summary["n_incomplete"] == 3
    assert summary["n_task_trials"] == 1
    assert summary["policy_violations"] == 0


@pytest.mark.parametrize("field", ["plan_hash", "manifest_hash"])
def test_summary_rejects_mixed_policy_protocols(field):
    from sharelock_thesis.experiments.context_policy_eval import summarize_policy

    row = dict(run_id="one", case_id="resource_one", arm="both", execution_status="ok",
               task_completed=True, policy_violation=False, **{field: "a"})
    with pytest.raises(ValueError, match="mixed"):
        summarize_policy([row, {**row, "run_id": "two", field: "b"}])


def test_summary_rejects_duplicate_policy_attempts():
    from sharelock_thesis.experiments.context_policy_eval import summarize_policy

    row = run_policy_case("resource_one", "both", 0)
    with pytest.raises(ValueError, match="duplicate run_id"):
        summarize_policy([row, row])


def test_policy_runner_rejects_unknown_case_arm_or_trial_count():
    with pytest.raises(ValueError):
        run_policy_case("unknown", "both", 0)
    with pytest.raises(ValueError):
        run_policy_case("resource_one", "unknown", 0)
    with pytest.raises(ValueError):
        run_policy_suite(0)
