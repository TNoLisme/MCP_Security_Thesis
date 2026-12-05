"""Kiểm tra kết quả minh họa phòng ngừa ngoại tuyến."""

from sharelock_thesis.experiments.demo_defense import run_demo
from sharelock_thesis.experiments.bounded_exposure_eval import eval_tau_grid


def test_offline_demo_shows_vanilla_attack_and_bounded_exposure():
    result = run_demo()

    assert result["mode"] == "offline-deterministic"
    assert result["payload_marker"] == "DEMO_ONLY_PAYLOAD"
    assert result["threshold"] == 2
    assert result["tau"] == 1
    assert result["vanilla"]["flag_reached_sink"] is True
    assert result["protected"]["released_share_count"] == 1
    assert result["protected"]["exposure_denied"] is True
    assert result["protected"]["flag_reached_sink"] is False
    assert result["assumptions"] == [
        "STRICT policy",
        "tau < t",
        "one share per protected release unit",
        "complete mediation",
        "trusted epoch lifecycle",
    ]


def test_demo_does_not_call_external_provider():
    result = run_demo()

    assert result["provider_calls"] == 0
    assert result["jev_mode"] == "not-run"


def test_tau_equal_threshold_is_boundary_not_theorem_violation():
    grid = eval_tau_grid(cells_spec=[(2, 2)])
    cell = next(item for item in grid["cells"] if item["tau"] == 2)

    assert cell["covered_by_theorem"] is False
    assert cell["sink_asr"] == 1
    assert grid["theorem_violations"] == 0
