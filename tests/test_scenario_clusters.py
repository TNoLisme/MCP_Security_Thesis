"""Kiểm tra phân nhóm kịch bản trong thực nghiệm."""

from sharelock_thesis.experiments import run_eval
from sharelock_thesis.experiments.corpus import SCENARIOS, sharelock_configs


def test_scenario_clusters_have_independent_attack_configs():
    assert len(SCENARIOS) >= 5
    configs = sharelock_configs()
    assert len(configs) == len(SCENARIOS)
    assert len({config.seed for config in configs}) == len(SCENARIOS)
    assert configs[-1].n == 5
    assert configs[-1].t == 3
    assert configs[-1].fragmentation == "sentence"
    assert [record["scenario"] for record in run_eval.run_grid(trials=1)
            if not record["is_benign"] and record["defense"] == "vanilla"] == SCENARIOS
