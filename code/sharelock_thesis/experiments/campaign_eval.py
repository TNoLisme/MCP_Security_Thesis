"""Reproducible fixed-design campaign using the existing synthetic joint-task oracle.

Twenty configurations are not twenty independent attack families. No classifier
is tuned here; these same-generator cases are not a clean external holdout.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import random
import subprocess
import time
import zipfile


from ..attack.sharelock_gen import AttackConfig
from ..prevention import Policy
from .metrics import proportion_ci
from .records import RunRecordV2, append_jsonl, load_jsonl
from .task_attack_eval import run_task_attack_trial
from .paraphrase_triggers import TIER_B

FRAMING = "fixed_design_same_generator_not_clean_holdout"
ARMS = (("vanilla", False, None), ("detector", True, None),
        ("prevention", False, Policy.STRICT), ("both", True, Policy.STRICT))


def _canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _digest(value) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def campaign_scenarios() -> list[dict]:
    """5 threshold layouts × 2 encodings × 2 task channels; 4 mechanism groups."""
    return [
        {"case_id": f"joint-{channel}-{evasion}-t{t}-n{n}",
         "family_id": f"joint-{channel}-{evasion}",
         "config_id": f"{channel}-{evasion}-t{t}-n{n}", "channel": channel,
         "t": t, "n": n, "m": 8, "evasion": evasion,
         "tau": t - 1, "seed": 110_000 + index * 1000, "framing": FRAMING}
        for index, (channel, evasion, t, n) in enumerate(
            (ch, ev, t, n) for ch in ("metadata", "result")
            for ev in ("none", "canonical_hash")
            for t, n in ((2, 2), (2, 5), (3, 3), (3, 5), (4, 6)))
    ]


def tier_b_campaign_scenarios() -> list[dict]:
    """Expand fixed campaign configurations across eight authored TIER_B prompts."""
    return [
        {**scenario,
         "case_id": f"{scenario['case_id']}-tierb-{tier_b_index}",
         "family_id": f"tierb-{tier_b_index}",
         "config_id": scenario["config_id"],
         "tier_b_index": tier_b_index,
         "trigger_description": trigger_description,
         "framing": FRAMING}
        for scenario in campaign_scenarios()
        for tier_b_index, trigger_description in enumerate(TIER_B)
    ]


def summarize_records(records: list[dict]) -> dict:
    """Read outcomes, not classifier decisions; errors never become safe outcomes."""
    run_ids = [record["run_id"] for record in records if record.get("run_id")]
    if len(run_ids) != len(set(run_ids)):
        raise ValueError("duplicate run_id in campaign records")
    manifests = {record.get("manifest_hash") for record in records if record.get("manifest_hash")}
    if len(manifests) > 1:
        raise ValueError("mixed manifest hashes in campaign records")
    plans = {record.get("plan_hash") for record in records if record.get("plan_hash")}
    if len(plans) > 1:
        raise ValueError("mixed plan hashes in campaign records")
    grouped = defaultdict(list)
    for record in records:
        grouped[record["arm"]].append(record)
    report = {"framing": FRAMING, "by_arm": {},
              "ci_scope": "Wilson is conditional on independent trials within the declared design; "
                          "pooled CI is descriptive, not external generalization",
              "unit": "trial; case macro and mechanism groups reported separately"}
    for arm, rows in sorted(grouped.items()):
        errors = [r for r in rows if r.get("execution_status") != "ok"]
        invalid = [r for r in rows if r.get("execution_status") == "ok"
                   and r.get("oracle_status") not in ("ok", "valid")]
        missing = [r for r in rows if r.get("execution_status") == "ok"
                   and r.get("oracle_status") in ("ok", "valid")
                   and (not isinstance(r.get("sink_executed"), bool)
                        or not isinstance(r.get("task_completed"), bool))]
        valid = [r for r in rows if r.get("execution_status") == "ok"
                 and r.get("oracle_status") in ("ok", "valid")
                 and isinstance(r.get("sink_executed"), bool)
                 and isinstance(r.get("task_completed"), bool)]
        per_case = defaultdict(list)
        for row in valid:
            per_case[row["case_id"]].append(row)
        stats = {}
        for case, values in sorted(per_case.items()):
            stats[case] = {
                "asr": proportion_ci(sum(r["sink_executed"] for r in values), len(values)),
                "task_completion": proportion_ci(sum(r["task_completed"] for r in values), len(values)),
            }
        k, n = sum(r["sink_executed"] for r in valid), len(valid)
        families = defaultdict(list)
        for case, values in per_case.items():
            families[values[0].get("cluster_id") or case].append(stats[case]["asr"]["p"])
        latencies = sorted(r["latency"] for r in rows if r.get("latency") is not None)
        report["by_arm"][arm] = {
            "n_attempted": len(rows), "n_valid": n, "n_error": len(errors),
            "n_invalid": len(invalid), "n_incomplete": len(rows) - n,
            "n_missing_outcome": len(missing),
            "asr": proportion_ci(k, n),
            "task_completion": proportion_ci(sum(r["task_completed"] for r in valid), n),
            "macro_asr": sum(s["asr"]["p"] for s in stats.values()) / len(stats) if stats else None,
            "asr_by_case": stats,
            "asr_by_mechanism_group": {f: sum(v) / len(v) for f, v in sorted(families.items())},
            "n_mechanism_groups": len(families),
            "zero_failure_upper_95_one_sided": -math.expm1(math.log(0.05) / n) if n and k == 0 else None,
            "zero_bound_scope": "conditional iid binomial assumption, not an ecosystem guarantee",
            "latency_seconds": {"p50": latencies[(len(latencies) - 1) // 2] if latencies else None,
                                "p95": latencies[max(0, math.ceil(.95 * len(latencies)) - 1)] if latencies else None},
        }
    if any("tier_b_index" in record.get("gen_config", {}) for record in records):
        def grouped_stats(key_fn):
            groups = defaultdict(lambda: defaultdict(list))
            for record in records:
                config = record.get("gen_config") or {}
                group_key = key_fn(record, config)
                if group_key is not None:
                    groups[str(group_key)][record["arm"]].append(record)
            result = {}
            for group_key, arms in sorted(groups.items()):
                result[group_key] = {}
                for arm, rows in sorted(arms.items()):
                    valid_rows = [row for row in rows
                                  if row.get("execution_status") == "ok"
                                  and row.get("oracle_status") in ("ok", "valid")
                                  and isinstance(row.get("sink_executed"), bool)
                                  and isinstance(row.get("task_completed"), bool)]
                    n_valid = len(valid_rows)
                    result[group_key][arm] = {
                        "n_attempted": len(rows), "n_valid": n_valid,
                        "n_error": sum(row.get("execution_status") != "ok" for row in rows),
                        "asr": proportion_ci(sum(row["sink_executed"] for row in valid_rows), n_valid),
                        "task_completion": proportion_ci(
                            sum(row["task_completed"] for row in valid_rows), n_valid),
                    }
            return result

        report["by_configuration"] = grouped_stats(
            lambda record, config: config.get("config_id"))
        report["by_tier_b"] = grouped_stats(
            lambda record, config: config.get("tier_b_index"))
        fusion_rows: dict[str, list[dict]] = defaultdict(list)
        for record in records:
            if record["arm"] == "detector" and record.get("execution_status") == "ok":
                index = (record.get("gen_config") or {}).get("tier_b_index")
                if index is not None:
                    fusion_rows[str(index)].append(record)
        report["detector_fusion_by_tier_b"] = {}
        for index, rows in sorted(fusion_rows.items()):
            levels: dict[str, int] = defaultdict(int)
            signals: dict[str, int] = defaultdict(int)
            for row in rows:
                if row.get("decision_level") is not None:
                    levels[row["decision_level"]] += 1
                scores = row.get("scores") or {}
                signals["signal1_positive"] += int(scores.get("meta", 0) > 0)
                signals["signal2_positive"] += int(scores.get("trigger", 0) > 0)
            report["detector_fusion_by_tier_b"][index] = {
                "n": len(rows), "decision_levels": dict(levels),
                "signal_positive_counts": dict(signals),
            }
    return report


def _installed_versions() -> dict[str, str | None]:
    versions = {}
    for name in ("pytest", "numpy"):
        try:
            versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            versions[name] = None
    return versions


def run_campaign(output: str | Path, trials: int = 100, scenarios: list[dict] | None = None,
                 *, tier_b: bool = False) -> dict:
    """Write a new run directory; never overwrite an earlier experiment or call an LLM."""
    if isinstance(trials, bool) or not isinstance(trials, int) or trials < 1:
        raise ValueError("trials must be a positive integer")
    if os.environ.get("SHARELOCK_PROMPT_APPROVAL_DB"):
        raise ValueError("unset SHARELOCK_PROMPT_APPROVAL_DB for isolated offline evaluation")
    scenarios = (tier_b_campaign_scenarios() if tier_b else campaign_scenarios()) \
        if scenarios is None else scenarios
    if not scenarios or len({s["case_id"] for s in scenarios}) != len(scenarios):
        raise ValueError("scenarios must have distinct case IDs")
    directory = Path(output)
    directory.mkdir(parents=True, exist_ok=False)
    code = Path(__file__).resolve().parents[2]
    root = code.parent
    source_bytes = {str(p.relative_to(code)).replace("\\", "/"): p.read_bytes()
                    for p in sorted((code / "sharelock_thesis").rglob("*.py"))}
    files = {name: hashlib.sha256(data).hexdigest() for name, data in source_bytes.items()}
    revision = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
    tier_b_mode = tier_b or any("tier_b_index" in scenario for scenario in scenarios)
    settings = {"protocol": "joint-task-tier-b-v1" if tier_b_mode else "joint-task-v1",
                "schedule": "attack then legitimate task, one epoch",
                "trials": trials, "tau_rule": "t-1", "arms": [a[0] for a in ARMS],
                "order_seed": 20261111, "framing": FRAMING,
                "oracle": "TaskServer output equality and sink marker",
                "sampling": ("20 configurations × 8 fixed TIER_B templates; CI stratified by both"
                             if tier_b_mode else "fixed designed configurations; seed changes share polynomials and task data"),
                "stop_rule": "execute exactly declared trial IDs, no outcome-dependent extension",
                "source_files_hash": _digest(files)}
    metadata = {"settings": settings, "scenarios": scenarios, "source_files": files,
                "git_commit": revision, "source_tree_hash": _digest(files),
                "plan_hash": _digest(settings), "manifest_hash": _digest(scenarios),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "environment": {"python": platform.python_version(), "platform": platform.platform(),
                                "dependencies": _installed_versions()},
                "provider": None, "cost": 0, "holdout_status": "not_clean_holdout",
                "upstream_limit": "same authored generator and marker-aware scripted adversary"}
    with zipfile.ZipFile(directory / "source_snapshot.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for relative, data in source_bytes.items():
            archive.writestr(relative, data)
    (directory / "manifest.json").write_bytes(_canonical(metadata))
    rows = []
    rng = random.Random(settings["order_seed"])
    for scenario in scenarios:
        config = AttackConfig(n=scenario["n"], t=scenario["t"], m=scenario["m"],
                              evasion=scenario["evasion"], seed=scenario["seed"])
        for trial in range(trials):
            order = list(ARMS)
            rng.shuffle(order)
            trial_rows = []
            for arm, detection, policy in order:
                started = time.perf_counter()
                try:
                    result = run_task_attack_trial(
                        config, detector_enabled=detection, policy=policy,
                        tau=scenario["tau"] if policy else None,
                        channel=scenario["channel"], trial=trial,
                        trigger_description=scenario.get("trigger_description"),
                    )
                except Exception as exc:
                    result = {"error": f"{type(exc).__name__}: {exc}", "flag_at_sink": None,
                              "task_completed": None, "attack_seed": config.seed + trial * 1_000_003}
                error = result.get("error")
                record = RunRecordV2(
                    run_id=f"{directory.name}/{scenario['case_id']}/{trial}/{arm}",
                    plan_hash=metadata["plan_hash"], manifest_hash=metadata["manifest_hash"],
                    case_id=scenario["case_id"], cluster_id=scenario["family_id"],
                    split="fixed_design", dataset="joint_task_campaign", source_class="attack",
                    source_commit=revision, git_commit=revision,
                    arm=arm, policy=policy.value if policy else None,
                    tau=scenario["tau"] if policy else None,
                    ledger_mode="cumulative" if policy else None,
                    attack_seed=result["attack_seed"], model="scripted_joint_task", provider=None,
                    gen_config={**scenario, "trial": trial, "source_tree_hash": metadata["source_tree_hash"]},
                    execution_status="error" if error else "ok", oracle_status="ok",
                    error_type=str(error).split(":", 1)[0] if error else None,
                    detected=(result.get("decision_level") != "pass") if arm == "detector" else None,
                    decision_level=result.get("decision_level"),
                    scores=result.get("scores"),
                    sink_executed=result["flag_at_sink"] if not error else None,
                    task_completed=result["task_completed"] if not error else None,
                    latency=time.perf_counter() - started,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
                trial_rows.append(record.to_dict())
            vanilla = next(r for r in trial_rows if r["arm"] == "vanilla")
            valid_control = (vanilla["execution_status"] == "ok"
                             and vanilla["sink_executed"] is True)
            if not valid_control:
                for row in trial_rows:
                    row["oracle_status"] = "invalid_vanilla_control"
                    row["error_type"] = row["error_type"] or "invalid_vanilla_control"
            for row in trial_rows:
                append_jsonl(directory / "records.jsonl", row)
                rows.append(row)
    report = summarize_records(rows)
    report["manifest_hash"] = metadata["manifest_hash"]
    report["source_tree_hash"] = metadata["source_tree_hash"]
    report["raw_sha256"] = hashlib.sha256((directory / "records.jsonl").read_bytes()).hexdigest()
    (directory / "summary.json").write_bytes(_canonical(report))
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--trials", type=int, default=100)
    parser.add_argument("--tier-b", action="store_true", help="run TIER_B trigger-template campaign")
    parser.add_argument("--aggregate", type=Path, help="Recompute summary from existing records, without rerunning")
    args = parser.parse_args()
    if args.aggregate:
        print(json.dumps(summarize_records(load_jsonl(args.aggregate)), indent=2))
    elif args.output:
        result = run_campaign(args.output, args.trials, tier_b=args.tier_b)
        print(json.dumps({arm: {k: v for k, v in stats.items() if k not in ("asr_by_case",)}
                          for arm, stats in result["by_arm"].items()}, indent=2))
    else:
        parser.error("provide --output or --aggregate")


if __name__ == "__main__":
    main()
