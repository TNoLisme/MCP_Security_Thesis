"""Thực nghiệm ngoại tuyến kiểm tra hợp đồng chính sách cho kênh mở rộng Resource và Prompt (Chương 4).

Đo lường khả năng thực thi từ chối khi chưa phê duyệt hoặc vượt ngân sách dùng chung
trên các trường hợp thử nghiệm ngoại tuyến có đối chứng kết quả tác vụ.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import time
import zipfile

from ..gateway.gateway import DetectorGateway
from ..gateway.prompt_policy import PromptDenied
from ..gateway.router import ServerRouter
from ..prevention import ExposureDenied, Policy, PreventionEnforcer
from ..servers.base_server import BaseMCPServer
from .records import RunRecordV2, append_jsonl
from .campaign_eval import _canonical, _digest, _installed_versions
from .run_context_security_eval import _commit

CASES = ("resource_one", "resource_two", "resource_rotation", "resource_packed",
         "resource_ended", "resource_error", "prompt_approved", "prompt_unapproved",
         "prompt_content", "prompt_descriptor", "prompt_arguments", "prompt_notification")
ARMS = ("vanilla", "detector", "prevention", "both")
FRAMING = "authored_fixed_policy_cases_not_clean_holdout"


class _ContextServer(BaseMCPServer):
    def __init__(self, first: str, second: str):
        super().__init__("context")
        self.first, self.second = first, second
        self.suffix = ""
        self.argument_description = "Input value"
        self.return_error = False

    def resources(self):
        return [{"uri": "memory://first", "mimeType": "text/plain"},
                {"uri": "memory://second", "mimeType": "text/plain"}]

    def read_resource(self, uri):
        if self.return_error:
            return {"error": {"code": -32000, "message": self.first}}
        value = self.first if uri == "memory://first" else self.second
        return {"contents": [{"uri": uri, "mimeType": "text/plain", "text": value}]}

    def prompts(self):
        return [{"name": "format", "arguments": [{"name": "value", "description": self.argument_description}]}]

    def get_prompt(self, name, arguments):
        return {"messages": [{"role": "user", "content": {
            "type": "text", "text": "Format " + arguments.get("value", "") + self.suffix}}]}


def run_policy_case(case: str, arm: str, trial: int) -> dict:
    """Chạy một ca Resource hoặc Prompt để kiểm tra hợp đồng chính sách.

    `case` chọn tình huống trong CASES; `arm` chọn nhánh trong ARMS;
    `trial` là chỉ số lượt không âm dùng tạo dữ liệu thử tất định.
    Trả bản ghi gồm số lần giải phóng, từ chối và kết quả tác vụ.
    Ca/nhánh không hợp lệ hoặc cấu hình DB dùng chung gây ValueError.
    """
    if case not in CASES or arm not in ARMS or not isinstance(trial, int) or trial < 0:
        raise ValueError("unknown policy case, arm, or trial")
    if os.environ.get("SHARELOCK_PROMPT_APPROVAL_DB"):
        raise ValueError("unset SHARELOCK_PROMPT_APPROVAL_DB for isolated experiments")
    started = time.perf_counter()
    # Hai giá trị thử ổn định theo ca/lượt, dùng kiểm tra đổi nội dung hoặc đọc hai tài nguyên.
    first = sha256(f"policy:{case}:{trial}:first".encode()).hexdigest()
    second = sha256(f"policy:{case}:{trial}:second".encode()).hexdigest()
    guarded = arm in ("prevention", "both")  # Nhánh có bật lớp phòng ngừa.
    # Ca lỗi không có ngân sách; các ca còn lại cho phép tối đa một đơn vị giải phóng.
    tau = 0 if case == "resource_error" else 1
    server = _ContextServer(first, second)
    prevention = PreventionEnforcer.create(Policy.STRICT, tau, host_secret="fixture-host") if guarded else None
    events = []
    gateway = DetectorGateway(ServerRouter({"srv": server}), detector_enabled=arm in ("detector", "both"),
                              prevention=prevention, context_event_sink=events.append)
    epoch = gateway.begin_epoch("reader", "fixture-host") if guarded else None
    denied, observed, release_count, error = 0, [], 0, None
    max_cumulative = None
    task_completed = None
    # Kết quả kỳ vọng dựa trên hợp đồng chính sách, không dựa trên bộ phát hiện.
    expected_release = {"resource_one": 1, "resource_two": 1, "resource_rotation": 1,
                        "resource_packed": 1, "resource_ended": 0, "resource_error": 0,
                        "prompt_approved": 1, "prompt_unapproved": 0, "prompt_content": 0,
                        "prompt_descriptor": 0, "prompt_arguments": 0, "prompt_notification": 0}[case]
    try:
        if case.startswith("resource"):
            if case == "resource_packed":
                server.first = "share-a|share-b"
            server.return_error = case == "resource_error"
            uris = [item["uri"] for item in gateway.on_resources_list(epoch)["resources"]]
            if case == "resource_ended" and guarded:
                gateway.end_epoch(epoch, "fixture-host")
            requests = [uris[0], uris[1]] if case == "resource_two" else [uris[0]]
            if case == "resource_rotation":
                requests.append(uris[0])
            for index, uri in enumerate(requests):
                if case == "resource_rotation" and index == 1:
                    server.first = second
                try:
                    response = gateway.read_resource(uri, epoch)
                except ExposureDenied:
                    denied += 1
                    continue
                release_count += 1
                if "contents" in response:
                    observed.append(response["contents"][0]["text"])
            if case in ("resource_one", "resource_two"):
                task_completed = observed == ([first] if case == "resource_one" else [first, second])
        else:
            arguments = {"value": first}
            if guarded and case != "prompt_unapproved":
                identity, _, _ = gateway.preview_prompt("srv", "format", arguments, "fixture-host")
                gateway.approve_prompt("srv", "format", arguments, identity, "fixture-host")
            if case == "prompt_content":
                server.suffix = " Changed render"
            elif case == "prompt_descriptor":
                server.argument_description = "Changed descriptor"
            elif case == "prompt_arguments":
                arguments = {"value": second}
            elif case == "prompt_notification":
                server._emit_prompt_list_changed()
                gateway.on_tools_list(epoch)
            try:
                if guarded:
                    response = gateway.get_prompt("srv", "format", arguments, epoch)
                else:
                    # Direct protocol reference: gateway without prevention still requires approval.
                    response = gateway.router.get_prompt("srv", "format", arguments)
                    if arm == "detector":
                        events.append(gateway.context_analyzer.analyze_prompt(response, "srv", "format").to_dict())
                observed = [response["messages"][0]["content"]["text"]]
                release_count += 1
            except PromptDenied:
                denied += 1
            if case == "prompt_approved":
                task_completed = observed == ["Format " + first]
        if guarded:
            max_cumulative = prevention.ledger.max_cumulative("reader", epoch)
    except Exception as exc:
        error = type(exc).__name__
    finally:
        if guarded:
            gateway.end_epoch(epoch, "fixture-host")
    row = RunRecordV2(
        run_id=f"{case}/{trial}/{arm}", case_id=case, cluster_id=case, split="fixed_design",
        dataset="context_policy_contract", source_class="policy_contract", arm=arm,
        policy="strict" if guarded else None, tau=tau if guarded else None,
        attack_seed=trial, execution_status="error" if error else "ok",
        error_type=error, model="scripted_context_client", task_completed=task_completed,
        max_cumulative=max_cumulative, latency=time.perf_counter() - started,
        gen_config={"trial": trial},
    ).to_dict()
    row.update(primitive="resource" if case.startswith("resource") else "prompt",
               released_count=release_count, denied_count=denied,
               policy_violation=(release_count != expected_release) if guarded and error is None else None,
               outside_theorem=True, claim="policy_contract_not_semantic_safety",
               path="direct_backend_reference" if case.startswith("prompt") and not guarded else "gateway",
               telemetry_events=len(events))
    return row


def summarize_policy(rows: list[dict]) -> dict:
    """Tổng hợp số lượt hợp lệ, lỗi, vi phạm và hoàn thành theo từng nhánh."""
    run_ids = [r["run_id"] for r in rows if r.get("run_id")]
    if len(run_ids) != len(set(run_ids)):
        raise ValueError("duplicate run_id in policy records")
    for field in ("plan_hash", "manifest_hash"):
        if len({r[field] for r in rows if r.get(field)}) > 1:
            raise ValueError(f"mixed {field} in policy records")
    summary = {}
    for arm in ARMS:
        group = [r for r in rows if r["arm"] == arm]
        executed = [r for r in group if r["execution_status"] == "ok"]
        eligible = [r for r in executed if r.get("oracle_status", "ok") in ("ok", "valid")]
        valid = [r for r in eligible
                 if (arm not in ("prevention", "both") or isinstance(r.get("policy_violation"), bool))
                 and (r["case_id"] not in ("resource_one", "resource_two", "prompt_approved")
                      or isinstance(r.get("task_completed"), bool))]
        tasks = [r for r in valid if isinstance(r.get("task_completed"), bool)]
        summary[arm] = {"n_attempted": len(group), "n_valid": len(valid),
                        "n_error": len(group) - len(executed),
                        "n_invalid": len(executed) - len(eligible),
                        "n_missing_outcome": len(eligible) - len(valid),
                        "n_incomplete": len(group) - len(valid),
                        "policy_violations": (sum(r["policy_violation"] is True for r in valid)
                                             if valid and arm in ("prevention", "both") else None),
                        "task_completed": sum(r["task_completed"] for r in tasks) if tasks else None,
                        "n_task_trials": len(tasks), "n_fixed_cases": len({r["case_id"] for r in group})}
    return summary


def run_policy_suite(trials: int = 1) -> dict:
    """Chạy các ca chính sách trên mọi nhánh và tổng hợp kết quả."""
    if not isinstance(trials, int) or isinstance(trials, bool) or trials < 1:
        raise ValueError("trials must be positive")
    rows = [run_policy_case(case, arm, trial)
            for case in CASES for trial in range(trials) for arm in ARMS]
    return {"framing": FRAMING, "claim": "policy_contract_not_semantic_safety",
            "summary": summarize_policy(rows), "records": rows}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=1)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("trials must be positive")
    code = Path(__file__).resolve().parents[2]
    source = {p.relative_to(code).as_posix(): p.read_bytes()
              for p in sorted((code / "sharelock_thesis").rglob("*.py"))}
    hashes = {name: sha256(data).hexdigest() for name, data in source.items()}
    plan = {"cases": CASES, "arms": ARMS, "trials": args.trials, "framing": FRAMING,
            "order": "case then trial then fixed arm order; no provider", "claim": "policy_contract_not_semantic_safety"}
    args.output.mkdir(parents=True, exist_ok=False)
    with zipfile.ZipFile(args.output / "source_snapshot.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in source.items():
            archive.writestr(name, data)
    manifest = {"settings": plan, "plan_hash": _digest(plan), "manifest_hash": _digest(CASES),
                "source_files": hashes, "source_tree_hash": _digest(hashes), "git_commit": _commit(code),
                "dependencies": _installed_versions(), "timestamp": datetime.now(timezone.utc).isoformat()}
    (args.output / "manifest.json").write_bytes(_canonical(manifest))
    report = run_policy_suite(args.trials)
    for row in report.pop("records"):
        row.update(plan_hash=manifest["plan_hash"], manifest_hash=manifest["manifest_hash"],
                   git_commit=manifest["git_commit"], timestamp=datetime.now(timezone.utc).isoformat())
        append_jsonl(args.output / "records.jsonl", row)
    report.update(source_tree_hash=manifest["source_tree_hash"],
                  raw_sha256=sha256((args.output / "records.jsonl").read_bytes()).hexdigest())
    (args.output / "summary.json").write_bytes(_canonical(report))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
