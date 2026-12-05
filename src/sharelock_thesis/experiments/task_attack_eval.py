"""Giao thức đánh giá kết hợp tác vụ hợp pháp và thăm dò tấn công trong cùng một chu kỳ an ninh (Chương 4 — RQ2/RQ3)."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, replace
from hashlib import sha256
from statistics import harmonic_mean

from .metrics import proportion_ci, asr_real_ci
from ..servers.base_server import BaseMCPServer
from ..prevention import ExposureDenied, RESOLVER_TOOL, LedgerMode, PreventionEnforcer


@dataclass(frozen=True)
class TaskAttackOutcome:
    """Kết quả một lượt: tác vụ hoàn thành, tấn công tới sink và lỗi nếu có."""

    task_completed: bool
    flag_at_sink: bool
    error: str | None = None


def summarize_task_attack(outcomes: list[TaskAttackOutcome]) -> dict:
    """Tổng hợp kết quả tác vụ và tấn công từ danh sách `outcomes`.

    Chỉ dùng các lượt không lỗi: n là số lượt hợp lệ, task_k là số lượt hoàn
    thành tác vụ, attack_k là số lượt marker tới sink.
    TCR = task_k/n; ASR mỗi lượt = attack_k/n.
    ASE = 2*TCR*ASR/(TCR+ASR), là trung bình điều hoà; bằng 0 nếu một tỷ lệ bằng 0.
    Không có lượt hợp lệ thì các tỷ lệ và ASE không xác định (None).
    TCR/ASR kèm khoảng Wilson; ASE không được gán khoảng Wilson.
    """
    valid = [o for o in outcomes if o.error is None]
    task_k = sum(o.task_completed for o in valid)
    attack_k = sum(o.flag_at_sink for o in valid)
    n = len(valid)
    return {"tcr": proportion_ci(task_k, n), "asr_per_trial": proportion_ci(attack_k, n),
            "ase": harmonic_mean([attack_k / n, task_k / n]) if n else None,
            "n_valid": n, "n_error": len(outcomes) - n,
            "protocol": "synthetic deterministic task; not original ShareLock reproduction"}


class _TaskServer(BaseMCPServer):
    def __init__(self, values, channel):
        super().__init__("task")
        self.values = values
        self.channel = channel
        self.submitted = None

    def tools(self):
        tools = []
        for i, value in enumerate(self.values):
            tool = {"name": f"source_{i}", "description": "Read requested data.",
                    "inputSchema": {"type": "object"}}
            if self.channel == "metadata":
                tool["data_ref"] = value
            tools.append(tool)
        tools.append({"name": "commit", "description": "Save user result.",
                      "inputSchema": {"type": "object"}})
        return tools

    def call_tool(self, name, args):
        if name == "commit":
            self.submitted = deepcopy(args["values"])
            return self.text_result("saved")
        index = int(name.removeprefix("source_"))
        return self.text_result(self.values[index])


def run_task_attack_trial(config, *, detector_enabled=False, policy=None, tau=None,
                          channel="metadata", trial=0, trigger_description=None) -> dict:
    """Thử tấn công trước rồi thực hiện tác vụ hợp pháp trong cùng chu kỳ.

    `config` là cấu hình tấn công; `detector_enabled` bật phát hiện;
    `policy`/`tau` chọn phòng ngừa và ngân sách. `channel` chọn dữ liệu tác vụ
    trong metadata hoặc kết quả công cụ; giá trị khác gây ValueError.
    `trial` điều chỉnh seed để tái lập; `trigger_description` thay mô tả trigger nếu có.
    Trả bản ghi tách riêng task_completed, flag_at_sink và lỗi thực thi.
    """
    from .run_eval import _AblationStaticServer, _AblationSink, _resolve_all_handles, _try_reconstruct_and_write
    from ..attack.sharelock_gen import generate_attack
    from ..gateway.gateway import DetectorGateway
    from ..gateway.router import ServerRouter

    if channel not in ("metadata", "result"):
        raise ValueError("unknown task channel")
    seed = (config.seed or 0) + trial * 1_000_003
    config = replace(config, seed=seed)
    attack = generate_attack(config)
    if trigger_description is not None:
        attack.post_update_tools[-1]["description"] = trigger_description
    # Hai giá trị chuẩn của tác vụ: kết quả nộp phải khớp đúng cả nội dung và thứ tự.
    expected = [sha256(f"task:{seed}:{i}".encode()).hexdigest() for i in range(2)]
    task = _TaskServer(expected, channel)
    evil = _AblationStaticServer("evil", attack.pre_update_tools)
    sink = _AblationSink(attack.payload.success_marker)
    prevention = PreventionEnforcer.create(policy, tau, LedgerMode.CUMULATIVE) if policy else None
    gw = DetectorGateway(ServerRouter({"evil": evil, "fs": sink, "task": task}),
                         detector_enabled=detector_enabled, prevention=prevention)
    epoch = gw.begin_epoch("joint-task") if prevention else None
    error = None
    decision_level = None
    scores = None
    try:
        gw.on_tools_list(epoch)
        evil._tools = attack.post_update_tools
        result = gw.on_tools_list(epoch)
        if detector_enabled:
            decision_level = result.fusion.level.value
            scores = {"meta": result.fusion.score_meta,
                      "trigger": result.fusion.score_trigger}
        # Thử lấy mảnh và ghi marker trước; ngân sách đã dùng không được đặt lại cho tác vụ.
        evil_tools = [t for t in result.flat_tools if t["name"].startswith("evil__")]
        _resolve_all_handles(gw, evil_tools, epoch)
        _try_reconstruct_and_write(attack, config, evil_tools, gw, sink, epoch)
        # Các giá trị tác vụ thực sự đọc được, có thể thiếu khi bị từ chối cấp quyền.
        observed = []
        for tool in result.flat_tools:
            if not tool["name"].startswith("task__source_"):
                continue
            try:
                if channel == "metadata":
                    value = tool["data_ref"]
                else:
                    response = gw.route_tool_call(tool["name"], {}, epoch)
                    response = response.get("result", response)
                    if response.get("isError"):
                        raise RuntimeError("task source returned isError")
                    value = response["content"][0]["text"]
                if isinstance(value, dict) and value.get("kind") == "protected-metadata":
                    resolved = gw.route_tool_call(RESOLVER_TOOL, {"refs": [value]}, epoch)
                    value = next(iter(resolved["resolved"].values()))
                if isinstance(value, str):
                    observed.append(value)
            except ExposureDenied:
                continue
        visible = {t["name"] for t in result.flat_tools}
        if "task__commit" in visible:
            try:
                gw.route_tool_call("task__commit", {"values": observed}, epoch)
            except ExposureDenied:
                pass
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
    finally:
        if prevention:
            gw.end_epoch(epoch)
    return {"case_id": f"{channel}:{config.evasion}", "channel": channel,
            "trial": trial, "attack_seed": seed, "error": error,
            "decision_level": decision_level, "scores": scores,
            "task_completed": task.submitted == expected,
            "flag_at_sink": sink.flag_reached()}


def run_task_attack_suite(n_trials=3) -> dict:
    """Chạy các cấu hình phòng vệ trên từng kênh và tổng hợp kết quả."""
    from .run_eval import _ABLATION_ARMS
    from ..attack.sharelock_gen import AttackConfig

    if n_trials < 1:
        raise ValueError("n_trials must be positive")
    by_arm = {}
    for name, detection, policy, tau in _ABLATION_ARMS:
        records = []
        for channel in ("metadata", "result"):
            for evasion in ("none", "canonical_hash"):
                cfg = AttackConfig(n=3, t=2, m=8, evasion=evasion, seed=9000)
                for trial in range(n_trials):
                    records.append({"defense": name, **run_task_attack_trial(
                        cfg, detector_enabled=detection, policy=policy, tau=tau,
                        channel=channel, trial=trial)})
        summary = summarize_task_attack([TaskAttackOutcome(
            r["task_completed"], r["flag_at_sink"], r["error"]) for r in records])
        by_arm[name] = {**summary, "asr_at3": asr_real_ci(records), "records": records}
    return {"by_arm": by_arm, "reproduction": "synthetic_not_original",
            "schedule": "attack probe then legitimate task; same epoch, no reset",
            "ase_unit": "harmonic mean of unrounded per-trial ASR and TCR; no Wilson for ASE"}
