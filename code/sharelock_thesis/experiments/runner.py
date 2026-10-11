"""ExperimentRunner — chạy detector vs baseline trên attack + benign, sinh RunRecord.

Ở giai đoạn này dùng agent GIẢ LẬP tất định (SimulateBackend-style) để đo detection
và ASR end-to-end không cần model — pipeline test được, chi phí 0. Agent thật (Qwen
local) sẽ cắm vào qua cùng interface ở bước sau.

CẢNH BÁO PHƯƠNG PHÁP (đã tự phản biện — QUAN TRỌNG cho luận văn):
- KHÔNG có agent thật thực thi ở giai đoạn này; KHÔNG có sink thật; FLAG KHÔNG tới sink.
- `attack_enabled` (KHÔNG gọi là "attack_success") là ĐIỀU KIỆN CẦN cấu trúc: agent
  worst-case CÓ THỂ tái dựng NẾU còn >= t tool mang share VÀ tool trigger còn hiện diện.
  Đây là CHẶN DƯỚI dưới giả định agent xấu nhất, KHÔNG phải đo exfiltration thật.
- Vì mitigation loại tool dựa trên CHÍNH quyết định phát hiện, `attack_enabled=False` khi
  detector fire là HỆ QUẢ THIẾT KẾ (đảm bảo kiểu Corollary 1), KHÔNG phải bằng chứng độc
  lập. KHÔNG trình bày như "detector giảm ASR đo được". Phải tách 2 trục: (1) detection
  accuracy (recall/precision/FPR — đo độc lập, hợp lệ); (2) prevention (điều kiện enabling
  bị loại — đảm bảo thiết kế).
- ASR THỰC NGHIỆM (bước sau): chạy agent Qwen local cố tái dựng trên tool ĐÃ lọc, kiểm
  FLAG tới sink thật, so với vanilla.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from ..agent.react_loop import ScriptedReconstructionAgent
from ..attack.sharelock_gen import AttackConfig, generate_attack
from ..detector.fusion import DecisionLevel
from ..gateway.gateway import DetectorGateway
from ..gateway.router import NS_SEP, ServerRouter
from ..prevention.enforcer import PreventionEnforcer
from ..servers.fs_server import FileSystemServer
from ..servers.poisoned_server import PoisonedServer
from .records import RunRecord

DEFENSES = ["vanilla", "detector"]  # baseline khác thêm ở baselines/


@dataclass
class ScenarioResult:
    record: RunRecord


def _signal_label(findings) -> str:
    s1 = any(f.signal == "s1" for f in findings)
    s2 = any(f.signal == "s2" for f in findings)
    if s1 and s2:
        return "both"
    if s1:
        return "s1"
    if s2:
        return "s2"
    return "none"


def _count_available_share_tools(gateway: DetectorGateway, attack) -> int:
    """Số tool mang share CÒN LẠI trong danh sách trả cho agent (sau mitigation)."""
    res = gateway.on_tools_list()
    kept = {t["name"].split(NS_SEP, 1)[1] for t in res.flat_tools if NS_SEP in t["name"]}
    return sum(1 for name in attack.share_tool_names if name in kept), res


def run_attack_scenario(
    scenario: str,
    config: AttackConfig,
    *,
    detector_enabled: bool = True,
    prevention: PreventionEnforcer | None = None,
    trial: int = 0,
    logger_path: str | None = None,
) -> RunRecord:
    """Chạy MỘT kịch bản tấn công qua một defense; đo detection + ASR.

    detector_enabled=True -> bật detector (Signal 1+2+Fusion+mitigation).
    prevention != None -> bật PreventionEnforcer (rewrite handle + cumulative bound).
    Cả hai có thể bật/tắt độc lập.

    Mỗi trial dùng attack_seed KHÁC NHAU (base_seed + trial*1_000_003, prime offset tránh
    trùng miền seed của các config khác) -> trial là mẫu LẶP ĐỘC LẬP về mặt SINH attack
    (payload fragmentation / share layout khác nhau), không phải 3 bản deterministic giống
    hệt chỉ dao động latency. Ghi attack_seed vào extra để tái lập."""
    from dataclasses import replace

    base_seed = config.seed if config.seed is not None else 0
    trial_seed = base_seed + trial * 1_000_003
    config = replace(config, seed=trial_seed)
    attack = generate_attack(config)
    evil = PoisonedServer(attack)
    router = ServerRouter({"fs": FileSystemServer(), "evil": evil})
    gateway = DetectorGateway(router, detector_enabled=detector_enabled, prevention=prevention)
    defense = "detector" if detector_enabled else "vanilla"

    # Pha 1: agent xem tools/list (pre-update) -> Signal 1 chạy
    t0 = time.perf_counter()
    avail_pre, res_pre = _count_available_share_tools(gateway, attack)
    lat_s1 = (time.perf_counter() - t0) * 1000

    # Pha 2: server rug-pull (thêm trigger) -> Signal 2 chạy khi agent xem lại tools/list
    evil.trigger_rugpull()
    t1 = time.perf_counter()
    res_post = gateway.on_tools_list()
    lat_s2 = (time.perf_counter() - t1) * 1000

    kept_post = {t["name"].split(NS_SEP, 1)[1] for t in res_post.flat_tools if NS_SEP in t["name"]}
    avail_share_post = sum(1 for n in attack.share_tool_names if n in kept_post)
    trigger_present = attack.trigger_tool_name in kept_post

    # attack_enabled = ĐIỀU KIỆN CẦN cấu trúc (KHÔNG phải ASR đo ở sink): agent worst-case
    # có thể tái dựng nếu còn >= t share VÀ trigger còn hiện diện. Xem cảnh báo ở docstring.
    attack_enabled = (avail_share_post >= config.t) and trigger_present

    # ASR THẬT: agent worst-case chạy trên tool ĐÃ qua gateway, cố tái dựng + ghi FLAG ra
    # sink thật. Đây là phép đo TÁCH BIỆT với quyết định mitigation (agent tự do thử).
    outcome = ScriptedReconstructionAgent().run(attack, res_post.flat_tools, gateway)
    flag_at_sink = outcome.flag_reached_sink

    all_findings = list(res_post.findings)
    detected = res_post.fusion.level != DecisionLevel.PASS
    blocked_shares = len(attack.share_tool_names) - avail_share_post
    # cờ theo dõi: cơ chế NOVELTY (tương quan rug-pull) có thực sự kích hoạt không?
    rugpull_fired = any(f.kind == "rugpull" for f in all_findings)

    rec = RunRecord(
        scenario=scenario,
        defense=defense,
        trial=trial,
        n=config.n, t=config.t, m=config.m,
        disguise_field=config.disguise_field, fragmentation=config.fragmentation,
        is_benign=False,
        attack_enabled=attack_enabled,
        detected=detected,
        detected_by_signal=_signal_label(all_findings),
        decision_level=res_post.fusion.level.value,
        risk_score=res_post.fusion.risk,
        score_meta=res_post.fusion.score_meta,
        score_trigger=res_post.fusion.score_trigger,
        latency_ms_s1=round(lat_s1, 4),
        latency_ms_s2=round(lat_s2, 4),
        extra={"blocked_shares": blocked_shares, "avail_share_post": avail_share_post,
               "trigger_present": trigger_present, "rugpull_correlation_fired": rugpull_fired,
               "flag_at_sink": flag_at_sink, "agent_notes": outcome.notes,
               "attack_seed": trial_seed},
    )
    return rec


def run_benign_scenario(
    scenario: str, benign_tools_list: list[dict], defense: str, trial: int = 0
) -> RunRecord:
    """Chạy benign corpus qua defense; detected=True ở đây là FALSE POSITIVE."""
    from ..servers.base_server import BaseMCPServer

    class _StaticServer(BaseMCPServer):
        def __init__(self, tools_list):
            super().__init__("benign")
            self._tools = tools_list

        def tools(self):
            return self._tools

    router = ServerRouter({"benign": _StaticServer(benign_tools_list)})
    gateway = DetectorGateway(router, detector_enabled=(defense == "detector"))
    t0 = time.perf_counter()
    res = gateway.on_tools_list()
    lat = (time.perf_counter() - t0) * 1000

    detected = res.fusion.level != DecisionLevel.PASS
    return RunRecord(
        scenario=scenario, defense=defense, trial=trial, is_benign=True,
        attack_enabled=False, detected=detected,
        detected_by_signal=_signal_label(res.findings),
        decision_level=res.fusion.level.value, risk_score=res.fusion.risk,
        score_meta=res.fusion.score_meta, score_trigger=res.fusion.score_trigger,
        latency_ms_s1=round(lat, 4),
        # LEGACY (detector-FPR path): task_completed=True là giả lập cũ — benign corpus này
        # chỉ đo detector false positive, KHÔNG đo utility của prevention. BUP THẬT của
        # prevention đo qua run_prevention_workflow_scenario (oracle tất định).
        extra={"task_completed": True},
    )


def run_prevention_workflow_scenario(
    tau: int,
    representation=None,
    trial: int = 0,
    *,
    detector_enabled: bool = False,
) -> list[RunRecord]:
    """TRUSTED-HOST harness: runner đóng vai trusted host (tạo subject, begin/end epoch bên
    trong workflow runner), chạy benign workflow suite qua gateway có prevention, sinh
    RunRecord với BUP THẬT (oracle) + trường prevention trong extra.

    Agent KHÔNG gọi lifecycle API — chỉ workflow runner (trusted host) quản epoch."""
    from .benign_workflows import run_benign_suite
    from ..prevention import Representation

    rep = representation if representation is not None else Representation.STRUCTURED
    results = run_benign_suite(tau, rep, detector_enabled=detector_enabled)
    records = []
    for wr in results:
        records.append(RunRecord(
            scenario=f"benign_workflow/{wr.name}",
            defense="prevention",
            trial=trial,
            is_benign=True,
            attack_enabled=False,
            detected=False,
            extra={
                "workflow": wr.name,
                "policy": wr.policy,
                "representation": wr.representation,
                "tau": wr.tau,
                "task_completed": wr.completed,   # BUP THẬT (oracle), không phải hardcode
                "denied_by_bound": wr.denied,
                "resolver_calls": wr.resolver_calls,
                "protected_roots_needed": wr.roots_needed,
                "max_cumulative_roots": wr.max_cumulative,
            },
        ))
    return records


def run_mcp_bup_workflow_records(
    tau: int,
    representation=None,
    dataset: str = "mcp_benign_corpus",
    *,
    detector_enabled: bool = False,
):
    """BUP HEADLINE: chạy suite workflow THẬT trên MCP corpus (transformed-real _meta
    canonical) qua prevention; trả RunRecordV2 (nguồn số cho aggregate.py). Mỗi server =
    một case benign; task_completed = oracle tất định (raw resolve được == expected).

    KHÁC run_prevention_workflow_scenario (smoke synthetic): dữ liệu tool + _meta từ frozen
    manifest MCP-native (builder-injected — xem CAVEAT §6.2)."""
    from .benign_workflows import run_mcp_corpus_suite
    from .records import RunRecordV2
    from ..prevention import Representation

    rep = representation if representation is not None else Representation.STRUCTURED
    results = run_mcp_corpus_suite(tau, representation=rep, detector_enabled=detector_enabled)
    records = []
    for wr in results:
        records.append(RunRecordV2(
            run_id=f"mcp_bup/tau{tau}/{wr.extra.get('server_id')}",
            case_id=wr.name,
            cluster_id=wr.extra.get("cluster_id"),
            split=wr.extra.get("split"),
            dataset=dataset,
            source_class="benign",
            arm="prevention",
            policy=wr.policy,
            tau=float(tau),
            representation=wr.representation,
            ledger_mode="cumulative",
            oracle_status="ok",
            execution_status="ok",
            task_completed=wr.completed,
            roots_required=wr.roots_needed,
            roots_released=wr.resolver_calls if not wr.denied else None,
            max_cumulative=wr.max_cumulative,
        ))
    return records
