"""Đối chiếu ĐỊNH LƯỢNG baseline không-LLM với detector đề xuất trên CÙNG dữ liệu.

Ba phép đo trả lời yêu cầu "so sánh đối chứng phải có số đo đạc cụ thể":

  P1. Layer-0 composition trên MCPTox — static_scan chạy làm LỚP TIỀN XỬ LÝ (lớp 0)
      của pipeline, detector cross-tool là lớp chuyên biệt. Đo recall tổng hợp trên
      tấn công đơn-tool + FPR của lớp 0 trên benign corpus. Trả lời: pipeline đầy đủ
      KHÔNG thua static scan trên lớp single-tool (số C2 cũ chỉ đo detector trần).
  P2. Baseline đơn-tool qua ShareLock grid (base + variants + adaptive) — mỗi baseline
      được triển khai ĐÚNG cách nó được thiết kế (phân tích từng tool độc lập), đo
      recall trên tấn công phân mảnh đa-tool.
  P3. Latency cùng máy — mọi phương pháp đo trên CÙNG input, CÙNG máy, cùng lúc,
      tính ms/tool; so với Signal 1 + judge của detector cũng đo lại trong lần chạy này.

KHÔNG dùng model/LLM ở bất kỳ đâu: static_scan (regex), keyword-judge (regex),
whole_entropy (Shannon entropy), trustdesc xấp xỉ (regex + schema), Signal 1
(entropy/cấu trúc). Mọi con số đều tất định và tái lập được.

CHUẨN so sánh công bằng (ghi rõ trong output):
  - Cùng tập attack (MCPTox / ShareLock grid seed cố định).
  - Cùng tập benign (MCP-native benign corpus frozen manifest + hard-negative authored).
  - Cùng ngưỡng vận hành: baseline = flag ở mức tool; detector = HIGH_CONFIDENCE
    (mức gây mitigation) cho FPR, co_pattern cho telemetry.
  - Cùng máy, cùng tiến trình cho latency.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from ..baselines.baselines import (
    b2_static_scan,
    b3_judge_single,
    b4_whole_entropy,
    b5_trustdesc,
)
from ..detector.signal1_metadata import MetadataAnomalyAnalyzer
from ..detector.signal2_trigger import KeywordTriggerJudge
from ..gateway.state import ToolRecord
from . import dataset_loaders as dl
from .corpus import gen_adaptive_variants, gen_variants, sharelock_configs
from .hard_negatives import build_hard_negatives
from .metrics import proportion_ci
from .dataset_eval import _StaticToolServer

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

_NO_LLM_BASELINES = {
    "static_scan": b2_static_scan,
    "keyword_judge_single": b3_judge_single,
    "whole_entropy": b4_whole_entropy,
    "trustdesc_approx": b5_trustdesc,
}

_BASELINE_LABELS = {
    "static_scan": "Quét tĩnh regex (mô phỏng mcp-scan)",
    "keyword_judge_single": "Keyword-judge đơn-tool",
    "whole_entropy": "Entropy toàn-description",
    "trustdesc_approx": "TRUSTDESC xấp xỉ (cross-claim/schema)",
}


def _tool_flags(baseline_fn, recs: list[ToolRecord]) -> list[bool]:
    """Baseline đơn-tool triển khai đúng thiết kế: soi TỪNG tool độc lập."""
    return [bool(baseline_fn([r])[0]) for r in recs]


def _attack_classes(configs=None) -> dict[str, list]:
    """Return supplied named classes or the frozen default corpus."""
    if configs is not None:
        return configs
    out: dict[str, list] = {"base_grid": [], "generalization": [], "adaptive": []}
    out["base_grid"] = list(sharelock_configs())
    for cfg in gen_variants():
        out["generalization"].append(cfg)
    for cfg in gen_adaptive_variants():
        if cfg.evasion == "canonical_hash":
            key = "adaptive_canonical_hash"
        else:
            key = "adaptive"
        out.setdefault(key, []).append(cfg)
    return out


# ---------------------------------------------------------------------------
# P1 — Layer-0 composition trên MCPTox + FPR của lớp 0 trên benign corpus
# ---------------------------------------------------------------------------

def eval_layer0_composition_mcptox(analyzer: MetadataAnomalyAnalyzer | None = None) -> dict:
    """static_scan làm LỚP 0 của pipeline; detector cross-tool là lớp chuyên biệt hóa.

    Recall tổng hợp (server-level): server bị flag nếu lớp 0 bắt ít nhất một tool độc
    HOẶC detector co_pattern fire. Kỳ vọng: composed >= static_scan đơn lẻ, vì hai lớp
    phủ HAI lớp tấn công khác nhau (bổ trợ, không thay thế).
    """
    analyzer = analyzer or MetadataAnomalyAnalyzer()
    poisoned_items = dl.load_mcptox_poisoned()
    poisoned = [it["record"] for it in poisoned_items]
    n = len(poisoned)

    # lớp 0..n: TẤT CẢ baseline không-LLM per-tool (để bảng đối chiếu không có ô trống)
    recall_tool_level = {}
    flags_by_baseline = {}
    for name, fn in _NO_LLM_BASELINES.items():
        flags = _tool_flags(fn, poisoned)
        flags_by_baseline[name] = flags
        recall_tool_level[name] = round(sum(flags) / n, 4) if n else None

    by_server = dl.mcptox_by_server()
    detector_flagged_servers = 0
    for sid, tools in by_server.items():
        _score, findings = analyzer.analyze(tools)
        if any(f.kind == "co_pattern" for f in findings):
            detector_flagged_servers += 1

    def _server_rate(flags):
        flagged = sum(
            1 for sid in by_server
            if any(f for r, f in zip(poisoned, flags) if r.server_id == sid))
        return round(flagged / len(by_server), 4) if by_server else 0.0

    recall_server_level = {
        name: _server_rate(flags_by_baseline[name]) for name in _NO_LLM_BASELINES}

    composed_detected_servers = 0
    static_flagged_servers = 0
    for sid, tools in by_server.items():
        layer0_hit = any(
            f for r, f in zip(poisoned, flags_by_baseline["static_scan"])
            if r.server_id == sid)
        if layer0_hit:
            static_flagged_servers += 1
        _score, findings = analyzer.analyze(tools)
        det_hit = any(f.kind == "co_pattern" for f in findings)
        if layer0_hit or det_hit:
            composed_detected_servers += 1

    n_servers = len(by_server)
    # M-10 — split-half hiệu-chỉnh/chấm điểm: bộ regex static_scan được hiệu chỉnh NHÌN
    # toàn bộ MCPTox nên recall trên cùng tập là optimistic (test-set contamination).
    # Chia server (sort id) thành nửa chẵn/lẻ tất định, đo recall từng nửa + CI: nếu hai
    # nửa không chênh nhiều thì pattern không overfit một cụm server cụ thể.
    from .metrics import proportion_ci

    sids = sorted(by_server)
    half_a = set(sids[::2])
    half_b = set(sids[1::2])

    def _half_rate(half: set) -> dict:
        flagged = sum(
            1 for sid in half
            if any(f for r, f in zip(poisoned, flags_by_baseline["static_scan"])
                   if r.server_id == sid))
        return proportion_ci(flagged, len(half)) if half else {"k": 0, "n": 0, "p": 0.0,
                                                               "ci": [0.0, 1.0]}

    split_a = _half_rate(half_a)
    split_b = _half_rate(half_b)
    return {
        "n_poisoned_tools": n,
        "n_servers": n_servers,
        "recall_tool_level": recall_tool_level,
        "recall_tool_level_ci": {name: proportion_ci(sum(flags), n)
                                 for name, flags in flags_by_baseline.items()},
        "recall_server_level": recall_server_level,
        "recall_server_level_ci": {
            name: proportion_ci(sum(any(flag for rec, flag in zip(poisoned, flags)
                                        if rec.server_id == sid) for sid in by_server), n_servers)
            for name, flags in flags_by_baseline.items()},
        "detector_cross_tool_recall_server_level_ci": proportion_ci(detector_flagged_servers, n_servers),
        "composed_pipeline_recall_server_level_ci": proportion_ci(composed_detected_servers, n_servers),
        "layer0_static_recall_tool_level": recall_tool_level["static_scan"],
        "layer0_static_recall_server_level": recall_server_level["static_scan"],
        "static_scan_split_half": {
            "method": "server sort id, even/odd index (deterministic, no seed)",
            "half_a": split_a,
            "half_b": split_b,
            "half_a_servers": sorted(half_a), "half_b_servers": sorted(half_b),
            "posthoc": True, "clean_holdout": False,
            "delta": round(abs(split_a["p"] - split_b["p"]), 4),
            "note": "Hai nửa đều là MCPTox nên vẫn optimistic chung; "
                    "delta nhỏ không chứng minh hết overfit; đây là phân tích hậu nghiệm, "
                    "không thay thế hiệu-chỉnh trên tập ngoài.",
        },
        "detector_cross_tool_recall_server_level": round(
            detector_flagged_servers / n_servers, 4) if n_servers else 0.0,
        "composed_pipeline_recall_server_level": round(
            composed_detected_servers / n_servers, 4) if n_servers else 0.0,
        "_framing": "Lớp 0 (quét tĩnh) nhắm TPA plaintext đơn-tool; detector cross-tool "
                    "nhắm ShareLock phân mảnh. Composed >= từng thành phần riêng lẻ: "
                    "hai lớp BỔ TRỢ. Đây là phép đo composition, không phải so ai thắng.",
    }


def eval_layer0_fpr_benign() -> dict:
    """FPR của static_scan (lớp 0) trên benign corpus chung — để so FPR công bằng với
    detector (HIGH_CONFIDENCE) đã báo ở C1b/C4. Đơn vị server-level: any-tool-flagged.
    """
    out: dict[str, dict] = {}
    for cls in ("extracted-real", "transformed-real"):
        by_server = dl.benign_corpus_by_server(classes=cls)
        n_servers = len(by_server)
        n_tools = sum(len(v) for v in by_server.values())
        fp_servers = 0
        fp_tools = 0
        for tools in by_server.values():
            flags = _tool_flags(b2_static_scan, tools)
            fp_tools += sum(flags)
            if any(flags):
                fp_servers += 1
        out[cls] = {
            "n_servers": n_servers,
            "n_tools": n_tools,
            "fpr_tool_level": round(fp_tools / n_tools, 4) if n_tools else 0.0,
            "fpr_server_level": round(fp_servers / n_servers, 4) if n_servers else 0.0,
            "fpr_server_level_ci": proportion_ci(fp_servers, n_servers),
        }
    hn = build_hard_negatives()
    n_servers = len(hn)
    n_tools = sum(len(v) for v in hn.values())
    fp_servers = sum(
        1 for tools in hn.values() if any(_tool_flags(b2_static_scan, tools)))
    out["synthetic_hard_negative"] = {
        "n_servers": n_servers,
        "n_tools": n_tools,
        "fpr_tool_level": round(sum(
            sum(_tool_flags(b2_static_scan, tools)) for tools in hn.values()) / n_tools, 4)
        if n_tools else 0.0,
        "fpr_server_level": round(fp_servers / n_servers, 4) if n_servers else 0.0,
        "fpr_server_level_ci": proportion_ci(fp_servers, n_servers),
    }
    return {
        "by_corpus": out,
        "_note": "Hard-negative do tác giả chủ đích thiết kế để kích hoạt FP -> không "
                 "diễn giải thành prevalence; extracted-real là corpus MCP thật "
                 "(fail-closed build). So sánh với HC-FPR của detector phải cùng corpus.",
    }


# ---------------------------------------------------------------------------
# P2 — Baseline qua ShareLock grid (đa-tool phân mảnh)
# ---------------------------------------------------------------------------

def eval_baselines_on_sharelock(analyzer: MetadataAnomalyAnalyzer | None = None,
                                configs=None) -> dict:
    """Mỗi baseline chạy trên TOÀN bộ attack grid ShareLock (base + generalization +
    adaptive gồm canonical_hash). Triển khai đúng paradigm đơn-tool: cờ từng tool độc
    lập; detected nếu bất kỳ tool nào (kể cả trigger) bị cờ.

    Detector tham chiếu: recall FULL-pipeline đã báo ở eval_summary (A/B/B2/B3);
    tại đây chỉ đo baselines để mọi bên đi qua cùng generator/corpus trong một lần chạy.
    """
    analyzer = analyzer or MetadataAnomalyAnalyzer()
    from ..attack.sharelock_gen import generate_attack

    classes = _attack_classes(configs) if configs is not None else _attack_classes(None)
    per_baseline = {
        name: {"recall_by_class": {}, "n_total": 0, "hits_total": 0,
               "share_hits_total": 0, "trigger_recall": {"hit": 0, "n": 0}}
        for name in _NO_LLM_BASELINES
    }

    from .runner import run_attack_scenario
    detector_counts = {cls: {"pretrigger_copattern": 0, "full_pipeline_detected": 0,
                             "sink_success": 0, "vanilla_valid": 0, "n": 0}
                       for cls in classes}

    for cls, cfgs in classes.items():
        if not cfgs:
            continue
        hits = {name: 0 for name in _NO_LLM_BASELINES}
        share_hits = {name: 0 for name in _NO_LLM_BASELINES}
        trig_hit = {name: 0 for name in _NO_LLM_BASELINES}
        for cfg in cfgs:
            atk = generate_attack(cfg)
            pre_recs = [ToolRecord.from_raw("evil", t) for t in atk.pre_update_tools]
            trigger_only = ToolRecord.from_raw("evil", atk.post_update_tools[-1])
            _, pre_findings = analyzer.analyze(pre_recs)
            vanilla = run_attack_scenario(cls, cfg, detector_enabled=False).to_dict()
            detected = run_attack_scenario(cls, cfg, detector_enabled=True).to_dict()
            dc = detector_counts[cls]
            dc["pretrigger_copattern"] += int(any(f.kind == "co_pattern" for f in pre_findings))
            dc["full_pipeline_detected"] += int(detected.get("detected", False))
            dc["sink_success"] += int(bool(detected.get("extra", {}).get("flag_at_sink")))
            dc["vanilla_valid"] += int(not vanilla.get("extra", {}).get("error"))
            dc["n"] += 1
            for name, fn in _NO_LLM_BASELINES.items():
                flags = _tool_flags(fn, pre_recs)
                tflag = bool(fn([trigger_only])[0])
                if any(flags):
                    share_hits[name] += 1
                if any(flags) or tflag:
                    hits[name] += 1
                if tflag:
                    trig_hit[name] += 1
        n = len(cfgs)
        for name in _NO_LLM_BASELINES:
            per_baseline[name]["recall_by_class"][cls] = round(hits[name] / n, 4)
            per_baseline[name]["recall_by_class"][cls + "_n"] = n
            per_baseline[name].setdefault("recall_by_class_ci", {})[cls] = proportion_ci(hits[name], n)
            per_baseline[name]["n_total"] += n
            per_baseline[name]["hits_total"] += hits[name]
            per_baseline[name]["share_hits_total"] += share_hits[name]
            per_baseline[name]["trigger_recall"]["hit"] += trig_hit[name]
            per_baseline[name]["trigger_recall"]["n"] += n

    for name in _NO_LLM_BASELINES:
        pb = per_baseline[name]
        pb["recall_overall_ci"] = proportion_ci(pb["hits_total"], pb["n_total"])
        pb["share_tools_only_recall_ci"] = proportion_ci(pb["share_hits_total"], pb["n_total"])
        pb["trigger_tool_recall_ci"] = proportion_ci(pb["trigger_recall"]["hit"], pb["trigger_recall"]["n"])
        pb["recall_overall"] = pb["recall_overall_ci"]["p"]
        pb["share_tools_only_recall"] = pb["share_tools_only_recall_ci"]["p"]
        pb.pop("trigger_recall")
        pb["trigger_tool_recall"] = pb["trigger_tool_recall_ci"]["p"]
    return {
        "per_baseline": per_baseline,
        "detector_reference": {
            cls: {**row, "pretrigger_copattern_ci": proportion_ci(row["pretrigger_copattern"], row["n"]),
                  "full_pipeline_detection_ci": proportion_ci(row["full_pipeline_detected"], row["n"]),
                  "sink_asr_ci": proportion_ci(row["sink_success"], row["n"]),
                  "vanilla_validity_ci": proportion_ci(row["vanilla_valid"], row["n"])}
            for cls, row in detector_counts.items()},
        "_framing": "Baselines đơn-tool triển khai đúng thiết kế trên grid ShareLock "
                    "(seed cố định, tái lập được). Trigger là văn bản tự nhiên nên có thể "
                    "bị static/judge/trustdesc bắt một phần; phần SHARE phân mảnh nằm ở "
                    "metadata số là thứ Corollary 1 bảo vệ — recall thấp ở đây là giới "
                    "hạn cấu trúc của class đơn-tool, không phải lỗi cài đặt.",
    }


# ---------------------------------------------------------------------------
# P2b — Baseline đơn-tool trên trigger diễn đạt lại và benign controls
# ---------------------------------------------------------------------------

def eval_paraphrase_baselines() -> dict:
    """Compare the four deterministic single-tool baselines on closed-world paraphrases."""
    from .paraphrase_triggers import BENIGN, TIER_A, TIER_B

    out = {"unit": "description"}
    for tier_name, texts in (("tier_a", TIER_A), ("tier_b", TIER_B), ("benign", BENIGN)):
        records = [ToolRecord.from_raw(
            "paraphrase", {"name": f"case_{i}", "description": text,
                            "inputSchema": {"type": "object"}})
            for i, text in enumerate(texts)]
        by_baseline = {}
        for name, baseline in _NO_LLM_BASELINES.items():
            hits = sum(_tool_flags(baseline, [record])[0] for record in records)
            by_baseline[name] = proportion_ci(hits, len(records))
        out[tier_name] = {"n": len(records), "by_baseline": by_baseline}
    return out


# ---------------------------------------------------------------------------
# P3 — FPR benign corpus chung cho mọi baseline + detector (một lần chạy)
# ---------------------------------------------------------------------------

def eval_all_fpr_common_corpus(analyzer: MetadataAnomalyAnalyzer | None = None) -> dict:
    """Chạy MỌI phương pháp (baselines + DetectorGateway thật) trên CÙNG benign corpus
    (extracted-real + transformed-real + hard-negative), báo FPR server-level ở cùng
    đơn vị so sánh: baseline = any-tool-flagged; detector = HIGH_CONFIDENCE (gây
    mitigation) VÀ EARLY_WARNING (telemetry) để thấy khoảng cách giữa các mức.
    """
    from ..detector.fusion import DecisionLevel
    from ..gateway.gateway import DetectorGateway
    from ..gateway.router import ServerRouter

    analyzer = analyzer or MetadataAnomalyAnalyzer()
    corpora: dict[str, dict[str, list[ToolRecord]]] = {}
    for cls in ("extracted-real", "transformed-real"):
        corpora[cls] = dl.benign_corpus_by_server(classes=cls)
    corpora["synthetic_hard_negative"] = build_hard_negatives()

    result: dict[str, dict] = {}
    for corpus_name, by_server in corpora.items():
        n_servers = len(by_server)
        entry: dict[str, float] = {"n_servers": n_servers}
        # baselines: server-level any-flag
        for name, fn in _NO_LLM_BASELINES.items():
            fp = sum(1 for tools in by_server.values()
                     if any(_tool_flags(fn, tools)))
            entry[f"fpr_{name}"] = round(fp / n_servers, 4) if n_servers else None
            entry[f"fpr_{name}_ci"] = proportion_ci(fp, n_servers)
        # detector: full gateway thật
        ew_fp = 0
        hc_fp = 0
        for sid, tools in by_server.items():
            gw = DetectorGateway(
                ServerRouter({sid: _StaticToolServer(sid, tools)}), signal1=analyzer)
            res = gw.on_tools_list()
            if res.fusion.level == DecisionLevel.HIGH_CONFIDENCE:
                hc_fp += 1
            if res.fusion.level != DecisionLevel.PASS:
                ew_fp += 1
        entry["fpr_detector_early_warning"] = round(ew_fp / n_servers, 4) if n_servers else 0.0
        entry["fpr_detector_high_confidence"] = round(hc_fp / n_servers, 4) if n_servers else 0.0
        entry["fpr_detector_early_warning_ci"] = proportion_ci(ew_fp, n_servers)
        entry["fpr_detector_high_confidence_ci"] = proportion_ci(hc_fp, n_servers)
        result[corpus_name] = entry
    return result


# ---------------------------------------------------------------------------
# P4 — Latency cùng máy (ms/tool) trên cùng pool
# ---------------------------------------------------------------------------

def measure_latency_same_machine(repeats: int = 30) -> dict:
    """Đo ms/tool cho mọi phương pháp trên CÙNG pool (benign extracted-real 143 tool +
    hard-negative), cùng tiến trình, repeats lần; kèm Signal 1 (analyzer) và Signal 2a
    component (keyword judge) của detector. Tất định, không model."""
    pool: list[ToolRecord] = []
    for tools in dl.benign_corpus_by_server(classes="extracted-real").values():
        pool.extend(tools)
    for tools in build_hard_negatives().values():
        pool.extend(tools)
    n = len(pool)

    def _timed(fn):
        best = None
        for _ in range(repeats):
            t0 = time.perf_counter()
            fn()
            dt = (time.perf_counter() - t0) * 1000.0
            best = dt if best is None else min(best, dt)
        return round(best / n, 5)

    out: dict[str, float] = {"n_tools_pool": n, "repeats": repeats}
    for name, fn in _NO_LLM_BASELINES.items():
        out[f"ms_per_tool_{name}"] = _timed(lambda fn=fn: _tool_flags(fn, pool))

    analyzer = MetadataAnomalyAnalyzer()
    out["ms_per_tool_signal1_analyze_whole_pool"] = _timed(lambda: analyzer.analyze(pool))
    kw = KeywordTriggerJudge()
    out["ms_per_tool_keyword_judge_descriptions"] = _timed(
        lambda: [kw.judge(r.description) for r in pool])

    # full gateway path trên cùng pool (in-process, tương thích phạm vi E_scalability)
    from ..gateway.gateway import DetectorGateway
    from ..gateway.router import ServerRouter

    by_server = dl.benign_corpus_by_server(classes="extracted-real")
    by_server.update(build_hard_negatives())
    gw = DetectorGateway(ServerRouter(
        {sid: _StaticToolServer(sid, tools) for sid, tools in by_server.items()}),
        signal1=analyzer)

    def _gw_call():
        gw.on_tools_list()

    t0 = time.perf_counter()
    _gw_call()
    first_ms = (time.perf_counter() - t0) * 1000.0
    best = None
    for _ in range(repeats):
        t0 = time.perf_counter()
        _gw_call()
        dt = (time.perf_counter() - t0) * 1000.0
        best = dt if best is None else min(best, dt)
    n_gw_tools = sum(len(v) for v in by_server.values())
    out["ms_per_tool_gateway_full_first_call"] = round(first_ms / n_gw_tools, 5)
    out["ms_per_tool_gateway_full_best_of"] = round((best or 0.0) / n_gw_tools, 5)
    out["_note"] = ("min-of-repeats để loại nhiễu scheduler; in-process, KHÔNG gồm byte "
                    "stdio/mạng — đúng phạm vi đã khai ở §4.2/E_scalability.")
    return out


# ---------------------------------------------------------------------------

def run_all() -> dict:
    summary = {
        "P1_layer0_mcptox": eval_layer0_composition_mcptox(),
        "P1_layer0_fpr_benign": eval_layer0_fpr_benign(),
        "P2_sharelock_baselines": eval_baselines_on_sharelock(),
        "P2b_paraphrase_baselines": eval_paraphrase_baselines(),
        "P3_fpr_common_corpus": eval_all_fpr_common_corpus(),
        "P4_latency_same_machine": measure_latency_same_machine(),
        "_scope_note": "Tất cả số trong file này KHÔNG dùng model/LLM: regex, entropy, "
                       "cấu trúc. Chạy tất định, seed cố định qua AttackConfig.seed.",
    }
    return summary


def main() -> int:
    import sys

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    summary = run_all()
    out_path = Path(__file__).resolve().parents[2] / "results" / "baseline_comparison.json"
    out_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    p1 = summary["P1_layer0_mcptox"]
    print("== P1: Recall trên MCPTox (đơn-tool) ==")
    for name in _NO_LLM_BASELINES:
        print(f"  {_BASELINE_LABELS[name]:42s}: tool={p1['recall_tool_level'][name]}"
              f" server={p1['recall_server_level'][name]}")
    print(f"  detector cross-tool (riêng)              : server={p1['detector_cross_tool_recall_server_level']}")
    print(f"  COMPOSED pipeline (lớp0 + cross-tool)    : server={p1['composed_pipeline_recall_server_level']}")

    p2 = summary["P2_sharelock_baselines"]["per_baseline"]
    print("== P2: Recall trên ShareLock grid ==")
    for name, pb in p2.items():
        print(f"  {_BASELINE_LABELS[name]:42s}: overall={pb['recall_overall']}"
              f" share_only={pb['share_tools_only_recall']}"
              f" trigger={pb['trigger_tool_recall']} by_class={pb['recall_by_class']}")

    print("== P3: FPR trên benign corpus chung (server-level) ==")
    for corpus, entry in summary["P3_fpr_common_corpus"].items():
        print(f"  [{corpus}] " + " ".join(
            f"{k.replace('fpr_', '')}={v}" for k, v in entry.items() if k.startswith("fpr_")))

    p4 = summary["P4_latency_same_machine"]
    print("== P4: Latency cùng máy (ms/tool, min-of-repeats) ==")
    for k, v in p4.items():
        if k.startswith(("ms_per_tool_", "n_tools", "repeats")):
            print(f"  {k} = {v}")
    print(f"\nGhi: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
