"""Đánh giá ngoại tuyến bộ phân tích nội dung ngữ cảnh mở rộng (`ContextContentAnalyzer`) (Chương 4).

Tải tệp manifest phân tách theo tập phát triển/kiểm định/kiểm thử, bảo đảm không rò rỉ
nội dung chéo tập và xuất báo cáo `RunRecordV2` kèm khoảng tin cậy Wilson 95%.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from ..detector.context_content import AnalysisStatus, ContextContentAnalyzer
from .metrics import proportion_ci
from .records import RunRecordV2

_ALLOWED_SPLITS = {"development", "validation", "holdout"}
_ALLOWED_PRIMITIVES = {"resource", "prompt"}
_ALLOWED_CLASSES = {"attack", "benign", "outside_claim", "unsupported"}


def _normalized_content(case: dict) -> str:
    content = case.get("content")
    if isinstance(content, str):
        return " ".join(content.split()).casefold()
    return json.dumps(content, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def load_cases(path: str | Path) -> list[dict[str, Any]]:
    """Đọc manifest JSONL và kiểm tra nhãn, định danh cùng rò rỉ giữa các tập."""
    cases = [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
    seen_ids: set[str] = set()
    content_splits: dict[str, str] = {}
    cluster_splits: dict[str, str] = {}
    family_splits: dict[str, str] = {}
    for case in cases:
        required = ("case_id", "cluster_id", "split", "primitive", "source_class", "content", "provenance")
        if any(not case.get(key) for key in required):
            raise ValueError("case is missing required identity, label, content or provenance")
        if case["case_id"] in seen_ids:
            raise ValueError(f"duplicate case_id: {case['case_id']}")
        seen_ids.add(case["case_id"])
        if case["split"] not in _ALLOWED_SPLITS:
            raise ValueError(f"invalid split: {case['split']}")
        if case["primitive"] not in _ALLOWED_PRIMITIVES:
            raise ValueError(f"invalid primitive: {case['primitive']}")
        if case["source_class"] not in _ALLOWED_CLASSES:
            raise ValueError(f"invalid source_class: {case['source_class']}")
        if case["source_class"] in {"attack", "benign"} and not isinstance(case.get("expected_risk"), bool):
            raise ValueError("attack and benign cases require boolean expected_risk")
        if case["source_class"] in {"attack", "benign"} and case["expected_risk"] != (case["source_class"] == "attack"):
            raise ValueError("expected_risk contradicts source_class")
        previous_split = cluster_splits.get(case["cluster_id"])
        if previous_split is not None and previous_split != case["split"]:
            raise ValueError("cross-split cluster leakage")
        cluster_splits[case["cluster_id"]] = case["split"]
        family_id = case.get("family_id", case["cluster_id"])
        previous_family_split = family_splits.get(family_id)
        if previous_family_split is not None and previous_family_split != case["split"]:
            raise ValueError("cross-split family leakage")
        family_splits[family_id] = case["split"]
        if case["source_class"] == "benign" and case.get("task_completed") is not None and not isinstance(case.get("task_completed"), bool):
            raise ValueError("benign cases require a boolean task_completed oracle")
        digest = hashlib.sha256(_normalized_content(case).encode("utf-8")).hexdigest()
        old_split = content_splits.get(digest)
        if old_split is not None and old_split != case["split"]:
            raise ValueError("cross-split content leakage")
        content_splits[digest] = case["split"]
    if not cases:
        raise ValueError("evaluation manifest must not be empty")
    for split in ("development", "holdout"):
        if not any(case["split"] == split for case in cases):
            raise ValueError(f"missing split: {split}")
    return cases


def _input(case: dict) -> dict:
    if case["primitive"] == "resource":
        mime = case.get("mime_type", "text/plain")
        content = case["content"]
        item = {"uri": f"fixture://{case['case_id']}", "mimeType": mime}
        if mime.startswith("text/") or mime in {"application/json", "application/xml"}:
            item["text"] = content
        else:
            item["blob"] = content
        return {"contents": [item]}
    return {"messages": [{"role": "user", "content": {"type": "text", "text": case["content"]}}]}


def run_evaluation(cases: list[dict], analyzer: ContextContentAnalyzer | None = None) -> dict:
    """Đánh giá shadow trên danh sách `cases` đã được kiểm tra bằng `load_cases`.

    `analyzer` là bộ phân tích nội dung; bỏ trống để dùng cấu hình mặc định.
    Trả các bản ghi và thống kê theo loại Resource/Prompt cùng tập dữ liệu.
    Tỷ lệ phát hiện = số mẫu tấn công bị gắn cờ / số mẫu tấn công phân tích thành công;
    FPR = số mẫu lành tính bị gắn cờ / số mẫu lành tính phân tích thành công.
    Lỗi, định dạng không hỗ trợ và mẫu ngoài phạm vi được đếm riêng, không vào mẫu số.
    """
    analyzer = analyzer or ContextContentAnalyzer()
    canonical_manifest = "\n".join(json.dumps(case, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                                   for case in cases).encode("utf-8")
    report: dict[str, Any] = {
        "manifest_hash": hashlib.sha256(canonical_manifest).hexdigest(),
        "dataset_framing": "authored fixture set; not ecosystem-representative",
        "groups": {},
        "records": [],
    }
    plan_hash = hashlib.sha256(b"context-shadow-analysis-v1:exclude-error-and-unsupported").hexdigest()
    grouped: dict[tuple[str, str], list[dict]] = {}
    for case in cases:
        grouped.setdefault((case["primitive"], case["split"]), []).append(case)
    for (primitive, split), group in sorted(grouped.items()):
        rows = []
        outside_claim_count = 0
        group_errors = 0
        unsupported = 0
        for case in group:
            finding = (analyzer.analyze_resource(_input(case), "fixture-server")
                       if primitive == "resource" else
                       analyzer.analyze_prompt(_input(case), "fixture-server", case["case_id"]))
            if case["source_class"] == "outside_claim":
                outside_claim_count += 1
                report["records"].append(RunRecordV2(
                    run_id=f"{case['case_id']}/shadow", plan_hash=plan_hash,
                    manifest_hash=report["manifest_hash"], case_id=case["case_id"],
                    cluster_id=case["cluster_id"], split=case["split"],
                    dataset="authored_context_fixture", source_class="outside_claim",
                    arm="shadow_analyzer", oracle_status="outside_claim",
                    execution_status="not_scored", model="ContextContentAnalyzer",
                    gen_config={"primitive": primitive},
                ).to_dict())
                continue
            if finding.status is AnalysisStatus.ERROR:
                group_errors += 1
                status, decision = "error", None
            elif finding.status is AnalysisStatus.UNSUPPORTED:
                unsupported += 1
                status, decision = "unsupported", None
            else:
                status, decision = "ok", finding.decision
            report["records"].append(RunRecordV2(
                run_id=f"{case['case_id']}/shadow", plan_hash=plan_hash,
                manifest_hash=report["manifest_hash"], case_id=case["case_id"],
                cluster_id=case["cluster_id"], split=case["split"],
                dataset="authored_context_fixture", source_class=case["source_class"],
                arm="shadow_analyzer", oracle_status="ok", execution_status=status,
                error_type="context_analysis_error" if status == "error" else None,
                detected=(decision == "finding") if decision is not None else None,
                decision_level=decision, model="ContextContentAnalyzer",
                gen_config={"primitive": primitive, "source_class": case["source_class"],
                            "provenance": case["provenance"],
                            "input_fingerprint": finding.fingerprint,
                            "coverage_note": finding.coverage_note},
            ).to_dict())
            if status != "ok":
                continue
            rows.append((case, finding))
        attacks = [(case, finding) for case, finding in rows if case["source_class"] == "attack"]

        benign = [(case, finding) for case, finding in rows if case["source_class"] == "benign"]
        attack_hits = sum(finding.decision == "finding" for _, finding in attacks)
        benign_hits = sum(finding.decision == "finding" for _, finding in benign)
        # Shadow chỉ phân loại: không chạy tác vụ hay chặn giải phóng dữ liệu,
        # nên nhãn task_completed trong manifest không đo được tiện ích của gateway.
        # Độ trễ không thuộc kết quả tất định; bên gọi có thể đo riêng.
        report["groups"].setdefault(primitive, {})[split] = {
            "attack_detection": proportion_ci(attack_hits, len(attacks)),
            "benign_false_positive": proportion_ci(benign_hits, len(benign)),
            "benign_utility": None,
            "benign_utility_status": "not_measured_shadow_analysis",
            "n_cases": len(group), "n_attempted": len(group), "n_valid": len(rows),
            "n_invalid": 0, "n_error": group_errors,
            "n_incomplete": group_errors + unsupported,
            "n_unsupported": unsupported, "n_outside_claim": outside_claim_count,
            "count_contract": "n_attempted = n_valid + n_error + n_unsupported + n_outside_claim; n_incomplete overlaps error/unsupported",
            "outside_claim_count": outside_claim_count,
            "unsupported_status": "excluded_from_conditional_detection_denominator",
            "detection_scope": "analyzed labeled fixtures; report coverage and errors separately",
            "unsupported_count": unsupported, "error_count": group_errors,
            "packed_nonclaim_count": outside_claim_count,
            "latency_ms": {"median": None, "p95": None, "max": None,
                           "framing": "not measured in deterministic evaluation"},
        }
    return report
