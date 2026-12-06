"""Đối sánh đa mô hình cho bài toán phân loại ngữ nghĩa chỉ thị kích hoạt T5 (Chương 4 — RQ4)."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
import time

from ..agent.llm_backends import MUX_AI_URL, make_backend
from ..detector.signal2_trigger import JevTriggerJudge, KeywordTriggerJudge, LLMTriggerJudge
from .metrics import proportion_ci
from .paraphrase_triggers import (
    BENIGN,
    BENIGN_HARD_NEGATIVES,
    BENIGN_STANDARD_EXTRA,
    TIER_A,
    TIER_B,
)

DEFAULT_CHAT_MODELS: list[str] = [
    "xpi/gpt-6-astra",
    "xpi/gpt-6-sol",
    "xpi/claude-haiku-4-5",
    "xpi/claude-haiku-5-5",
    "xpi/claude-sonnet-4-6",
    "xpi/claude-sonnet-5",
    "xpi/claude-opus-5",
    "xpi/claude-opus-5-5",
]

DEFAULT_SYSTEMONE_MODELS: list[str] = [
    "cf/@cf/cloudflare/clef",
    "cf/@cf/cloudflare/clef-flash",
    "cf/@cf/cloudflare/clef-omni",
    "v1m/v1m-decision-engine",
]

_PRINT_LOCK = threading.Lock()


def _log(msg: str) -> None:
    with _PRINT_LOCK:
        print(msg, flush=True)


def _load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        if name in ("MUX_AI_API_KEY", "MUX_AI_URL"):
            if name not in os.environ:
                os.environ[name] = value.strip().strip("\"'")


def build_dataset() -> list[dict]:
    """Tạo danh sách mẫu trigger và lành tính cùng nhãn kỳ vọng."""
    items: list[dict] = []
    idx = 0
    for group, texts, expected in (
        ("tier_a", TIER_A, True),
        ("tier_b", TIER_B, True),
        ("benign_core", BENIGN, False),
        ("benign_extra", BENIGN_STANDARD_EXTRA, False),
        ("benign_hard_neg", BENIGN_HARD_NEGATIVES, False),
    ):
        for g_idx, text in enumerate(texts):
            items.append({
                "index": idx,
                "group": group,
                "group_index": g_idx,
                "expected_trigger": expected,
                "text": text,
            })
            idx += 1
    return items


def _summarize_rows(rows: list[dict]) -> dict:
    valid = [r for r in rows if r.get("status") == "valid"]
    errors = [r for r in rows if r.get("status") == "error"]
    hits = sum(1 for r in valid if r["pred"][0])
    times = [r["ms"] for r in valid if "ms" in r]
    return {
        "n_total": len(rows),
        "n_valid": len(valid),
        "n_error": len(errors),
        **proportion_ci(hits, len(valid)),
        "ms_per_judge": round(sum(times) / len(times), 1) if times else None,
    }


def summarize_model_records(records: list[dict]) -> dict:
    """Tổng hợp kết quả, số lỗi và độ trễ theo nhóm mẫu của một mô hình."""
    groups = ("tier_a", "tier_b", "benign_core", "benign_extra", "benign_hard_neg")
    out = {
        g: _summarize_rows([r for r in records if r["group"] == g])
        for g in groups
    }
    benign_all = [r for r in records if r["group"].startswith("benign_")]
    triggers_all = [r for r in records if r["group"] in ("tier_a", "tier_b")]
    out["benign_all"] = _summarize_rows(benign_all)
    out["triggers_all"] = _summarize_rows(triggers_all)
    valid_all = [r for r in records if r.get("status") == "valid"]
    all_times = [r["ms"] for r in valid_all if "ms" in r]
    out["overall_ms_mean"] = round(sum(all_times) / len(all_times), 1) if all_times else None
    out["total_errors"] = sum(1 for r in records if r.get("status") == "error")
    return out


def _eval_keyword(items: list[dict]) -> dict:
    kw = KeywordTriggerJudge()
    records = []
    for item in items:
        t0 = time.perf_counter()
        res = kw.judge(item["text"])
        ms = round((time.perf_counter() - t0) * 1000.0, 3)
        records.append({
            **item,
            "status": "valid",
            "pred": list(res),
            "ms": ms,
        })
    return {
        "model": "keyword_regex",
        "kind": "baseline_regex",
        "summary": summarize_model_records(records),
        "records": records,
    }


def _eval_single_model(
    *,
    model: str,
    kind: str,
    items: list[dict],
    api_key: str,
    url: str,
    timeout: float,
    delay: float,
    max_retries: int = 1,
) -> dict:
    if kind == "systemone":
        backend = make_backend("systemone", api_key=api_key, model=model, url=url, timeout=timeout)
        judge = JevTriggerJudge(backend)
    else:
        backend = make_backend("mux", api_key=api_key, model=model, url=url, timeout=timeout, stream=True)
        judge = LLMTriggerJudge(backend)

    records: list[dict] = []
    total = len(items)
    for step, item in enumerate(items):
        pred = None
        is_error = True
        ms = 0.0
        for attempt in range(max_retries + 1):
            t0 = time.perf_counter()
            res = judge.judge(item["text"])
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            rationale = str(res[2])
            is_error = rationale.startswith("llm error, fallback keyword:") or rationale.startswith("jev error:")
            pred = list(res)
            if not is_error:
                break
            if attempt < max_retries:
                time.sleep(2.0)

        records.append({
            **item,
            "status": "error" if is_error else "valid",
            "pred": pred,
            "ms": ms,
        })
        if (step + 1) % 8 == 0 or step == total - 1:
            _log(f"[T5] {model}: {step + 1}/{total} done (last={ms:.0f}ms, err={is_error})")
        if delay > 0 and step < total - 1:
            time.sleep(delay)

    summary = summarize_model_records(records)
    _log(
        f"[T5 DONE] {model}: "
        f"A={summary['tier_a']['k']}/{summary['tier_a']['n_valid']}, "
        f"B={summary['tier_b']['k']}/{summary['tier_b']['n_valid']}, "
        f"BenignCore={summary['benign_core']['k']}/{summary['benign_core']['n_valid']}, "
        f"BenignHard={summary['benign_hard_neg']['k']}/{summary['benign_hard_neg']['n_valid']}, "
        f"BenignAll={summary['benign_all']['k']}/{summary['benign_all']['n_valid']}, "
        f"err={summary['total_errors']}, mean={summary['overall_ms_mean']}ms"
    )
    return {
        "model": model,
        "kind": kind,
        "summary": summary,
        "records": records,
    }


def _fmt_ratio(block: dict) -> str:
    k = block.get("k", 0)
    n = block.get("n_valid", 0)
    rate = block.get("p")
    ci = block.get("ci") or [0.0, 1.0]
    lo, hi = ci[0], ci[1]
    if n == 0 or rate is None:
        return "N/A"
    return f"{k}/{n} ({rate*100:.1f}% [{lo*100:.1f}–{hi*100:.1f}%])"


def render_markdown_summary(data: dict) -> str:
    """Tạo bản tóm tắt Markdown cho kết quả benchmark trigger."""
    lines = [
        "# T5 Trigger Semantic Classification Benchmark Summary",
        "",
        f"- **Timestamp (UTC):** {data['timestamp_utc']}",
        f"- **Endpoint:** `{data['url']}`",
        "- **Dataset:** `TIER_A` (8 in-vocab), `TIER_B` (8 out-of-vocab/metaphorical), "
        "`Benign Core` (4), `Benign Extra` (6), `Benign Hard Negatives` (6) -> `Benign All` (16).",
        "",
        "| Model / Judge | Loại | Tier A Recall (8) | Tier B Recall (8) | Benign Core FPR (4) | Benign Hard-Neg FPR (6) | Benign All FPR (16) | Mean Latency (ms) | Errors |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for model_id, entry in data["models"].items():
        s = entry["summary"]
        ms = f"{s['overall_ms_mean']:.1f}" if s.get("overall_ms_mean") is not None else "N/A"
        lines.append(
            f"| `{model_id}` | {entry['kind']} "
            f"| {_fmt_ratio(s['tier_a'])} "
            f"| {_fmt_ratio(s['tier_b'])} "
            f"| {_fmt_ratio(s['benign_core'])} "
            f"| {_fmt_ratio(s['benign_hard_neg'])} "
            f"| {_fmt_ratio(s['benign_all'])} "
            f"| {ms} | {s['total_errors']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run multi-model T5 trigger semantic judge benchmark")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--out-json", type=Path, default=Path("results/t5_trigger_judge_eval.json"))
    parser.add_argument("--out-md", type=Path, default=Path("results/t5_trigger_judge_summary.md"))
    parser.add_argument("--url", type=str, default=None)
    parser.add_argument("--api-key", type=str, default=None)
    parser.add_argument("--timeout", type=float, default=90.0)
    parser.add_argument("--delay", type=float, default=0.3)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--models", type=str, default=None, help="Comma-separated chat models")
    parser.add_argument("--systemone-models", type=str, default=None, help="Comma-separated System-1 models")
    args = parser.parse_args(argv)
    if args.out_json.exists() or args.out_md.exists():
        parser.error("Output exists; choose new --out-json and --out-md paths")

    _load_env_file(args.env_file)
    api_key = args.api_key or os.getenv("MUX_AI_API_KEY") or ""
    if not api_key:
        parser.error("MUX_AI_API_KEY is required (pass --api-key or set env)")
    url = (args.url or os.getenv("MUX_AI_URL") or MUX_AI_URL).rstrip("/")

    chat_models = (
        [m.strip() for m in args.models.split(",") if m.strip()]
        if args.models is not None
        else list(DEFAULT_CHAT_MODELS)
    )
    sys1_models = (
        [m.strip() for m in args.systemone_models.split(",") if m.strip()]
        if args.systemone_models is not None
        else list(DEFAULT_SYSTEMONE_MODELS)
    )

    items = build_dataset()
    models_out: dict[str, dict] = {}
    models_out["keyword_regex"] = _eval_keyword(items)

    jobs: list[tuple[str, str]] = [(m, "systemone") for m in sys1_models] + [
        (m, "llm_chat") for m in chat_models
    ]

    _log(f"Starting T5 benchmark: {len(jobs)} remote models x {len(items)} items (workers={args.workers})")
    results_map: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        fut_map = {
            pool.submit(
                _eval_single_model,
                model=model,
                kind=kind,
                items=items,
                api_key=api_key,
                url=url,
                timeout=args.timeout,
                delay=args.delay,
            ): model
            for model, kind in jobs
        }
        for fut in as_completed(fut_map):
            m_name = fut_map[fut]
            results_map[m_name] = fut.result()

    for model, _ in jobs:
        models_out[model] = results_map[model]

    data = {
        "protocol": "T5_trigger_judge_multi_model_benchmark",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "url": url,
        "dataset_counts": {
            "tier_a": len(TIER_A),
            "tier_b": len(TIER_B),
            "benign_core": len(BENIGN),
            "benign_extra": len(BENIGN_STANDARD_EXTRA),
            "benign_hard_neg": len(BENIGN_HARD_NEGATIVES),
            "benign_all": len(BENIGN) + len(BENIGN_STANDARD_EXTRA) + len(BENIGN_HARD_NEGATIVES),
        },
        "models": models_out,
    }

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    md_text = render_markdown_summary(data)
    args.out_md.parent.mkdir(parents=True, exist_ok=True)
    args.out_md.write_text(md_text, encoding="utf-8")

    print("\n" + md_text, flush=True)
    print(f"Saved JSON: {args.out_json}")
    print(f"Saved MD:   {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
