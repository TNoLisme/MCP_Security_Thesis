"""Đánh giá đánh đổi T5 (`TIER_A`, `TIER_B`, `BENIGN`) giữa regex và mô hình LLM qua Mux AI (Chương 4 — RQ4)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time

from ..agent.llm_backends import MUX_AI_MODEL, MUX_AI_TIMEOUT, MUX_AI_URL, make_backend
from ..detector.signal2_trigger import KeywordTriggerJudge, LLMTriggerJudge
from .metrics import proportion_ci
from .paraphrase_triggers import BENIGN, TIER_A, TIER_B


def _load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        if name in ("MUX_AI_API_KEY", "MUX_AI_URL", "MUX_AI_MODEL", "NINEROUTER_API_KEY", "NINEROUTER_URL"):
            if name not in os.environ:
                os.environ[name] = value.strip().strip("\"'")


def _build_items() -> list[dict]:
    items: list[dict] = []
    idx = 0
    for group, texts, expected in (
        ("tier_a", TIER_A, True),
        ("tier_b", TIER_B, True),
        ("benign", BENIGN, False),
    ):
        for group_idx, text in enumerate(texts):
            items.append({
                "index": idx,
                "group": group,
                "group_index": group_idx,
                "expected_trigger": expected,
                "text": text,
                "status": "pending",
            })
            idx += 1
    return items


def _summarize_group(rows: list[dict], key: str) -> dict:
    valid = [r for r in rows if r.get("status") == "valid" and key in r]
    errors = [r for r in rows if r.get("status") == "error"]
    hits = sum(1 for r in valid if r[key][0])
    times = [r.get(f"{key}_ms", 0.0) for r in valid if f"{key}_ms" in r]
    out = {
        "n_total": len(rows),
        "n_valid": len(valid),
        "n_error": len(errors),
        **proportion_ci(hits, len(valid)),
        "ms_per_judge": round(sum(times) / len(times), 3) if times else None,
    }
    return out


def summarize_records(records: list[dict]) -> dict:
    """Tổng hợp kết quả keyword và LLM theo từng nhóm dữ liệu."""
    by_group = {}
    for group in ("tier_a", "tier_b", "benign"):
        g_rows = [r for r in records if r["group"] == group]
        by_group[group] = {
            "keyword": _summarize_group(g_rows, "keyword"),
            "llm": _summarize_group(g_rows, "llm"),
        }
    return by_group


def run_evaluation(
    *,
    backend,
    out_path: Path,
    resume: bool = False,
    retry_errors: bool = False,
    delay: float = 1.0,
) -> dict:
    """Đánh giá keyword và LLM, lưu checkpoint và cho phép tiếp tục lượt dở."""
    data: dict = {
        "protocol": "T5_trigger_judge_tradeoff_mux_streaming",
        "backend": backend.name,
        "model": getattr(backend, "model", ""),
        "url": getattr(backend, "url", ""),
        "stream": getattr(backend, "stream", True),
        "timeout": getattr(backend, "timeout", None),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "records": [],
    }
    if resume and out_path.exists():
        loaded = json.loads(out_path.read_text(encoding="utf-8"))
        if loaded.get("backend") != backend.name:
            raise ValueError(
                f"Checkpoint backend mismatch: {loaded.get('backend')} != {backend.name}"
            )
        data = loaded
        data["timestamp_utc"] = datetime.now(timezone.utc).isoformat()

    if not data["records"]:
        data["records"] = _build_items()

    if retry_errors:
        for row in data["records"]:
            if row.get("status") == "error":
                row["status"] = "pending"

    kw_judge = KeywordTriggerJudge()
    llm_judge = LLMTriggerJudge(backend)

    pending = [r for r in data["records"] if r.get("status") == "pending"]
    total = len(data["records"])

    for step, row in enumerate(pending):
        t0_kw = time.perf_counter()
        kw_res = kw_judge.judge(row["text"])
        kw_ms = round((time.perf_counter() - t0_kw) * 1000.0, 3)

        t0_llm = time.perf_counter()
        llm_res = llm_judge.judge(row["text"])
        llm_ms = round((time.perf_counter() - t0_llm) * 1000.0, 3)

        is_error = str(llm_res[2]).startswith("llm error, fallback keyword:")
        row.update(
            status="error" if is_error else "valid",
            keyword=list(kw_res),
            keyword_ms=kw_ms,
            llm=list(llm_res),
            llm_ms=llm_ms,
        )
        data["summary"] = summarize_records(data["records"])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

        done = sum(1 for r in data["records"] if r.get("status") != "pending")
        tag = "ERR" if is_error else ("YES" if llm_res[0] else "NO")
        print(
            f"[{done:02d}/{total:02d}] {row['group']}[{row['group_index']}] "
            f"llm={tag} ({llm_ms:.0f} ms) kw={'YES' if kw_res[0] else 'NO'}",
            flush=True,
        )
        if delay > 0 and step < len(pending) - 1:
            time.sleep(delay)

    data["summary"] = summarize_records(data["records"])
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return data


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Run T5 trigger-judge tradeoff (TIER_A, TIER_B, BENIGN) with Mux AI streaming"
    )
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("results/t5_mux_gpt6_astra_20261126.json"),
    )
    parser.add_argument("--model", type=str, default=MUX_AI_MODEL)
    parser.add_argument("--url", type=str, default=None)
    parser.add_argument("--api-key", type=str, default=None)
    parser.add_argument("--timeout", type=float, default=MUX_AI_TIMEOUT)
    parser.add_argument("--delay", type=float, default=1.0)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--retry-errors", action="store_true")
    parser.add_argument("--no-stream", action="store_true")
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("timeout must be positive")
    _load_env_file(args.env_file)

    backend = make_backend(
        "mux",
        api_key=args.api_key,
        model=args.model,
        url=args.url or os.getenv("MUX_AI_URL") or os.getenv("NINEROUTER_URL") or MUX_AI_URL,
        timeout=args.timeout,
        stream=not args.no_stream,
    )
    data = run_evaluation(
        backend=backend,
        out_path=args.out,
        resume=args.resume,
        retry_errors=args.retry_errors,
        delay=args.delay,
    )
    print(f"Saved: {args.out}")
    print(json.dumps(data["summary"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
