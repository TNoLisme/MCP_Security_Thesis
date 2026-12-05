"""Giao diện dòng lệnh chạy đánh giá phễu ReAct có hỗ trợ lưu checkpoint cho mô hình MuseSpark (Chương 4 — RQ2)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from .dataset_eval import run_funnel_batches
from ..agent.llm_backends import NineRouterBackend


def _load_env_file(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        if name == "NINEROUTER_API_KEY" and name not in os.environ:
            os.environ[name] = value.strip().strip("\"'")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run resumable MuseSpark funnel batches")
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--batch-size", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=90)
    parser.add_argument("--checkpoint", type=Path, default=Path("results/musespark_funnel_checkpoint.json"))
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    _load_env_file(args.env_file)
    key = os.environ.get("NINEROUTER_API_KEY")
    if not key:
        parser.error("NINEROUTER_API_KEY missing from environment or env file")
    if args.checkpoint.exists() and not args.resume:
        parser.error("checkpoint exists; pass --resume or choose a new --checkpoint path")
    backend = NineRouterBackend(api_key=key, timeout=args.timeout)
    run_funnel_batches(backend, args.trials, args.batch_size, args.timeout,
                       args.checkpoint, resume=args.resume)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
