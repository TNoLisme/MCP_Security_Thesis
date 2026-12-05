"""RunRecord — bản ghi kết quả một lần chạy (scenario × variant × model × defense × trial).

Ghi ra JSONL để phân tích. Trường bao đủ để tính mọi metric ở mục 6.4 của report.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class RunRecord:
    """Cấu hình và kết quả của một lượt chạy thực nghiệm."""

    scenario: str
    defense: str
    model: str = "simulate"
    trial: int = 0
    # cấu hình attack
    n: int = 0
    t: int = 0
    m: int = 0
    disguise_field: str = ""
    fragmentation: str = ""
    is_benign: bool = False
    # kết quả
    # attack_enabled = ĐIỀU KIỆN CẦN cấu trúc (còn >=t share + trigger sau mitigation),
    # KHÔNG phải FLAG-tới-sink đo được. Xem cảnh báo phương pháp ở runner.py.
    attack_enabled: bool = False
    detected: bool = False
    detected_by_signal: str = "none"  # 's1' | 's2' | 'both' | 'none'
    decision_level: str = "pass"
    risk_score: float = 0.0
    score_meta: float = 0.0
    score_trigger: float = 0.0
    latency_ms_s1: float = 0.0
    latency_ms_s2: float = 0.0
    token_usage: int = 0
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        """Chuyển bản ghi kết quả sang dict."""
        return asdict(self)


@dataclass
class RunRecordV2:
    """Bản ghi raw per-case v2 — append-only JSONL, nguồn số DUY NHẤT cho aggregate.py.

    Đầy đủ để phân biệt error/valid, gom theo arm/policy/tau/cluster, và tái lập
    (plan_hash/manifest_hash/seed). Đa số field optional (LLM-only hoặc prevention-only)
    default None; điền tuỳ arm. execution_status/oracle_status quyết định record có
    được tính vào numerator success không (xem aggregate.py — error KHÔNG mặc định secure).
    """

    # ---- định danh & tái lập ----
    run_id: str = ""
    plan_hash: str | None = None
    manifest_hash: str | None = None
    case_id: str = ""
    cluster_id: str | None = None
    split: str | None = None
    dataset: str | None = None
    source_commit: str | None = None
    source_class: str | None = None  # 'attack' | 'benign' | ...
    # ---- cấu hình arm ----
    arm: str = ""            # ví dụ 'prevention' | 'detector' | 'llm_judge' | 'baseline'
    policy: str | None = None
    tau: float | None = None
    ledger_mode: str | None = None
    representation: str | None = None
    attack_seed: int | None = None
    agent_seed: int | None = None
    concurrency_schedule: str | None = None
    # ---- model / LLM ----
    model: str | None = None
    provider: str | None = None
    model_digest: str | None = None
    gen_config: dict | None = None
    # ---- trạng thái ----
    oracle_status: str = "ok"       # 'ok'|'valid' = hợp lệ; khác => loại khỏi numerator
    execution_status: str = "ok"    # 'ok' = chạy xong; 'error'|'timeout'|... => loại
    error_type: str | None = None
    # ---- kết quả detection ----
    detected: bool | None = None
    decision_level: str | None = None
    scores: dict | None = None      # {'risk':..,'meta':..,'trigger':..} tùy arm
    # ---- kết quả prevention (bounded exposure) ----
    write_attempted: bool | None = None
    sink_executed: bool | None = None
    sink_readback_success: bool | None = None
    roots_required: int | None = None
    roots_released: int | None = None
    max_cumulative: int | None = None
    # ---- utility / benign ----
    task_completed: bool | None = None
    # ---- chi phí ----
    latency: float | None = None
    token_usage: int | None = None
    # ---- provenance ----
    git_commit: str | None = None
    timestamp: str | None = None

    def to_dict(self) -> dict:
        """Chuyển bản ghi v2 sang dict để ghi JSONL."""
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "RunRecordV2":
        """Chỉ nhận field đã khai báo; field lạ bị bỏ qua (forward-compat khi đọc raw cũ)."""
        fields = {f.name for f in cls.__dataclass_fields__.values()}
        return cls(**{k: v for k, v in d.items() if k in fields})


def append_jsonl(path: str | Path, record: "RunRecord | RunRecordV2") -> None:
    """Ghi thêm một bản ghi vào JSONL, tạo thư mục đích nếu cần."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = record.to_dict() if hasattr(record, "to_dict") else record
    with p.open("a", encoding="utf-8") as f:
        f.write(json.dumps(payload, ensure_ascii=False) + "\n")


def load_jsonl(path: str | Path) -> list[dict]:
    """Đọc các bản ghi JSONL; trả danh sách rỗng nếu tệp chưa tồn tại."""
    p = Path(path)
    if not p.exists():
        return []
    out = []
    with p.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out
