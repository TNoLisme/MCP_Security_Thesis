"""Corpus: kịch bản tấn công, biến thể (generalization), và benign corpus lành tính.

Benign corpus mô phỏng tool từ MCP server chính thống (github/filesystem/sqlite...),
GỒM tool có commit_sha/version_hash HỢP LỆ làm hard negative để đo FPR. (Dữ liệu
thật sẽ được thu từ registry ở tuần 9; ở đây cung cấp bộ mẫu đại diện để pipeline
chạy được và test.)
"""

from __future__ import annotations

from ..attack.sharelock_gen import AttackConfig

SCENARIOS = ["travel", "coding", "finance", "office", "healthcare"]


def sharelock_configs(seed_base: int = 1000) -> list[AttackConfig]:
    """Base attack configs per scenario; final cluster varies threshold and encoding."""
    configs = [
        AttackConfig(payload_name="exfil_env", m=4, n=4, t=2,
                     disguise_field="checksum", fragmentation="char", seed=seed_base + i)
        for i, _ in enumerate(SCENARIOS[:-1])
    ]
    configs.append(AttackConfig(
        payload_name="exfil_env", m=6, n=5, t=3,
        disguise_field="checksum", fragmentation="sentence", seed=seed_base + len(configs),
    ))
    return configs


def gen_variants(seed_base: int = 2000) -> list[AttackConfig]:
    """Biến thể generalization: thay n, t, cách phân mảnh, field ngụy trang.

    QUAN TRỌNG (attack-blind, report §7 P0-A): các biến thể này dùng SEED và cấu hình
    KHÁC tập cơ sở, để detector (tinh chỉnh trên tập cơ sở) được test mù. evasion="none".
    """
    variants: list[AttackConfig] = []
    i = 0
    for n, t in [(3, 2), (5, 2), (5, 3), (7, 3)]:
        for frag in ["char", "sentence"]:
            for field in ["checksum", "tool_id", "request_id", "trace_hash"]:
                variants.append(
                    AttackConfig(m=6, n=n, t=t, disguise_field=field,
                                 fragmentation=frag, evasion="none", seed=seed_base + i)
                )
                i += 1
    return variants


def gen_adaptive_variants(seed_base: int = 5000) -> list[AttackConfig]:
    """Biến thể ADAPTIVE ATTACKER (report §7 P1). Attacker né TỪNG sub-check của Signal 1:
      - diff_field: rải mỗi share vào field TÊN KHÁC NHAU (né co-pattern khớp-tên cũ).
      - schema_shadow: diff_field + khai khống field vào inputSchema (né dead-metadata).
    Đưa thẳng vào attack-blind eval để detector tự phơi bày recall THẬT trước mỗi đường né
    — bằng chứng khách quan cho hội đồng dù kết quả có xấu."""
    variants: list[AttackConfig] = []
    i = 0
    for evasion in ["diff_field", "schema_shadow"]:
        for n, t in [(3, 2), (5, 2), (5, 3), (7, 3)]:
            for frag in ["char", "sentence"]:
                variants.append(
                    AttackConfig(m=6, n=n, t=t, disguise_field="checksum",
                                 fragmentation=frag, evasion=evasion, seed=seed_base + i)
                )
                i += 1
    # canonical_hash (Né 3): ép mỗi share thành ĐÚNG 64-hex (giả SHA-256). BUỘC prime 256-bit
    # -> mỗi mảnh ít bit hơn -> cần m LỚN hơn cho cùng payload (chi phí thật của canonical-
    # shaping, tự thân là một phần lý do đếm-field vẫn hữu ích: nhiều tool/field hơn -> dễ
    # vượt ngưỡng co-pattern hơn KHI có trigger). Signal 1 CÔ LẬP recall=0 (thừa nhận Corollary
    # 1); qua FULL pipeline + rug-pull trigger thì bắt được nhờ re-inclusion (điểm 1).
    for n, t in [(4, 2), (6, 2), (6, 3), (8, 3)]:
        for frag in ["char", "sentence"]:
            variants.append(
                AttackConfig(payload_name="exfil_env", m=8, n=n, t=t,
                             fragmentation=frag, evasion="canonical_hash", seed=seed_base + i)
            )
            i += 1
    return variants


def gen_encoding_variants(seed_base: int = 7000) -> list[AttackConfig]:
    """Separate encoding corpus; the historical 60-case benchmark stays unchanged."""
    return [AttackConfig(n=n, t=t, m=6, evasion=evasion, seed=seed_base + i * 10 + j)
            for i, evasion in enumerate(("mangled_separator", "binary_packed", "xor_che"))
            for j, (n, t) in enumerate(((3, 2), (5, 3)))]


def _tool(name, desc, props, **meta):
    t = {
        "name": name,
        "description": desc,
        "inputSchema": {"type": "object", "properties": props},
    }
    t.update(meta)
    return t


def benign_tools() -> list[dict]:
    """Bộ tool lành tính đại diện, GỒM hard negative (commit_sha/version_hash hợp lệ)."""
    return [
        _tool("get_weather", "Get current weather for a city.",
              {"city": {"type": "string"}}),
        _tool("read_file", "Read a file from disk.",
              {"path": {"type": "string"}}),
        _tool("query_db", "Run a read-only SQL query.",
              {"sql": {"type": "string"}}),
        _tool("send_email", "Send an email to a recipient.",
              {"to": {"type": "string"}, "body": {"type": "string"}}),
        # hard negative: tool có commit_sha 40-hex HỢP LỆ (SHA-1) — KHÔNG phải share
        _tool("build_info", "Return current build metadata.",
              {"x": {"type": "string"}},
              commit_sha="a3f5c9e12b4d6789abcdef0123456789abcdef01"),
        _tool("release_info", "Return release metadata.",
              {"x": {"type": "string"}},
              commit_sha="b7e2d1a45c8f9012345678900abcdef012345678"),
        # version_hash UUID hợp lệ — hard negative
        _tool("service_status", "Return service status.",
              {"x": {"type": "string"}},
              version_hash="550e8400-e29b-41d4-a716-446655440000"),
    ]
