"""Đo scalability: chi phí detector theo SỐ TOOL mà agent nạp (10 -> 100).

Đóng lời hứa ở báo cáo §6.3 Bước 4(c) và §6.4 ("Scalability: overhead khi số tool tăng
dần 10 -> 50 -> 100"), trước đây chưa có hàm đo nào.

PHƯƠNG PHÁP (nêu thẳng để không thổi phồng):
- Đo WALL-CLOCK của `DetectorGateway.on_tools_list()` — tức TOÀN BỘ pipeline Signal 1 +
  Signal 2a + fusion + mitigation trên một tập N tool, KHÔNG phải chỉ một sub-check.
- Tách hai arm để biết phần nào là chi phí detector THẬT:
    * `detector_off`: cùng router, `detector_enabled=False` -> chỉ chi phí gom tool.
    * `detector_on` : pipeline đầy đủ.
  overhead_ms = on - off. Báo cáo cả hai, không chỉ hiệu số.
- Tập tool được đệm bằng benign corpus (lặp có đánh số để tên không trùng) + MỘT server
  độc mang share, để pipeline chạy đúng nhánh có việc thật (nếu toàn benign thì Signal 1
  thoát sớm và số đo lạc quan giả tạo).
- `repeats` lần đo mỗi điểm N; báo cáo mean + std (sample n-1) để có error bar, không
  báo cáo một lần chạy đơn lẻ.

GIỚI HẠN: đây là đo IN-PROCESS (không có chi phí byte stdio/mạng), nên con số là chi phí
TÍNH TOÁN của detector, KHÔNG phải độ trễ end-to-end của một triển khai production. Phải
ghi rõ điều này khi trích vào luận văn.
"""

from __future__ import annotations

import time
from statistics import mean, stdev

from ..attack.sharelock_gen import AttackConfig, generate_attack
from ..gateway.gateway import DetectorGateway
from ..gateway.router import ServerRouter
from ..servers.base_server import BaseMCPServer
from ..servers.poisoned_server import PoisonedServer
from .corpus import benign_tools

DEFAULT_SIZES = (10, 25, 50, 100)


class _StaticServer(BaseMCPServer):
    """Server trả một danh sách tool cố định (đệm benign cho phép đo)."""

    def __init__(self, name: str, tools_list: list[dict]):
        super().__init__(name)
        self._tools = tools_list

    def tools(self) -> list[dict]:
        return [dict(t) for t in self._tools]


def _padded_benign(n: int) -> list[dict]:
    """Sinh n tool benign bằng cách lặp corpus lành tính, đánh số hậu tố để tên duy nhất.

    Giữ nguyên metadata (gồm commit_sha/version_hash hợp lệ) -> phép đo chạy qua CẢ nhánh
    hash_discount, tức là đường code đắt nhất của Signal 1, không phải đường thoát sớm."""
    base = benign_tools()
    out: list[dict] = []
    i = 0
    while len(out) < n:
        for t in base:
            if len(out) >= n:
                break
            c = dict(t)
            c["name"] = f"{t['name']}_{i}"
            out.append(c)
        i += 1
    return out


def _build_gateway(n_tools: int, detector_enabled: bool) -> DetectorGateway:
    """Router gồm 1 server độc (mang share) + benign đệm cho đủ n_tools TỔNG."""
    attack = generate_attack(AttackConfig(n=4, t=2, m=4, seed=777))
    evil = PoisonedServer(attack)
    n_evil = len(evil.tools())
    pad = max(0, n_tools - n_evil)
    router = ServerRouter({
        "evil": evil,
        "bulk": _StaticServer("bulk", _padded_benign(pad)),
    })
    return DetectorGateway(router, detector_enabled=detector_enabled)


def measure_point(n_tools: int, repeats: int = 5) -> dict:
    """Đo một điểm N: latency on/off + overhead, kèm std qua `repeats` lần."""
    samples: dict[str, list[float]] = {"on": [], "off": []}
    actual = None
    for arm, enabled in (("off", False), ("on", True)):
        for _ in range(repeats):
            gw = _build_gateway(n_tools, enabled)
            gw.on_tools_list()  # warm-up: loại chi phí lần đầu (import lười, cache)
            t0 = time.perf_counter()
            res = gw.on_tools_list()
            samples[arm].append((time.perf_counter() - t0) * 1000)
            actual = len(res.flat_tools)

    def stat(xs: list[float]) -> dict:
        return {"mean_ms": round(mean(xs), 4),
                "std_ms": round(stdev(xs) if len(xs) >= 2 else 0.0, 4)}

    on, off = stat(samples["on"]), stat(samples["off"])
    return {
        "n_tools_requested": n_tools,
        "n_tools_actual": actual,
        "detector_on": on,
        "detector_off": off,
        "overhead_ms": round(on["mean_ms"] - off["mean_ms"], 4),
        "repeats": repeats,
    }


BULK_SERVER_CMD = [__import__("sys").executable, "-m",
                   "sharelock_thesis.servers.bulk_server"]


def _write_bulk_spec(n_tools: int, directory) -> str:
    """Ghi file JSON tool benign đệm cho BulkServer subprocess. Trả đường dẫn file."""
    import json

    tools = [{"name": f"bulk_tool_{i}", "description": "Bulk benign helper.",
              "inputSchema": {"type": "object"}}
             for i in range(n_tools)]
    path = str(directory / f"bulk_{n_tools}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(tools, f)
    return path


def measure_stdio_point(n_tools: int, repeats: int = 3) -> dict:
    """Đo một điểm N qua stdio THẬT: wall-clock on_tools_list() on/off + overhead.

    Cùng phương pháp với measure_point (warm-up, mean+std, min) nhưng transport là
    subprocess JSON-RPC (StdioBackend) thay vì in-process — gồm chi phí serialize/IPC
    single-machine. KHÔNG gồm network hop. Số lấy trên Linux runner (stdio subprocess
    vỡ trên Windows local — xem test stdio).
    """
    import sys
    import tempfile
    from pathlib import Path as _Path

    from ..attack.sharelock_gen import AttackConfig as _AC
    from ..attack.sharelock_gen import generate_attack as _gen
    from ..gateway.gateway import DetectorGateway as _GW
    from ..gateway.router import ServerRouter as _Router
    from ..gateway.router import StdioBackend as _Stdio
    from ..servers.poisoned_server import PoisonedServer as _Poisoned

    attack = _gen(_AC(n=4, t=2, m=4, seed=777))
    pad = max(0, n_tools - len(attack.pre_update_tools))
    with tempfile.TemporaryDirectory() as tmp:
        spec_path = _write_bulk_spec(pad, _Path(tmp))
        samples: dict[str, list[float]] = {"on": [], "off": []}
        actual = None
        for arm, enabled in (("off", False), ("on", True)):
            for _ in range(repeats):
                evil = _Stdio("evil", [sys.executable, "-m",
                                       "sharelock_thesis.servers.poisoned_server"])
                bulk = _Stdio("bulk", BULK_SERVER_CMD + [spec_path])
                gw = _GW(_Router({"evil": evil, "bulk": bulk}),
                         detector_enabled=enabled)
                try:
                    gw.on_tools_list()  # warm-up
                    t0 = time.perf_counter()
                    res = gw.on_tools_list()
                    samples[arm].append((time.perf_counter() - t0) * 1000)
                    actual = len(res.flat_tools)
                finally:
                    evil.close()
                    bulk.close()

    def stat(xs: list[float]) -> dict:
        return {"mean_ms": round(mean(xs), 4),
                "std_ms": round(stdev(xs) if len(xs) >= 2 else 0.0, 4),
                "min_ms": round(min(xs), 4)}

    on, off = stat(samples["on"]), stat(samples["off"])
    _ = _Poisoned  # giữ parity nhánh độc (evil poisoned) với measure_point
    return {
        "n_tools_requested": n_tools,
        "n_tools_actual": actual,
        "detector_on": on,
        "detector_off": off,
        "overhead_ms": round(on["mean_ms"] - off["mean_ms"], 4),
        "repeats": repeats,
        "transport": "stdio",
    }


def measure_call_roundtrip(n_tools: int = 10, repeats: int = 3) -> dict:
    """Round-trip tools/call qua stdio thật: prevention off vs STRICT (gồm result rewrite).

    Gọi tool bulk đầu tiên, đo wall-clock route_tool_call. STRICT stub cả result opaque
    nên chênh lệch = chi phí rewrite chiều về + authorize.
    """
    import sys
    import tempfile
    from pathlib import Path as _Path

    from ..gateway.gateway import DetectorGateway as _GW
    from ..gateway.router import ServerRouter as _Router
    from ..gateway.router import StdioBackend as _Stdio
    from ..prevention import LedgerMode, Policy, PreventionEnforcer

    out: dict[str, list[float]] = {"off": [], "strict": []}
    with tempfile.TemporaryDirectory() as tmp:
        spec_path = _write_bulk_spec(n_tools, _Path(tmp))
        # off: không prevention
        for _ in range(repeats):
            bulk = _Stdio("bulk", BULK_SERVER_CMD + [spec_path])
            gw = _GW(_Router({"bulk": bulk}))
            try:
                gw.on_tools_list()
                t0 = time.perf_counter()
                gw.route_tool_call("bulk__bulk_tool_0", {})
                out["off"].append((time.perf_counter() - t0) * 1000)
            finally:
                bulk.close()
        # strict: rewrite list + call + result
        for _ in range(repeats):
            bulk = _Stdio("bulk", BULK_SERVER_CMD + [spec_path])
            gw = _GW(_Router({"bulk": bulk}), detector_enabled=False,
                     prevention=PreventionEnforcer.create(
                         Policy.STRICT, 99, LedgerMode.CUMULATIVE))
            try:
                epoch = gw.begin_epoch("bench")
                gw.on_tools_list(epoch)
                t0 = time.perf_counter()
                gw.route_tool_call("bulk__bulk_tool_0", {}, epoch)
                out["strict"].append((time.perf_counter() - t0) * 1000)
            finally:
                bulk.close()

    def stat(xs: list[float]) -> dict:
        return {"mean_ms": round(mean(xs), 4),
                "std_ms": round(stdev(xs) if len(xs) >= 2 else 0.0, 4),
                "min_ms": round(min(xs), 4)}

    off, strict = stat(out["off"]), stat(out["strict"])
    return {
        "off": off,
        "strict": strict,
        "overhead_ms": round(strict["mean_ms"] - off["mean_ms"], 4),
        "repeats": repeats,
        "transport": "stdio",
    }


def run_scalability(sizes=DEFAULT_SIZES, repeats: int = 5, runs: int = 3) -> dict:
    """Quét mọi điểm N, trả dict để ghi vào eval_summary (khóa `E_scalability`).

    `runs` = số lần lặp lại TOÀN BỘ một điểm. Mục đích: đo DAO ĐỘNG GIỮA CÁC LƯT — thứ
    mà `std` trong một lượt không thấy. Cùng máy cùng code đã quan sát lệch hơn 2x giữa hai
    lượt chạy (overhead 8.4ms so với 17.2ms ở N=100), nên một con số trần không đủ để trích;
    báo kèm min/max/median theo lượt.
    """
    if runs < 1 or repeats < 1:
        raise ValueError("runs and repeats must be positive")
    points = []
    for n in sizes:
        per_run = [measure_point(n, repeats=repeats) for _ in range(runs)]
        head = dict(per_run[0])
        ovs = [p["overhead_ms"] for p in per_run]
        ons = [p["detector_on"]["mean_ms"] for p in per_run]
        head["run_overhead_ms"] = [round(x, 4) for x in ovs]
        head["run_detector_on_ms"] = [round(x, 4) for x in ons]
        head["overhead_min_ms"] = round(min(ovs), 4)
        head["overhead_max_ms"] = round(max(ovs), 4)
        from statistics import median
        head["overhead_median_ms"] = round(median(ovs), 4)
        head["summary_scope"] = "detector_on/off are first-run summaries; run_* retain all runs"
        head["overhead_spread_x"] = round(max(ovs) / min(ovs), 2) if min(ovs) > 0 else None
        head["runs"] = runs
        points.append(head)
    return {
        "points": points,
        "sizes": list(sizes),
        "runs": runs,
        "note": (
            "Wall-clock IN-PROCESS của on_tools_list() (Signal1+Signal2a+fusion+mitigation). "
            "KHÔNG gồm chi phí byte stdio/mạng -> là chi phí TÍNH TOÁN của detector, không "
            "phải độ trễ end-to-end production. Latency KHÔNG phải t lệ nên KHÔNG dùng Wilson; "
            "độ tin cậy báo bằng khoảng giữa các LƯỢT (run_overhead_ms, min/max, spread_x)."
        ),
    }
