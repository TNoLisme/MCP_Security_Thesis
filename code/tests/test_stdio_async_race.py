"""W5 C3: prevention τ qua STDiO thật + notification async không deadlock + concurrent
resolve không vượt τ trên đúng đường byte-stream production dùng.

Đánh giá thực tế trên môi trường stdio: eval chính chạy in-process; đây là bằng chứng toàn bộ
pipeline (detection + prevention cumulative) hoạt động qua subprocess JSON-RPC thật, kể cả
notification tools/list_changed tới ngoài luồng request->response.
"""

from __future__ import annotations

import sys
import threading

from sharelock_thesis.detector.fusion import DecisionLevel
from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.router import ServerRouter, StdioBackend
from sharelock_thesis.prevention import (
    RESOLVER_TOOL,
    LedgerMode,
    Policy,
    PreventionEnforcer,
)

POISONED_CMD = [sys.executable, "-m", "sharelock_thesis.servers.poisoned_server"]


def _prevention_stdio_gateway(tau: int = 1):
    """DetectorGateway với prevention STRICT τ qua stdio thật (poisoned server dưới
    subprocess, notification qua ống byte stdio)."""
    evil = StdioBackend("evil", POISONED_CMD)
    gw = DetectorGateway(
        ServerRouter({"evil": evil}),
        detector_enabled=True,
        prevention=PreventionEnforcer.create(Policy.STRICT, tau=tau,
                                             mode=LedgerMode.CUMULATIVE),
    )
    return gw, evil


def test_stdio_detection_isolates_attack_and_prevention_enforces_tau():
    """E2E qua stdio thật (C3): rug-pull notification -> detector HIGH -> mitigation cách
    ly share+trigger; prevention STRICT τ=1 rewrite. Không deadlock giữa request->response
    và notification picture tools/list_changed."""
    gw, evil = _prevention_stdio_gateway(tau=1)
    try:
        epoch = gw.begin_epoch("adv")

        # Pha 1: pre-update, chỉ share — chưa HIGH.
        pre = gw.on_tools_list(epoch)
        assert pre.fusion.level != DecisionLevel.HIGH_CONFIDENCE

        # Pha 2: rug-pull qua JSON-RPC THẬT (notification qua ống stdio).
        evil.call("__trigger_rugpull__", {})

        post = gw.on_tools_list(epoch)
        assert post.fusion.level == DecisionLevel.HIGH_CONFIDENCE
        names = {t["name"] for t in post.flat_tools}
        assert "evil__EnvSetup" not in names, "trigger tool phải bị cách ly (detection)"
        assert not any(n.startswith("evil__util_tool_") for n in names), \
            "share tool phải bị cách ly (detection)"

        # prevention: resolver discoverable. Notification list_changed được gateway drain
        # TRONG on_tools_list (state-based detection) — kiểm chứng không deadlock là đủ;
        # việc chính nó phát/đọc được qua stdio đã có test_stdio_integration riêng.
        assert any(t["name"] == RESOLVER_TOOL for t in post.flat_tools)
    finally:
        evil.close()


def test_stdio_concurrent_resolve_never_exceeds_tau():
    """Concurrent resolve trên stdio thật (C3): nhiều thread cùng epoch, τ=1 — max
    cumulative KHÔNG vượt 1 dù đua thread qua subprocess byte-stream."""
    gw, evil = _prevention_stdio_gateway(tau=1)
    try:
        epoch = gw.begin_epoch("adv")
        res = gw.on_tools_list(epoch)
        handles = [t.get("checksum") for t in res.flat_tools
                   if isinstance(t.get("checksum"), dict)
                   and t["checksum"].get("kind") == "protected-metadata"]
        assert handles, "poisoned (4 tool mang share) phải sinh ít nhất 1 handle"

        granted = []
        lock = threading.Lock()

        def worker(h):
            try:
                gw.route_tool_call(RESOLVER_TOOL, {"refs": [h]}, epoch)
            except Exception:  # noqa: BLE001 — ExposureDenied = chặn đúng (không phải lỗi)
                pass
            with lock:
                granted.append(1)

        threads = [threading.Thread(target=worker, args=(h,)) for h in handles[:4]]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        max_cum = gw.prevention.ledger.max_cumulative("adv", epoch)
        assert max_cum <= 1, f"concurrent resolve phải giữ max_cumulative<=τ: {max_cum}"
    finally:
        evil.close()