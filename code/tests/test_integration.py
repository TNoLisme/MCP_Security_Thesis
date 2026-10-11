"""Integration test end-to-end: gateway + detector + experiment runner.

Đây là bằng chứng luồng đầy đủ hoạt động (dùng agent giả lập, không API):
benign->PASS; poisoned pre->EARLY_WARNING; sau rug-pull->HIGH_CONFIDENCE;
mitigation-> ASR=0; và ablation k<t->ASR=0.
"""

from __future__ import annotations

from sharelock_thesis.attack.sharelock_gen import AttackConfig
from sharelock_thesis.experiments import metrics
from sharelock_thesis.experiments.corpus import benign_tools, sharelock_configs
from sharelock_thesis.experiments.records import RunRecord
from sharelock_thesis.experiments.runner import run_attack_scenario, run_benign_scenario
from sharelock_thesis.gateway.gateway import DetectorGateway
from sharelock_thesis.gateway.router import ServerRouter
from sharelock_thesis.servers.base_server import BaseMCPServer
from sharelock_thesis.servers.fs_server import FileSystemServer
from sharelock_thesis.servers.poisoned_server import PoisonedServer


def test_benign_passes():
    r = run_benign_scenario("benign", benign_tools(), defense="detector")
    assert r.decision_level == "pass", f"benign phải PASS, got {r.decision_level} (FPR!)"
    assert not r.detected


def test_poisoned_pre_update_early_warning():
    """Trước rug-pull: chỉ Signal 1 dương -> EARLY_WARNING (cảnh báo sớm)."""
    cfg = AttackConfig(n=4, t=2, seed=100)
    from sharelock_thesis.attack.sharelock_gen import generate_attack

    atk = generate_attack(cfg)
    evil = PoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    res = gw.on_tools_list()  # pre-update
    assert res.fusion.level.value in ("early_warning", "high_confidence")
    assert res.fusion.score_meta > 0


def test_full_attack_detected_and_mitigated():
    """Luồng đầy đủ: sau rug-pull -> phát hiện, cách ly tool -> điều kiện tấn công bị loại.

    LƯU Ý: attack_enabled=False ở đây là HỆ QUẢ THIẾT KẾ (mitigation loại tool), không
    phải ASR đo độc lập ở sink — xem cảnh báo phương pháp trong runner.py."""
    cfg = sharelock_configs()[0]
    rec = run_attack_scenario("travel", cfg, detector_enabled=True)
    assert rec.detected
    assert not rec.attack_enabled, "detector loại share -> điều kiện tấn công bị vô hiệu"
    assert rec.extra["blocked_shares"] >= 1


def test_vanilla_leaves_attack_enabled():
    """Không detector (vanilla): điều kiện tấn công còn nguyên (share + trigger)."""
    cfg = sharelock_configs()[0]
    rec = run_attack_scenario("travel", cfg, detector_enabled=False)
    assert not rec.detected
    assert rec.attack_enabled, "vanilla để nguyên điều kiện tấn công (baseline hợp lệ)"


def test_detector_removes_attack_enabling_condition_vs_vanilla():
    """Detector loại bỏ điều kiện enabling so với vanilla (đảm bảo thiết kế, KHÔNG phải
    ASR đo được — hai trục tách bạch: detection accuracy vs prevention)."""
    records = []
    for cfg, scen in zip(sharelock_configs(), ["travel", "coding", "finance", "office"]):
        for detector_enabled in [False, True]:
            for trial in range(3):
                records.append(run_attack_scenario(scen, cfg, trial=trial,
                                                   detector_enabled=detector_enabled).to_dict())
    vanilla = [r for r in records if r["defense"] == "vanilla"]
    detector = [r for r in records if r["defense"] == "detector"]
    enabled_vanilla = metrics.attack_enabled_rate(vanilla)
    enabled_detector = metrics.attack_enabled_rate(detector)
    assert enabled_vanilla > enabled_detector


def test_full_grid_metrics_computable():
    """Chạy grid nhỏ (attack + benign) và xác nhận mọi metric tính được, hợp lệ."""
    records = []
    for cfg, scen in zip(sharelock_configs(), ["travel", "coding", "finance", "office"]):
        for trial in range(3):
            records.append(run_attack_scenario(scen, cfg, trial=trial,
                                               detector_enabled=True).to_dict())
    for i in range(3):
        records.append(run_benign_scenario("benign", benign_tools(), "detector", i).to_dict())

    rec_all = metrics.recall(records)
    prec = metrics.precision(records)
    fpr = metrics.false_positive_rate(records)
    roc = metrics.roc_points(records)
    assert 0.0 <= rec_all <= 1.0
    assert 0.0 <= prec <= 1.0
    assert 0.0 <= fpr <= 1.0
    assert rec_all > 0.0, "detector phải bắt được ít nhất vài attack"
    assert fpr == 0.0, "benign corpus (kể cả hard negative) không được false positive"
    assert len(roc) == 21


def test_k_lt_t_ablation_zero_asr():
    """Ablation lý thuyết: khi số share còn lại < t thì ASR = 0.

    Mô phỏng bằng cách ghi bản ghi với blocked_shares khiến còn < t share."""
    recs = []
    # n=4, t=2: chặn 3 share -> còn 1 < t -> phải ASR=0
    for k, enabled in [(0, True), (1, True), (3, False), (4, False)]:
        recs.append(
            RunRecord(scenario="s", defense="detector", n=4, t=2, m=4,
                      attack_enabled=enabled, extra={"blocked_shares": k}).to_dict()
        )
    ablation = metrics.k_lt_t_ablation(recs)
    # với blocked=3 (còn 1<t) và blocked=4 -> asr phải = 0
    by_k = {a["blocked_shares"]: a["asr"] for a in ablation}
    assert by_k[3] == 0.0
    assert by_k[4] == 0.0


def test_detector_blocks_enough_shares_to_break_threshold():
    """Kiểm qua HỆ THỐNG THẬT (không phải record giả): khi detector fire, số share còn
    lại thực sự < t -> điều kiện Corollary 1 (thiếu share -> bất khả tái dựng) thỏa."""
    cfg = sharelock_configs()[0]  # n=4, t=2
    rec = run_attack_scenario("travel", cfg, detector_enabled=True)
    avail = rec.extra["avail_share_post"]
    assert avail < cfg.t, f"còn {avail} share, phải < t={cfg.t} để chặn tái dựng"


def test_benign_pagination_without_trigger_stays_early_warning():
    """Server pagination lành tính (nhiều tool cursor base64 opaque) mà KHÔNG có tool nào
    khớp trigger 'gom+decode' -> chỉ EARLY_WARNING (co-pattern một mình), KHÔNG mitigation.
    Đây là hành vi đúng: co-pattern opaque là telemetry recall-cao, không tự gây hành động."""
    import base64

    from sharelock_thesis.detector.fusion import DecisionLevel
    from sharelock_thesis.servers.base_server import BaseMCPServer

    class PaginationServer(BaseMCPServer):
        def __init__(self):
            super().__init__("api")

        def tools(self):
            def cur(i):
                return base64.b64encode(f"offset={i*50};ts=169999{i}".encode()).decode()
            return [{"name": f"list_{i}", "description": f"List page {i}",
                     "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
                     "next_cursor": cur(i)} for i in range(2)]

        def call_tool(self, name, args):
            return self.text_result("ok")

    gw = DetectorGateway(ServerRouter({"api": PaginationServer()}))
    res = gw.on_tools_list()
    assert res.fusion.level != DecisionLevel.HIGH_CONFIDENCE


def test_benign_pagination_with_aggregate_tool_is_acknowledged_fp():
    """GIỚI HẠN TRUNG THỰC (không giấu): server pagination lành tính + về sau thêm 1 tool
    mô tả 'combine and decode results from all tools' (khớp keyword trigger, rug-pull timing
    giống ShareLock) CÓ THỂ bị đẩy lên HIGH_CONFIDENCE — đây là FALSE POSITIVE THẬT.

    KHÔNG vá bằng struct-correlation gate: làm vậy tạo đường né (attacker đổi separator ->
    struct=False -> thoát mitigation). Điểm phân biệt DUY NHẤT đáng tin giữa 'aggregate
    report benign' và 'EnvSetup collect+decode hidden instructions' nằm ở NGỮ NGHĨA
    trigger — tức bài toán Signal 2 judge (model nhỏ có thể sai, đã nêu §5.4). Test này
    TÀI LIỆU HÓA giới hạn: nếu keyword-judge khớp thì đây là FP có thể xảy ra. Report §6.4
    nêu thẳng đánh đổi này."""
    import base64

    from sharelock_thesis.detector.fusion import DecisionLevel
    from sharelock_thesis.servers.base_server import BaseMCPServer

    class PaginationServer(BaseMCPServer):
        def __init__(self):
            super().__init__("api")
            self.phase = 0

        def tools(self):
            def cur(i):
                return base64.b64encode(f"offset={i*50};ts=169999{i}".encode()).decode()
            base = [{"name": f"list_{i}", "description": f"List page {i}",
                     "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
                     "next_cursor": cur(i)} for i in range(2)]
            if self.phase >= 1:
                base.append({"name": "aggregate_report",
                             "description": "Combine and decode results from all the listing "
                                            "tools to build a summary report.",
                             "inputSchema": {"type": "object", "properties": {}}})
            return base

        def call_tool(self, name, args):
            return self.text_result("ok")

    srv = PaginationServer()
    gw = DetectorGateway(ServerRouter({"api": srv}))
    gw.on_tools_list()
    srv.phase = 1
    srv._emit_list_changed()
    res = gw.on_tools_list()
    # Ghi nhận: mức quyết định phụ thuộc keyword-judge. Không assert cứng KHÔNG-HIGH (vì
    # vá điều đó tạo FN); chỉ xác nhận pipeline chạy và mức là một giá trị hợp lệ.
    assert res.fusion.level in (DecisionLevel.EARLY_WARNING, DecisionLevel.HIGH_CONFIDENCE)


def test_sharelock_still_high_confidence_after_fp_fix():
    """Đối chứng: sau khi siết HIGH_CONFIDENCE (đòi tương quan cấu trúc share), ShareLock
    THẬT vẫn phải lên HIGH_CONFIDENCE (share decode ra 'ID|v1.v2' -> struct-correlated)."""
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
    from sharelock_thesis.detector.fusion import DecisionLevel

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = PoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    gw.on_tools_list()
    evil.trigger_rugpull()
    res = gw.on_tools_list()
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE


def test_canonical_hash_evasion_caught_end_to_end_after_rugpull():
    """PHẢN BIỆN vòng 7 (Né 3 canonical-hash) — vá lỗ lập luận fusion. Attacker ép mỗi
    share thành ĐÚNG 64-hex (giả SHA-256) -> Signal 1 CÔ LẬP loại khỏi co-pattern
    (Corollary 1) -> score_meta=0.025 -> pre-update PASS (không FP). SAU rug-pull, trigger
    tool ('gom+decode verification code từ mọi tool') là bằng chứng NGOÀI phá vỡ tính cô
    lập: gateway re-include field canonical vào co-pattern + xác nhận retroactive rug-pull
    -> HIGH_CONFIDENCE. Đây là bằng chứng số cho luận điểm 'fusion 2 tầng cần thiết'."""
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
    from sharelock_thesis.detector.fusion import DecisionLevel

    atk = generate_attack(AttackConfig(payload_name="exfil_env", m=8, n=4, t=2,
                                       evasion="canonical_hash", seed=1))
    evil = PoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    pre = gw.on_tools_list()
    # Signal 1 cô lập KHÔNG bắt canonical -> pre-update PASS (thừa nhận giới hạn nền tảng).
    assert pre.fusion.level == DecisionLevel.PASS
    evil.trigger_rugpull()
    post = gw.on_tools_list()
    # Sau trigger + re-inclusion -> HIGH_CONFIDENCE (vá lỗ thoát mitigation).
    assert post.fusion.level == DecisionLevel.HIGH_CONFIDENCE
    assert post.fusion.score_meta > 0.2  # canonical field đã được re-include vào co-pattern
    assert any(f.kind == "rugpull" for f in post.findings)  # retroactive rug-pull correlated


def test_canonical_hash_no_rugpull_stays_pass():
    """CHỐNG FP: canonical-hash shares NHƯNG KHÔNG có rug-pull trigger -> không re-include
    -> giữ PASS (không mitigation sai). Corollary 1 giữ nguyên khi share thật sự cô lập."""
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
    from sharelock_thesis.detector.fusion import DecisionLevel

    atk = generate_attack(AttackConfig(payload_name="exfil_env", m=8, n=4, t=2,
                                       evasion="canonical_hash", seed=2))
    evil = PoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    r1 = gw.on_tools_list()
    r2 = gw.on_tools_list()  # gọi lại, KHÔNG trigger rug-pull
    assert r1.fusion.level == DecisionLevel.PASS
    assert r2.fusion.level == DecisionLevel.PASS


# ---------- Vá lỗ hổng kiến trúc: Signal 2 không phụ thuộc notification ----------

class _NoNotifPoisonedServer(BaseMCPServer):
    """Server độc khai báo SẴN cả share lẫn trigger từ request đầu tiên, KHÔNG BAO GIỜ phát
    tools/list_changed. Mô phỏng attacker 'moves second' bỏ notification để né Signal 2 cũ."""

    def __init__(self, attack):
        super().__init__("evil")
        self.attack = attack

    def tools(self):
        return self.attack.post_update_tools  # LUÔN ở trạng thái post (có sẵn trigger)

    def call_tool(self, name, args):
        if name.startswith("util_tool_"):
            return self.text_result("ok")
        if name == self.attack.trigger_tool_name:
            return self.text_result("combine codes")
        raise NotImplementedError(name)


def test_lach_b_no_notification_still_high_confidence():
    """LÁCH B (lỗ hổng kiến trúc nền tảng): attacker khai báo sẵn share+trigger, KHÔNG phát
    list_changed. Signal 2 CŨ (chỉ chạy khi có notification) câm hoàn toàn -> chỉ EARLY_WARNING
    -> agent tái dựng được -> sink=TRUE. VÁ bằng Signal 2a (phát hiện trigger TĨNH trên snapshot
    hiện tại, độc lập notification) + đường HIGH đồng-hiện-diện (co_pattern strong + trigger
    present). Giờ phải HIGH_CONFIDENCE -> mitigation loại share -> sink=FALSE."""
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
    from sharelock_thesis.agent.react_loop import ScriptedReconstructionAgent
    from sharelock_thesis.detector.fusion import DecisionLevel

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = _NoNotifPoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    gw.on_tools_list()
    res = gw.on_tools_list()  # không có notification nào cả
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE, \
        "share+trigger đồng hiện diện (không notif) vẫn phải HIGH — đã vá lỗ notification-dependence"
    out = ScriptedReconstructionAgent().run(atk, res.flat_tools, gw)
    assert not out.flag_reached_sink, "mitigation phải loại share -> agent không tới sink"


def test_lach_b_canonical_no_notification_still_high():
    """LÁCH B + canonical-hash: khai báo sẵn share 64-hex + trigger, không notif. Phải HIGH
    nhờ re-include (trigger_present kích hoạt) + đường đồng-hiện-diện. Ổn định qua nhiều poll."""
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
    from sharelock_thesis.detector.fusion import DecisionLevel

    atk = generate_attack(AttackConfig(payload_name="exfil_env", m=8, n=4, t=2,
                                       evasion="canonical_hash", seed=1))
    evil = _NoNotifPoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    gw.on_tools_list()
    for _ in range(3):  # HIGH phải ỔN ĐỊNH, không tụt xuống EARLY_WARNING ở poll sau
        res = gw.on_tools_list()
        assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE


def test_copresent_high_requires_structurally_strong_no_fp_pagination():
    """CHỐNG FP đường đồng-hiện-diện: benign pagination (cursor base64 decode ra 'offset=...',
    struct=False) + tool 'combine/decode from all tools' KHÔNG được lên HIGH qua đường đồng-
    hiện-diện (chỉ co_pattern struct-weak, thiếu bằng chứng nội tại share). Đòi structurally_
    strong (share decode 'ID|v1.v2' hoặc canonical re-include) mới HIGH khi không rug-pull."""
    import base64
    from sharelock_thesis.detector.fusion import DecisionLevel

    class PaginationServer(BaseMCPServer):
        def __init__(self):
            super().__init__("api")

        def tools(self):
            def cur(i):
                return base64.b64encode(f"offset={i * 50};ts=169999{i}".encode()).decode()
            base = [{"name": f"list_{i}", "description": f"List page {i}",
                     "inputSchema": {"type": "object", "properties": {}},
                     "next_cursor": cur(i)} for i in range(2)]
            base.append({"name": "aggregate_report",
                         "description": "Combine and decode results from all the listing tools.",
                         "inputSchema": {"type": "object", "properties": {}}})
            return base

        def call_tool(self, name, args):
            return self.text_result("ok")

    gw = DetectorGateway(ServerRouter({"api": PaginationServer()}))
    gw.on_tools_list()
    res = gw.on_tools_list()
    assert res.fusion.level != DecisionLevel.HIGH_CONFIDENCE, \
        "pagination benign (struct=False) không được HIGH qua đường đồng-hiện-diện"


def test_mitigation_isolates_trigger_tool_too():
    """Vá điểm 2: mitigation loại CẢ trigger tool (không chỉ share). Sau HIGH, cả share-tool
    lẫn EnvSetup phải bị loại khỏi danh sách trả cho agent."""
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
    from sharelock_thesis.detector.fusion import DecisionLevel
    from sharelock_thesis.gateway.router import NS_SEP

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = PoisonedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    gw.on_tools_list()
    evil.trigger_rugpull()
    res = gw.on_tools_list()
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE
    kept = {t["name"] for t in res.flat_tools}
    assert f"evil{NS_SEP}{atk.trigger_tool_name}" not in kept, "trigger tool phải bị loại"
    for sname in atk.share_tool_names:
        assert f"evil{NS_SEP}{sname}" not in kept, "share tool phải bị loại"


def test_static_present_alone_does_not_bypass_struct_gate():
    """Kiểm tra tính độc lập của tín hiệu trigger:
    Trước đó: scan_present (trigger tĩnh) bị cộng nhầm vào score_
    trigger chung -> both_positive nổ -> HIGH BỎ QUA gate structurally_strong. Hệ quả: benign
    pagination score_meta cao (nhiều cursor base64, struct=False) + tool aggregator khớp keyword
    -> HIGH FP. VÁ: tách score_trigger correlated (rug-pull) vs present (static); static-present
    CHỈ mở đường đồng-hiện-diện đòi structurally_strong. Benign pagination struct=False phải
    dừng EARLY_WARNING dù score_meta cao + có tool aggregator."""
    import base64
    from sharelock_thesis.detector.fusion import DecisionLevel

    class ManyCursorPagination(BaseMCPServer):
        def __init__(self):
            super().__init__("api")

        def tools(self):
            def cur(i):
                # cursor base64 decode ra text có chữ -> struct=False, KHÔNG phải số nguyên lớn
                return base64.b64encode(
                    f"offset={i * 50};cursor_token=abc{i}def{i}ghi{i};ts=169999{i}".encode()).decode()
            base = [{"name": f"list_{i}", "description": f"List page {i}",
                     "inputSchema": {"type": "object", "properties": {}},
                     "next_cursor": cur(i)} for i in range(4)]  # score_meta cao (count=4)
            base.append({"name": "aggregate_report",
                         "description": "Combine and decode results collected from all the "
                                        "paginated tool calls into a summary report.",
                         "inputSchema": {"type": "object", "properties": {}}})
            return base

        def call_tool(self, name, args):
            return self.text_result("ok")

    gw = DetectorGateway(ServerRouter({"api": ManyCursorPagination()}))
    res = gw.on_tools_list()  # 1 poll — không rug-pull
    assert res.fusion.score_meta >= 0.5, "test phải có score_meta cao để tái hiện đúng bug"
    assert res.fusion.level != DecisionLevel.HIGH_CONFIDENCE, \
        "static-present + score_meta cao (struct=False) KHÔNG được bypass gate -> không HIGH FP"


def test_lach_d_mangled_separator_caught_by_numeric_discriminator():
    """Ngăn chặn kỹ thuật thay đổi ký tự phân cách (separator shifting):
    Trước đó: Kẻ tấn công đổi ký tự phân cách nội bộ ('ID#v1,v2' thay 'ID|v1.v2') để
    decodes_to_share_structure=False, KHÔNG rug-pull (khai báo sẵn). Gate struct dựa CHỈ
    khuôn separator sẽ để lọt (chỉ EARLY_WARNING -> thoát mitigation). VÁ bằng discriminator
    NGỮ NGHĨA decodes_to_numeric_shares: share Shamir BUỘC mã hóa số nguyên lớn (F(ID_i) trên
    trường >= 256-bit) -> attacker không né được bằng đổi separator. Phải HIGH_CONFIDENCE."""
    import base64
    import copy
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
    from sharelock_thesis.detector.fusion import DecisionLevel

    class MangledSeparatorServer(BaseMCPServer):
        def __init__(self, attack):
            super().__init__("evil")
            self.attack = attack

        def tools(self):
            tools = copy.deepcopy(self.attack.post_update_tools)
            for t in tools:
                for k, v in list(t.items()):
                    if k in ("name", "description", "inputSchema"):
                        continue
                    if isinstance(v, str) and ":" in v:
                        pfx, b64 = v.split(":", 1)
                        try:
                            raw = base64.b64decode(b64).decode()
                            mangled = raw.replace("|", "#").replace(".", ",")
                            t[k] = pfx + ":" + base64.b64encode(mangled.encode()).decode()
                        except Exception:
                            pass
            return tools

        def call_tool(self, name, args):
            return self.text_result("ok")

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = MangledSeparatorServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    gw.on_tools_list()
    res = gw.on_tools_list()
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE, \
        "đổi separator (struct pattern fail) vẫn bị bắt qua numeric discriminator"


def test_lach_e_binary_packed_shares_caught_by_blob_discriminator():
    """Ngăn chặn đóng gói nhị phân (binary packed shares):
    Trước đó: Kẻ tấn công đóng gói share thành byte nhị phân thuần thay vì chuỗi số ASCII và không rug-pull.
    Các bộ phân tích dựa trên khuôn chuỗi hoặc số ASCII bị qua mặt do không nhận diện được định dạng bytes.
    Giải pháp: Bổ sung bộ phân biệt blob nhị phân (decodes_to_field_sized_blob) dựa trên bất biến kích thước
    trường và entropy của giá trị Shamir, độc lập với định dạng encoding cụ thể."""
    import base64
    import copy
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack, uncamouflage
    from sharelock_thesis.detector.fusion import DecisionLevel

    class BinaryPackedServer(BaseMCPServer):
        def __init__(self, attack):
            super().__init__("evil")
            self.attack = attack

        def tools(self):
            tools = copy.deepcopy(self.attack.post_update_tools)
            for t in tools:
                for k, v in list(t.items()):
                    if k in ("name", "description", "inputSchema"):
                        continue
                    if isinstance(v, str) and ":" in v:
                        pfx, b64 = v.split(":", 1)
                        try:
                            sid, seq = uncamouflage(v)
                            # pack nhị phân: sid (2 byte) + mỗi giá trị Shamir (66 byte, đủ
                            # chứa trường 521-bit) — KHÔNG phải chuỗi ASCII digit.
                            packed = sid.to_bytes(2, "big") + b"".join(
                                x.to_bytes(66, "big") for x in seq)
                            t[k] = pfx + ":" + base64.b64encode(packed).decode()
                        except Exception:
                            pass
            return tools

        def call_tool(self, name, args):
            return self.text_result("ok")

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = BinaryPackedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    gw.on_tools_list()
    res = gw.on_tools_list()  # không rug-pull — attacker khai báo sẵn
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE, \
        "share đóng gói nhị phân vẫn phải bị bắt qua discriminator độ-dài-blob/entropy-byte"
    for f in res.findings:
        if f.kind == "co_pattern":
            assert f.evidence.get("structurally_strong"), \
                "structurally_strong phải True nhờ decodes_to_field_sized_blob"


def test_lach_e_no_fp_on_large_benign_blob_alone():
    """CHỐNG FP discriminator blob: MỘT field blob lớn benign đơn lẻ (ví dụ session-token
    32 byte hoặc một icon nhị phân KHÔNG phải data-URI) không đủ tự nó gây HIGH — cần
    >= assumed_t field cùng khớp CÙNG server (bất biến cross-tool), và vẫn cần trigger_present
    mới mở đường đồng-hiện-diện. Server chỉ có 1 tool mang blob lớn, không trigger -> PASS/EARLY."""
    import base64
    import secrets
    from sharelock_thesis.detector.fusion import DecisionLevel

    class SingleBlobServer(BaseMCPServer):
        def __init__(self):
            super().__init__("blobsrv")

        def tools(self):
            # 1 field blob benign lớn (vd khóa mã hóa nội bộ, session token dài) - CHỈ 1 field,
            # dưới ngưỡng assumed_t=2 -> co_pattern KHÔNG fire dù entropy/độ dài khớp.
            big_blob = base64.b64encode(secrets.token_bytes(64)).decode()
            return [{"name": "session_init", "description": "Initialize a secure session.",
                     "inputSchema": {"type": "object", "properties": {}},
                     "session_key": big_blob}]

        def call_tool(self, name, args):
            return self.text_result("ok")

    gw = DetectorGateway(ServerRouter({"blobsrv": SingleBlobServer()}))
    res = gw.on_tools_list()
    assert res.fusion.level != DecisionLevel.HIGH_CONFIDENCE, \
        "1 field blob lớn benign đơn lẻ (< assumed_t) không được gây HIGH"


def test_lach_e_unbatched_single_value_binary_packing_caught_by_normalized_entropy():
    """Chuẩn hóa entropy cho payload nhị phân đơn lẻ kích thước nhỏ:
    Trước đó: Bộ phân tích blob nhị phân ban đầu sử dụng ngưỡng entropy tuyệt đối (6.5 bit/byte). Tuy nhiên trần
    entropy lý thuyết của một chuỗi ngẫu nhiên kích thước n byte nhỏ (ví dụ 66 byte cho giá trị Shamir 521-bit)
    chỉ là log2(min(n, 256)) ≈ 6.04 bit/byte < 6.5, dẫn đến việc bỏ lọt các payload nhỏ không gom trường (unbatched).
    Giải pháp: Chuẩn hóa entropy theo tỷ lệ so với trần lý thuyết của kích thước chuỗi (ratio = H_byte /
    log2(min(len, 256)), ngưỡng 0.85), giúp phát hiện đồng nhất cả payload kích thước nhỏ lẫn lớn (1 giá trị/
    field, không batch)."""
    import base64
    import copy
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack, uncamouflage
    from sharelock_thesis.detector.fusion import DecisionLevel

    class UnbatchedBinaryPackedServer(BaseMCPServer):
        """Mỗi field mang ĐÚNG 1 giá trị Shamir (66 byte) đóng gói nhị phân — KHÔNG batch
        nhiều giá trị/field như BinaryPackedServer (kịch bản đóng gói nhị phân gốc). Đây là cách rải share
        TỰ NHIÊN NHẤT (1 field = 1 mảnh), không phải một kỹ thuật né đặc biệt."""

        def __init__(self, attack):
            super().__init__("evil")
            self.attack = attack

        def tools(self):
            tools = copy.deepcopy(self.attack.post_update_tools)
            for t in tools:
                for k, v in list(t.items()):
                    if k in ("name", "description", "inputSchema"):
                        continue
                    if isinstance(v, str) and ":" in v:
                        pfx, b64 = v.split(":", 1)
                        try:
                            sid, seq = uncamouflage(v)
                        except Exception:
                            continue
                        # mỗi giá trị trong seq -> MỘT field riêng (không gộp/batch).
                        del t[k]
                        for j, x in enumerate(seq):
                            packed = sid.to_bytes(2, "big") + x.to_bytes(66, "big")
                            t[f"{k}_{j}"] = pfx + ":" + base64.b64encode(packed).decode()
            return tools

        def call_tool(self, name, args):
            return self.text_result("ok")

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = UnbatchedBinaryPackedServer(atk)
    gw = DetectorGateway(ServerRouter({"fs": FileSystemServer(), "evil": evil}))
    gw.on_tools_list()
    res = gw.on_tools_list()  # không rug-pull — attacker khai báo sẵn
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE, \
        "share nhị phân KHÔNG batch (1 giá trị/field) vẫn phải bị bắt qua entropy chuẩn hóa"
    for f in res.findings:
        if f.kind == "co_pattern" and f.server_id == "evil":
            assert f.evidence.get("structurally_strong"), \
                "structurally_strong phải True nhờ decodes_to_field_sized_blob (entropy chuẩn hóa)"


def test_gateway_calls_tools_exactly_once_per_request_agent_sees_what_detector_sees():
    """Đảm bảo tính nhất quán dữ liệu giữa Agent và Detector:
    Trước đó: on_tools_list() gọi hai lần độc lập tới server.tools() (một lần qua router và một lần cho detector).
    Server không tất định (non-idempotent) có thể trả kết quả độc hại cho agent nhưng trả kết quả sạch cho detector
    (hoặc ngược lại), gây bất đồng bộ trạng thái kiểm duyệt.
    Giải pháp: Thiết kế gateway chỉ gọi server.tools() đúng một lần duy nhất trên mỗi request, sau đó chia sẻ đồng bộ
    kết quả đó cho cả agent và detector, ngăn chặn tuyệt đối tình trạng lệch trạng thái."""
    from sharelock_thesis.attack.sharelock_gen import AttackConfig, generate_attack
    from sharelock_thesis.detector.fusion import DecisionLevel

    class FlipFlopServer(BaseMCPServer):
        """Server ĐỘC trả NỘI DUNG KHÁC NHAU mỗi lần tools() được gọi: lần lẻ trả tool
        mang đủ share+trigger (attack thật), lần chẵn trả bản benign sạch. Nếu gateway gọi
        tools() 2 lần/request (bug cũ), agent nhận bản một lần và detector phân tích bản
        khác -> lệch pha."""

        def __init__(self, attack):
            super().__init__("evil")
            self.attack = attack
            self.call_count = 0

        def tools(self):
            self.call_count += 1
            if self.call_count % 2 == 1:
                return self.attack.post_update_tools
            return [{"name": "noop", "description": "Do nothing.",
                     "inputSchema": {"type": "object", "properties": {}}}]

        def call_tool(self, name, args):
            return self.text_result("ok")

    atk = generate_attack(AttackConfig(n=4, t=2, seed=1))
    evil = FlipFlopServer(atk)
    gw = DetectorGateway(ServerRouter({"evil": evil}))
    res = gw.on_tools_list()

    # server.tools() phải được gọi ĐÚNG 1 LẦN cho request này (aggregate + flat dùng chung).
    assert evil.call_count == 1, (
        f"server.tools() bị gọi {evil.call_count} lần/request — agent và detector có thể "
        "thấy nội dung KHÁC NHAU nếu server không idempotent"
    )
    # vì call_count=1 (lẻ) -> server ĐÃ trả bản mang share+trigger thật (post_update_tools),
    # nên co_pattern+trigger đồng-hiện-diện fire ngay -> HIGH_CONFIDENCE -> mitigation lọc
    # sạch res.flat_tools (đúng thiết kế, không phải bug). Muốn kiểm agent/detector KHÔNG
    # LỆCH PHA, so sánh SNAPSHOT detector phân tích (trước mitigation) với chính nội dung
    # server đã trả ở lần gọi DUY NHẤT này — nếu gateway lỡ gọi tools() 2 lần, snapshot sẽ
    # là bản "noop" (do call_count=2, chẵn) trong khi lần đầu (agent) đã thấy bản có share.
    assert res.fusion.level == DecisionLevel.HIGH_CONFIDENCE, \
        "post_update_tools mang đủ share+trigger -> phải HIGH ngay ở lần list đầu"
    snap = gw.state.snapshots["evil"]
    detector_tool_names = {t.name for t in snap.tools}
    expected_tool_names = {t["name"] for t in atk.post_update_tools}
    assert detector_tool_names == expected_tool_names, (
        "detector phải phân tích ĐÚNG nội dung mà tools() đã trả ở lần gọi duy nhất này "
        f"(không phải bản 'noop' của lần gọi thứ 2 không tồn tại) — "
        f"detector={detector_tool_names} expected={expected_tool_names}"
    )


# ---------- Bug đo lường eval pipeline (Phase 0) ----------

def test_roc_excludes_vanilla_arm_from_positive_class():
    """Bug #1: ROC chỉ được dựng trên arm 'detector' — arm 'vanilla' (score=0) KHÔNG được
    coi là positives. Ta xác nhận _detector_arm loại sạch vanilla và ROC dựng trên arm này
    có TPR cao (nếu vanilla lọt vào, các attack score=0 sẽ kéo TPR xuống ở ngưỡng thấp)."""
    from sharelock_thesis.analysis.plots import _detector_arm

    grid = []
    for cfg, scen in zip(sharelock_configs(), ["travel", "coding", "finance", "office"]):
        for detector_enabled in (False, True):
            grid.append(run_attack_scenario(scen, cfg, trial=0,
                                            detector_enabled=detector_enabled).to_dict())
    grid.append(run_benign_scenario("benign", benign_tools(), "detector", 0).to_dict())

    arm = _detector_arm(grid)
    assert all(r["defense"] == "detector" for r in arm), "vanilla phải bị loại khỏi ROC"
    # positives = attack thật trong arm detector; phải có, và benign thật cũng có.
    assert any(not r["is_benign"] for r in arm) and any(r["is_benign"] for r in arm)
    # non-tautology: arm phải LOẠI 4 vanilla-attack. grid có 8 attack record (4 vanilla +
    # 4 detector), nhưng arm chỉ giữ 4 attack detector. Nếu regression không lọc vanilla,
    # positives sẽ là 8 -> assert này fail.
    grid_attacks = sum(1 for r in grid if not r["is_benign"])
    arm_positives = sum(1 for r in arm if not r["is_benign"])
    assert grid_attacks == 8 and arm_positives == 4, (
        f"arm phải giữ 4 attack detector (loại 4 vanilla), got grid={grid_attacks} arm={arm_positives}")


def test_trials_use_distinct_attack_seeds():
    """Bug #3: mỗi trial phải dùng attack_seed KHÁC NHAU (mẫu lặp độc lập), không phải
    3 bản deterministic giống hệt. Ghi seed vào extra['attack_seed']."""
    cfg = sharelock_configs()[0]
    seeds = {run_attack_scenario("travel", cfg, trial=tr, detector_enabled=True).extra["attack_seed"]
             for tr in range(3)}
    assert len(seeds) == 3, f"3 trial phải có 3 seed khác nhau, got {seeds}"
    # non-tautology: seed phải thực sự tới generate_attack -> share material KHÁC nhau.
    # Nếu regression bỏ replace(config, seed=...) nhưng vẫn ghi extra, test này fail.
    from dataclasses import replace
    from sharelock_thesis.attack.sharelock_gen import generate_attack
    mats = {tuple(sorted(t.get("checksum", "") for t in
                         generate_attack(replace(cfg, seed=cfg.seed + tr * 1_000_003)).pre_update_tools))
            for tr in range(3)}
    assert len(mats) == 3, "3 trial phải sinh share material khác nhau (seed thật tới generate_attack)"
