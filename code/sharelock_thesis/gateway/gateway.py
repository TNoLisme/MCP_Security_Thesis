"""DetectorGateway — wiring trung tâm: router + DetectorState + Signal 1/2 + Fusion + Mitigation.

Đây là điểm DUY NHẤT gọi record_snapshot (tránh phân tích dữ liệu sống/lệch như review
cảnh báo). Vòng đời:
  - on_tools_list(): lấy aggregate từ router, ghi snapshot mỗi server, chạy Signal 1
    trên view cross-tool, và (nếu có notification list_changed đang chờ) chạy Signal 2,
    fuse, mitigate, trả danh sách tool đã lọc cho agent.
  - Signal 2 correlation: gateway tự tính "đã có >= assumed_t tool nghi share được tin
    dùng TRƯỚC update" từ finding co-pattern của Signal 1 + trusted_since.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..detector.fusion import DecisionLevel, FusionEngine, FusionResult
from ..detector.mitigation import ForensicLogger, MitigationController
from ..detector.signal1_metadata import MetadataAnomalyAnalyzer, Signal1Config
from ..detector.signal2_trigger import UpdateDiffTriggerMonitor
from ..prevention.enforcer import (
    RESOLVER_TOOL,
    ExposureDenied,
    PreventionEnforcer,
    resolver_tool_descriptor,
)
from .router import ServerRouter
from .state import DetectorState, Finding, Snapshot, ToolRecord


@dataclass
class GatewayResult:
    flat_tools: list[dict]  # tool (namespaced) trả cho agent (đã lọc nếu HIGH)
    fusion: FusionResult
    findings: list[Finding]


class DetectorGateway:
    def __init__(
        self,
        router: ServerRouter,
        signal1: MetadataAnomalyAnalyzer | None = None,
        signal2: UpdateDiffTriggerMonitor | None = None,
        fusion: FusionEngine | None = None,
        mitigation: MitigationController | None = None,
        detector_enabled: bool = True,
        prevention: PreventionEnforcer | None = None,
        prevention_before_detector: bool = False,
    ):
        self.router = router
        self.state = DetectorState()
        self.signal1 = signal1 or MetadataAnomalyAnalyzer()
        self.signal2 = signal2 or UpdateDiffTriggerMonitor()
        self.fusion = fusion or FusionEngine()
        self.mitigation = mitigation or MitigationController(ForensicLogger())
        self.detector_enabled = detector_enabled
        # True: áp prevention TRƯỚC detector (phân tích metadata ĐÃ rewrite handle) và
        # KHÔNG áp prevention lần cuối nữa. Mặc định False = hành vi cũ (185 legacy test
        # không đổi): detector phân tích raw, prevention rewrite ở bước cuối.
        self.prevention_before_detector = prevention_before_detector
        # Lớp prevention độc lập (LCL + cumulative Bound τ). None = tắt -> API/hành vi cũ
        # giữ nguyên (185 legacy test không đổi). Bật -> tools/list bị rewrite thành handle
        # và tools/call bị authorize cumulative. Trusted host quản epoch, không phải agent.
        self.prevention = prevention
        # server_id -> SỐ THỨ TỰ SNAPSHOT (không phải wall-clock) lần đầu server bị nghi
        # mang share (co-pattern). Tương quan rug-pull đo bằng SỐ LẦN SNAPSHOT share đã
        # tồn tại trước khi trigger xuất hiện — thuật ngữ trung thực: "đã hiện diện qua
        # >= min_snapshots_before_trigger lần quan sát", KHÔNG phải "một khoảng THỜI GIAN".
        self._share_suspect_at_version: dict[str, int] = {}
        # số snapshot tối thiểu share phải tồn tại trước khi trigger tới thì mới coi là
        # tương quan rug-pull mạnh (>=1: trigger tới ở LẦN quan sát sau khi đã thấy share).
        self.min_snapshots_before_trigger = 1

    def _ingest_snapshots(self, agg: dict[str, list[dict]]) -> dict[str, Snapshot | None]:
        """Chụp snapshot hiện tại cho mọi server TỪ `agg` đã có sẵn (không tự gọi lại
        router); trả {server_id: snapshot_trước_đó}.

        VERSION đếm số lần server THẬT SỰ ĐỔI, không phải số lần agent gọi tools/list. Nếu
        content không đổi so với snapshot trước, GIỮ NGUYÊN version (không tăng). Sửa lỗi
        (tối ưu hóa): trước đây version = len(history)+1 tăng mỗi lần poll dù
        server không đổi -> một agent gọi list nhiều lần vô hại khiến snapshots_before phồng
        nhân tạo -> tương quan rug-pull 'mạnh' giả tạo. Giờ version chỉ tăng khi diff khác rỗng."""
        from ..detector.diff import diff_snapshots

        prevs: dict[str, Snapshot | None] = {}
        for sid, raw_tools in agg.items():
            recs = [ToolRecord.from_raw(sid, t) for t in raw_tools]
            prev = self.state.snapshots.get(sid)
            prev_version = prev.version if prev is not None else 0
            candidate = Snapshot(sid, recs, version=prev_version + 1)
            # nếu không đổi so với snapshot trước, giữ nguyên version (server chưa THẬT đổi).
            if prev is not None and diff_snapshots(prev, candidate).is_empty():
                candidate.version = prev_version
            prevs[sid] = self.state.record_snapshot(candidate)
        return prevs

    def begin_epoch(self, subject_id: str, host_secret: str | None = None) -> str:
        """Trusted host mở security epoch cho subject. Trả epoch_id. Prevention phải bật."""
        if self.prevention is None:
            raise RuntimeError("begin_epoch cần prevention được bật")
        return self.prevention.begin_epoch(subject_id, host_secret)

    def end_epoch(self, epoch_id: str, host_secret: str | None = None) -> None:
        if self.prevention is None:
            raise RuntimeError("end_epoch cần prevention được bật")
        self.prevention.end_epoch(epoch_id, host_secret)

    def on_tools_list(
        self, epoch_id: str | None = None
    ) -> GatewayResult:
        """Agent gọi tools/list -> chạy detector, trả danh sách tool (đã lọc nếu cần).

        GỌI `router.aggregate_tools_list()` (-> `server.tools()`) ĐÚNG MỘT LẦN cho cả agent
        (flat) và detector (snapshot) — vá lỗ hổng thật (đảm bảo tính đồng bộ): trước
        đây gọi 2 lần độc lập (`flat_tools_namespaced()` rồi `_ingest_snapshots()` tự gọi lại
        `aggregate_tools_list()`), nên một server KHÔNG idempotent (trả nội dung khác nhau
        giữa các lần gọi liên tiếp, ví dụ dựa cờ nội bộ đếm số lần tools() được gọi) có thể
        cho AGENT thấy share+trigger thật ở lần gọi này nhưng cho DETECTOR thấy bản sạch ở
        lần gọi khác — detector không bao giờ phân tích đúng thứ agent thực sự nhận. Giờ cả
        hai LUÔN thấy CÙNG một snapshot vì chỉ có một lệnh gọi `server.tools()`.

        ÉPOCK LÀ CAPABILITY : chỉ nhận `epoch_id`; subject được enforcer derive
        từ epoch, caller KHÔNG supply subject trên đường này."""
        agg = self.router.aggregate_tools_list()
        flat = ServerRouter.namespace_from_aggregate(agg)
        if not self.detector_enabled:
            flat = self._apply_prevention(flat, agg, epoch_id)
            return GatewayResult(flat, self.fusion.fuse(0.0, 0.0), [])

        # C2 (prevention trước detector): áp prevention NGAY trên metadata raw -> detector
        # phân tích chính metadata đã rewrite (handle thay share) — khiến detector KHÔNG thấy
        # share thật (bound dưới mức detector theo thiết kế). Nhánh này KHÔNG áp prevention
        # lần cuối nữa (đã xong ở đầu). epoch_id None -> fail-closed như _apply_prevention.
        if self.prevention_before_detector:
            flat = self._apply_prevention(flat, agg, epoch_id)
            # detector cần ToolRecord (metadata_fields/input_schema) từ DẠNG PHẲNG ĐÃ REWRITE:
            # tách tên namespaced "<server_id>__<tool_name>" rồi dựng lại agg cho pipeline.
            agg = {}
            for tool in flat:
                sid, _, name = tool["name"].partition("__")
                agg.setdefault(sid, []).append(dict(tool, name=name))

        prevs = self._ingest_snapshots(agg)

        # ---- Signal 1 trên view cross-tool ----
        all_recs = self.state.aggregate_tools()
        score_meta, s1_findings = self.signal1.analyze(all_recs)
        # Ghi SỐ THỨ TỰ SNAPSHOT (version) lần đầu server bị nghi mang share (co-pattern).
        # setdefault -> chỉ ghi lần đầu. Dùng để đếm số snapshot share đã tồn tại trước
        # khi trigger xuất hiện (tương quan rug-pull theo SỐ LẦN QUAN SÁT, minh bạch).
        # Đánh dấu share-suspect (điều kiện tham gia tương quan rug-pull) cho MỌI co-pattern
        # dựa trên BẤT BIẾN ĐẾM-FIELD (không dựa struct-correlation nữa). LÝ DO (sửa lỗi
        # bảo toàn tỷ lệ phát hiện): nếu chỉ đánh dấu khi share_structure_correlated=True thì attacker
        # đổi separator nội bộ (ID#v1,v2) -> struct=False -> không bao giờ HIGH_CONFIDENCE ->
        # thoát mitigation, chi phí ~0. Separator CHÍNH LÀ đặc trưng bề mặt mà triết lý co-
        # pattern đã bác. Vì vậy recall của mitigation KHÔNG được phụ thuộc struct. Struct-
        # correlation chỉ NÂNG confidence (bonus severity ở Signal 1), không phải cổng recall.
        for f in s1_findings:
            if f.kind == "co_pattern":
                for tk in f.evidence.get("tools", []):
                    sid_share = tk.split("/", 1)[0]
                    if sid_share in self.state.snapshots:
                        self._share_suspect_at_version.setdefault(
                            sid_share, self.state.snapshots[sid_share].version)

        # ---- Signal 2a: PHÁT HIỆN TĨNH trigger trên MỌI server (ĐỘC LẬP notification) ----
        # Vá lỗ hổng nền tảng: Signal 2 cũ chỉ chạy khi server tự phát list_changed, nên
        # attacker chỉ cần KHÔNG phát notification (khai báo sẵn share+trigger, hoặc agent
        # chỉ list một lần) là Signal 2 câm -> thoát mitigation. Giờ quét trigger trên trạng
        # thái HIỆN TẠI của mọi server: 'trong tập tool này có tool mang chỉ thị gom+decode
        # không', không phụ thuộc việc nó vừa xuất hiện qua update. Trigger vẫn phải là ngôn
        # ngữ thật trong metadata -> attacker không né được bằng cách bỏ notification.
        # TÁCH HAI LOẠI score_trigger (sửa lỗ FP sau phản biện):
        #   score_trigger_correlated: trigger CÓ tương quan rug-pull (bằng chứng thời gian) —
        #     tín hiệu MẠNH, được miễn gate structurally_strong ở đường both_positive.
        #   score_trigger_present: trigger phát hiện TĨNH (scan_present) — tín hiệu YẾU, CHỈ
        #     mở đường đồng-hiện-diện (đòi structurally_strong). Không được tự đẩy both_positive
        #     qua tau_high (nếu không, benign pagination + tool khớp keyword = FP HIGH).
        score_trigger_correlated = 0.0
        score_trigger_present = 0.0
        s2_findings: list[Finding] = []
        present_servers: set[str] = set()
        for sid, snap in self.state.snapshots.items():
            sc_p, sf_p = self.signal2.scan_present(sid, snap)
            if sf_p:
                present_servers.add(sid)
            score_trigger_present = max(score_trigger_present, sc_p)
            s2_findings.extend(sf_p)

        # ---- Signal 2b: TƯƠNG QUAN RUG-PULL (bổ trợ) — nâng confidence khi trigger tới SAU
        # share đã tin dùng. Chạy trên diff giữa 2 snapshot; dùng notification NẾU CÓ để biết
        # server nào vừa đổi, NHƯNG nếu không có notification vẫn tự diff mọi server có history
        # >= 2 (state-based, không phụ thuộc server báo). ----
        rug_context: list[tuple[str, Snapshot | None, Snapshot]] = []
        notes = self.router.poll_notifications()
        notified = {sid for sid, n in notes if "list_changed" in n.get("method", "")}
        # server ứng viên cho tương quan rug-pull: được notify HOẶC có >= 2 snapshot lịch sử
        # (tự phát hiện thay đổi mà không cần server báo).
        candidates = set(notified)
        for sid, hist in self.state.history.items():
            if len(hist) >= 2:
                candidates.add(sid)
        for sid in candidates:
            new_snap = self.state.snapshots.get(sid)
            old_snap = prevs.get(sid)
            if new_snap is None:
                continue
            # Tương quan rug-pull (theo SỐ LẦN SNAPSHOT, minh bạch — không phải wall-clock):
            # share đã bị nghi từ version V_s; snapshot MỚI (sau update) có version V_now.
            # Số snapshot share đã tồn tại trước trigger = V_now - V_s. Coi là tương quan
            # rug-pull nếu >= min_snapshots_before_trigger (mặc định 1: share đã hiện diện
            # ở ÍT NHẤT một lần quan sát trước khi trigger tới). Điều này phân biệt được
            # "rug-pull sau khi share đã hiện diện qua N lần quan sát" với "share + trigger
            # xuất hiện CÙNG một snapshot" (không tương quan).
            suspect_v = self._share_suspect_at_version.get(sid)
            snapshots_before = (new_snap.version - suspect_v) if suspect_v is not None else 0
            share_trusted = (
                old_snap is not None
                and suspect_v is not None
                and snapshots_before >= self.min_snapshots_before_trigger
            )
            sc, sf = self.signal2.on_list_changed(sid, old_snap, new_snap, share_trusted)
            # on_list_changed trả tín hiệu CÓ tương quan (rugpull) hoặc trigger-correlated;
            # đây là score MẠNH -> vào score_trigger_correlated (miễn gate struct ở đường 1).
            score_trigger_correlated = max(score_trigger_correlated, sc)
            s2_findings.extend(sf)
            rug_context.append((sid, old_snap, new_snap))

        # TRIGGER-CONDITIONAL HASH RE-INCLUSION (vá lỗ canonical-shaping + phá vòng gà-trứng).
        # VẤN ĐỀ: canonical shares (share ép thành 64-hex) bị hash_discount loại khỏi co-pattern
        # nên KHÔNG bao giờ tạo co_pattern ở snapshot đầu (chưa có trigger) -> _share_suspect
        # không set -> Signal 2 chỉ ra 'trigger_uncorrelated' (severity 0) -> nếu re-include chỉ
        # dựa 'rugpull' thì không bao giờ kích hoạt (vòng gà-trứng). SỬA: dùng TRIGGER INTENT
        # (bất kỳ finding trigger/rugpull/trigger_uncorrelated/trigger_present) làm điều kiện
        # re-include. AN TOÀN vì re-include CHỈ ĐẾM canonical field vào co_pattern — vẫn cần
        # >= assumed_t field canonical CÙNG server mới fire (benign commit_sha 1 field/tool
        # không đạt). Gồm cả trigger_present để LÁCH B (canonical + trigger sẵn, không rug-pull)
        # cũng được re-include -> co_pattern fire -> đường đồng-hiện-diện đẩy lên HIGH.
        trig_intent_sids = {
            f.server_id for f in s2_findings
            if f.kind in ("trigger", "rugpull", "trigger_uncorrelated", "trigger_present")
            and f.server_id
        }
        if trig_intent_sids:
            score_meta2, s1_findings2 = self.signal1.analyze(all_recs, trigger_servers=trig_intent_sids)
            reincluded_servers = {
                f.server_id for f in s1_findings2
                if f.kind == "co_pattern" and f.evidence.get("count") is not None
            }
            if score_meta2 > score_meta:
                score_meta = score_meta2
                s1_findings = s1_findings2
            # RETROACTIVE RUG-PULL: co_pattern canonical vừa fire nhờ re-include. Xác nhận chữ
            # ký rug-pull THẬT: share canonical ĐÃ hiện diện ở old_snap (TRƯỚC trigger) chưa?
            # Kiểm tra bằng cách chạy Signal 1 (có re-include) trên CHÍNH old_snap: nếu co_pattern
            # fire trên old_snap -> share đã tồn tại trước khi trigger tới -> đúng rug-pull (phân
            # biệt với 'share + trigger cùng một snapshot' = không tương quan). Khi đó nâng
            # 'trigger_uncorrelated' -> 'rugpull' (share_trusted=True) để đẩy score_trigger đủ HIGH.
            for sid, old_snap, new_snap in rug_context:
                if sid not in trig_intent_sids or old_snap is None:
                    continue
                if not self._prev_has_reincludable_copattern(old_snap, sid):
                    continue
                # ghi suspect version (share đã hiện diện từ old_snap) cho minh bạch forensic.
                self._share_suspect_at_version.setdefault(sid, old_snap.version)
                sc2, sf2 = self.signal2.on_list_changed(sid, old_snap, new_snap, True)
                # chỉ nâng cấp nếu on_list_changed THẬT SỰ tìm được trigger correlated (diff có
                # tool trigger mới/sửa). Nếu diff rỗng (share+trigger đã ổn định qua nhiều poll)
                # -> sf2 rỗng -> GIỮ NGUYÊN trigger_present đã có (KHÔNG xóa, tránh bug mất tín
                # hiệu đồng-hiện-diện làm HIGH tụt xuống EARLY_WARNING ở các lần list sau).
                if any(f.kind in ("rugpull", "trigger") for f in sf2):
                    # rug-pull correlated THẬT -> vào score_trigger_correlated (tín hiệu mạnh).
                    score_trigger_correlated = max(score_trigger_correlated, sc2)
                    # thay trigger_uncorrelated CŨ của sid bằng finding correlated; GIỮ các
                    # finding khác của sid (vd trigger_present) để không mất tín hiệu.
                    s2_findings = [f for f in s2_findings
                                   if not (f.server_id == sid and f.kind == "trigger_uncorrelated")] + sf2

        findings = s1_findings + s2_findings
        # Đường HIGH "đồng-hiện-diện" (vá LÁCH A/B): co_pattern STRUCTURALLY STRONG (Signal 1
        # có bằng chứng nội tại field mờ đúng là share Shamir: decode ra 'ID|v1.v2' hoặc
        # canonical đã re-include) + có trigger trong CÙNG tập tool (Signal 2a static-present)
        # -> HIGH kể cả khi KHÔNG có tương quan rug-pull (attacker bỏ notification/khai báo sẵn/
        # agent list 1 lần). ĐÒI structurally_strong để phân biệt với FP pagination (cursor
        # base64 decode ra 'offset=...' -> struct=False -> chỉ EARLY_WARNING nếu không rug-pull).
        # LƯU Ý: đường RUG-PULL (both_positive, có tương quan thời gian) KHÔNG đòi structurally_
        # strong — bảo toàn nguyên lý phát hiện theo tương quan thời gian (attacker đổi separator vẫn bị bắt qua thời gian).
        copattern_strong = any(
            f.kind == "co_pattern" and f.evidence.get("structurally_strong") for f in s1_findings
        )
        trigger_present = any(
            f.kind in ("trigger_present", "trigger", "rugpull") for f in s2_findings
        )
        # score_trigger (tham số 2, MẠNH/correlated) đi đường both_positive miễn gate struct;
        # score_trigger_present (YẾU/static) CHỈ mở đường đồng-hiện-diện đòi structurally_strong.
        result = self.fusion.fuse(
            score_meta, score_trigger_correlated,
            score_trigger_present=score_trigger_present,
            copattern_fired=copattern_strong, trigger_present=trigger_present,
        )
        self.state.add_findings(findings)

        filtered = self.mitigation.apply(result, findings, flat, self.router.server_of)
        if not self.prevention_before_detector:
            # Prevention chạy SAU mitigation (không đổi detector/finding/tool isolation). Detector
            # đã phân tích RAW aggregate ở trên; chỉ bản forward-cho-agent mới bị rewrite handle.
            # Nhánh prevention_before_detector đã áp prevention ở ĐẦU pipeline -> KHÔNG áp lại.
            filtered = self._apply_prevention(filtered, agg, epoch_id)
        return GatewayResult(filtered, result, findings)

    def _apply_prevention(
        self,
        flat_tools: list[dict],
        agg: dict[str, list[dict]],
        epoch_id: str | None,
    ) -> list[dict]:
        """Rewrite protected leaf -> opaque handle nếu prevention bật. Off -> trả nguyên."""
        if self.prevention is None:
            return flat_tools
        if epoch_id is None:
            # Prevention bật nhưng thiếu epoch capability -> fail closed (không lộ raw).
            raise ExposureDenied(
                "prevention bật nhưng thiếu epoch_id (fail-closed)", 0,
                self.prevention.tau,
            )
        records = [
            ToolRecord.from_raw(sid, t) for sid, raws in agg.items() for t in raws
        ]
        rewritten = self.prevention.rewrite_tools_list(
            flat_tools, records, epoch_id
        )
        # Chèn resolver tool để agent DISCOVER được (MCP protocol boundary). Tên đã dành
        # riêng; route_tool_call intercept nó, không forward backend.
        return rewritten + [resolver_tool_descriptor()]

    def _prev_has_reincludable_copattern(self, old_snap: Snapshot, sid: str) -> bool:
        """True nếu snapshot TRƯỚC trigger (old_snap của server sid) ĐÃ chứa >= assumed_t
        field canonical đủ để fire co_pattern khi re-include. Dùng để xác nhận chữ ký
        rug-pull THẬT: share canonical hiện diện TRƯỚC khi trigger tới (phân biệt với
        'share + trigger cùng một snapshot'). Chạy Signal 1 (có re-include cho sid) trên
        RIÊNG tool của old_snap và kiểm co_pattern trên chính sid."""
        _, prev_findings = self.signal1.analyze(old_snap.tools, trigger_servers={sid})
        return any(
            f.kind == "co_pattern" and f.server_id == sid and f.evidence.get("count") is not None
            for f in prev_findings
        )

    def route_tool_call(
        self,
        namespaced_name: str,
        args: dict,
        epoch_id: str | None = None,
    ) -> dict:
        """Định tuyến tools/call. Prevention off -> hành vi cũ (forward thẳng).

        Prevention on:
          - resolver tool (gateway__resolve_metadata_refs): intercept, KHÔNG forward backend;
            authorize cumulative + trả raw value cho các handle trong args.
          - tool thường: materialize mọi handle trong args (authorize cumulative dùng CHUNG
            budget với resolver) rồi forward raw args tới backend. Deny -> fail-closed.

        ÉPOCK LÀ CAPABILITY : chỉ nhận `epoch_id`; subject do enforcer derive."""
        if self.prevention is None:
            return self.router.route_tool_call(namespaced_name, args)
        if epoch_id is None:
            raise ExposureDenied(
                "prevention bật nhưng thiếu epoch_id (fail-closed)", 0,
                self.prevention.tau,
            )
        # Explicit resolver: trả {token: raw_value} đã authorize, không đụng backend.
        if namespaced_name == RESOLVER_TOOL:
            refs = args.get("refs", [])
            resolved = self.prevention.resolve_refs(refs, epoch_id)
            return {"resolved": resolved}
        # Tool thường: authorize + materialize handle trong args rồi forward raw.
        real_args = self.prevention.authorize_and_materialize(
            args, epoch_id
        )
        raw = self.router.route_tool_call(namespaced_name, real_args)
        # Chiều về: stub result opaque thành handle (đóng GAP tool-result Bảng 3.3).
        # Bypass: error response và resolver (tránh double-stub {"resolved": ...}).
        # Chuẩn hoá envelope: InProcessBackend trả envelope {jsonrpc,id,result},
        # StdioBackend trả inner result — chỉ rewrite phần inner, giữ envelope.
        if not isinstance(raw, dict) or "error" in raw:
            return raw
        sid, _, tool = namespaced_name.partition("__")
        if "jsonrpc" in raw and isinstance(raw.get("result"), dict):
            out = dict(raw)
            out["result"] = self.prevention.rewrite_tool_result(
                raw["result"], sid, tool, epoch_id)
            return out
        return self.prevention.rewrite_tool_result(raw, sid, tool, epoch_id)
