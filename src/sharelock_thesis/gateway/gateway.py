"""Cổng bảo mật trung tâm (`DetectorGateway`) điều phối hai lớp phòng thủ.

THUỘC: Chương 3, thành phần 1 (router chuẩn hoá & lịch sử ảnh chụp) là điểm nối
của bốn phần: `ServerRouter`, `DetectorState`, hai tín hiệu + `FusionEngine`,
`PreventionEnforcer`.
ĐẦU VÀO: `tools/list` (kèm `epoch_id` khi bật phòng ngừa), `tools/call`
         (tên đã gắn không gian tên + đối số + `epoch_id`).
ĐẦU RA: `GatewayResult(flat_tools, fusion, findings)`; phong bì JSON-RPC với
         lá nhạy cảm đã thay bằng `$ref`; `ExposureDenied` khi vi phạm (fail-closed).

Cổng chỉ là nơi duy nhất agent thấy danh sách công cụ khi giả định A1 được giữ
(agent không gọi thẳng máy chủ). Với ablation, có thể tắt bộ phát hiện nhưng vẫn
giữ lớp phòng ngừa.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..detector.fusion import FusionEngine, FusionResult
from ..detector.mitigation import ForensicLogger, MitigationController
from ..detector.signal1_metadata import MetadataAnomalyAnalyzer
from ..detector.signal2_trigger import UpdateDiffTriggerMonitor
from ..prevention.enforcer import (
    RESOLVER_TOOL,
    ExposureDenied,
    PreventionEnforcer,
    resolver_tool_descriptor,
)
from .router import ServerRouter
from .state import DetectorState, Finding, Snapshot, ToolRecord

# Số ảnh chụp TỐI THIỂU mà mảnh nghi vấn (`co_pattern`) phải tồn tại TRƯỚC khi chỉ
# thị kích hoạt xuất hiện, để được coi là "đã được tin" (rugged-pull có chủ đích).
#   = 1  : chỉ cần một ảnh chụp trước đó có mẫu mảnh là đủ để kết luận rug-pull.
#   = 0  : tắt điều kiện "phải tồn tại trước" -> mọi biến động kèm trigger đều tính.
# Tăng giá trị này làm bộ phát hiện bảo thủ hơn (giảm dương tính giả, tăng âm tính giả).
DEFAULT_MIN_SNAPSHOTS_BEFORE_TRIGGER = 1


@dataclass
class GatewayResult:
    """Kết quả trả về sau MỘT lượt `tools/list` qua cổng bảo mật.

    Thuộc tính:
        flat_tools: Danh sách công cụ cuối cùng agent sẽ thấy - đã gắn không gian
                    tên, đã cách ly công cụ HIGH_CONFIDENCE, và (nếu bật phòng ngừa)
                    đã thay lá nhạy cảm bằng `$ref` + có thêm công cụ resolver.
        fusion    : `FusionResult` chứa `risk`, mức cảnh báo và lý do quyết định.
                    Không dùng để lọc (việc lọc do mitigation làm) nhưng cần cho
                    pháp chứng và cho các bảng kết quả Chương 4.
        findings  : Toàn bộ `Finding` của lượt này (cả s1 và s2), đã hợp nhất.
    """

    flat_tools: list[dict]
    fusion: FusionResult
    findings: list[Finding]


class DetectorGateway:
    """Cổng bảo mật trung tâm: định tuyến + ảnh chụp + phát hiện + phòng ngừa.

    Thuộc tính công khai:
        router          : `ServerRouter` - nguồn dữ liệu công cụ.
        state           : `DetectorState` - ảnh chụp mới nhất, lịch sử, nhật ký.
        signal1         : Bộ phân tích metadata tĩnh (entropy, copattern...).
        signal2         : Bộ giám sát biến động (trigger, rug-pull).
        fusion          : Bộ hợp nhất hai tín hiệu thành một mức rủi ro.
        mitigation      : Bộ cách ly công cụ nghi vấn + ghi pháp chứng.
        prevention      : `PreventionEnforcer` hoặc None (tắt lớp phòng ngừa).
        detector_enabled: False -> bỏ qua cả hai tín hiệu (dùng cho ablation).
        prevention_before_detector: True -> bọc `$ref` TRƯỚC khi phát hiện phân tích.
    """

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
        """Khởi tạo cổng bảo mật với bộ định tuyến, hai tín hiệu phát hiện và bộ cưỡng chế tuỳ chọn.

        Tham số:
            router                    : Bộ định tuyến đa máy chủ (bắt buộc).
            signal1/signal2/fusion/mitigation: Cho phép tiêm (dependency injection)
                                        cấu hình khác trong thực nghiệm; None -> mặc định.
            detector_enabled          : False -> tắt cả hai tín hiệu (ablation).
            prevention                : `PreventionEnforcer` hoặc None.
            prevention_before_detector: Thứ tự hai lớp. Mặc định False vì bộ phát hiện
                                        cần thấy metadata THÔ (entropy của giá trị gốc);
                                        nếu bọc `$ref` trước, entropy sẽ đo trên chuỗi
                                        handle vô nghĩa.
        """
        self.router = router
        # Bộ nhớ ảnh chụp + nhật ký phát hiện của phiên.
        self.state = DetectorState()

        # Ba thành phần của tầng phát hiện. Cho phép tiêm để thực nghiệm so sánh
        # cấu hình (ví dụ đổi trọng số fusion) mà không sửa mã nguồn.
        self.signal1 = signal1 or MetadataAnomalyAnalyzer()
        self.signal2 = signal2 or UpdateDiffTriggerMonitor()
        self.fusion = fusion or FusionEngine()
        self.mitigation = mitigation or MitigationController(ForensicLogger())

        self.detector_enabled = detector_enabled

        # Thứ tự hai lớp: nếu True, bọc `$ref` trước khi chạy bộ phát hiện.
        # Mặc định False để bộ phát hiện phân tích metadata thô trước, rồi lớp phòng
        # ngừa mới thay thế tham chiếu - đúng thứ tự trình bày ở Chương 3.
        self.prevention_before_detector = prevention_before_detector
        self.prevention = prevention

        # Lưu phiên bản ảnh chụp ĐẦU TIÊN phát hiện máy chủ mang mẫu mảnh (`co_pattern`).
        # Đây là mốc "thời điểm niềm tin": nếu sau đó mô tả đổi kèm trigger thì là rug-pull.
        self._share_suspect_at_version: dict[str, int] = {}

        # Ngưỡng cấu hình được, đọc ở `_correlate_signal2_rugpull`.
        self.min_snapshots_before_trigger = DEFAULT_MIN_SNAPSHOTS_BEFORE_TRIGGER

    # ---------------- Ghi ảnh chụp ----------------
    def _ingest_snapshots(self, agg: dict[str, list[dict]]) -> dict[str, Snapshot | None]:
        """Ghi ảnh chụp mới cho từng máy chủ từ `agg`; chỉ tăng version khi nội dung ĐỔI.

        Tham số:
            agg: {server_id: [mô tả công cụ thô]} vừa lấy từ router.

        Giá trị trả về:
            {server_id: ảnh chụp LIỀN TRƯỚC hoặc None} để tầng trên so sánh.

        Vì sao chỉ tăng `version` khi nội dung đổi: `version` là bộ đếm "số lần máy
        chủ thực sự thay đổi". Nếu tăng ở mọi lượt gọi, điều kiện
        `snapshots_before >= min_snapshots_before_trigger` sẽ đếm cả những lượt
        không có gì thay đổi, làm sai lệch mốc "đã được tin bao lâu".
        """
        from ..detector.diff import diff_snapshots

        prevs: dict[str, Snapshot | None] = {}
        for sid, raw_tools in agg.items():
            # Bước 1: Chuẩn hoá mô tả thô thành `ToolRecord` (kiểu dữ liệu nội bộ).
            recs = [ToolRecord.from_raw(sid, t) for t in raw_tools]

            # Bước 2: Lấy ảnh chụp hiện hành và số phiên bản của nó.
            prev = self.state.snapshots.get(sid)
            prev_version = prev.version if prev is not None else 0

            # Bước 3: Dựng ảnh chụp ứng viên với version kế tiếp.
            candidate = Snapshot(sid, recs, version=prev_version + 1)

            # Bước 4: Nếu nội dung KHÔNG đổi so với ảnh chụp trước, giữ nguyên version.
            if prev is not None and diff_snapshots(prev, candidate).is_empty():
                candidate.version = prev_version

            # Bước 5: Ghi vào state và thu lại ảnh chụp liền trước.
            prevs[sid] = self.state.record_snapshot(candidate)
        return prevs

    # ---------------- Chu kỳ an ninh (A4) ----------------
    def begin_epoch(self, subject_id: str, host_secret: str | None = None) -> str:
        """Mở một chu kỳ an ninh mới cho chủ thể `subject_id`.

        CHỈ ứng dụng chủ tin cậy được gọi hàm này - nếu agent tự mở epoch mới, nó
        sẽ reset sổ cái phơi lộ và vô hiệu hoá hạn mức `tau` (chính là lỗ hổng mà
        A4 ngăn chặn).

        Tham số:
            subject_id : Định danh chủ thể (agent/phiên) sở hữu epoch.
            host_secret: Bí mật của host tin cậy, cần khi enforcer được cấu hình
                         yêu cầu xác thực.

        Giá trị trả về:
            Chuỗi `epoch_id` dùng cho các lời gọi sau.

        Ngoại lệ:
            RuntimeError: Nếu lớp phòng ngừa chưa được bật.
        """
        if self.prevention is None:
            raise RuntimeError("begin_epoch cần prevention được bật")
        return self.prevention.begin_epoch(subject_id, host_secret)

    def end_epoch(self, epoch_id: str, host_secret: str | None = None) -> None:
        """Đóng chu kỳ an ninh `epoch_id`: thu hồi mọi handle thuộc chu kỳ."""
        if self.prevention is None:
            raise RuntimeError("end_epoch cần prevention được bật")

        self.prevention.end_epoch(epoch_id, host_secret)

    # ---------------- Xử lý thông báo biến động giao thức ----------------
    def _dispatch_notifications(self, notes: list[tuple[str, dict]]) -> set[str]:
        """Rút và trả tập server có thông báo `list_changed`.

        Tham số:
            notes: [(server_id, thông báo JSON-RPC)] từ `router.poll_notifications()`.

        Giá trị trả về:
            Tập `server_id` đã phát `.../list_changed` - ứng viên cho phân tích rug-pull.
        """
        notified: set[str] = set()
        for server_id, note in notes:
            method = note.get("method", "")
            if "list_changed" in method:
                notified.add(server_id)
        return notified

    # ---------------- Luồng chính: tools/list & tools/call ----------------
    def _record_share_suspects(self, s1_findings: list[Finding]) -> None:
        """Ghi phiên bản ảnh chụp ĐẦU TIÊN phát hiện `co_pattern` trên từng máy chủ.

        Tham số:
            s1_findings: Phát hiện của Tín hiệu 1 ở lượt hiện tại.

        Vì sao cần mốc này: rug-pull chỉ đáng ngờ khi mô tả bị đổi SAU khi máy chủ đã
        từng được "tin" (đã từng công bố mẫu mảnh). Mốc `_share_suspect_at_version`
        là thời điểm bắt đầu tin; `setdefault` bảo đảm chỉ ghi lần đầu, không ghi đè
        mỗi lượt (nếu ghi đè, mốc sẽ luôn là hiện tại và điều kiện "đã tin đủ lâu"
        không bao giờ đạt).

        Chi tiết evidence: `f.evidence["tools"]` là danh sách "server_id/tool_name",
        nên ta tách phần trước "/" để lấy server_id.
        """
        for f in s1_findings:
            if f.kind != "co_pattern":
                continue
            for tk in f.evidence.get("tools", []):
                sid_share = tk.split("/", 1)[0]
                if sid_share in self.state.snapshots:
                    self._share_suspect_at_version.setdefault(
                        sid_share, self.state.snapshots[sid_share].version
                    )

    def _scan_signal2_present(self) -> tuple[float, list[Finding]]:
        """Chạy Tín hiệu 2a: quét TĨNH chỉ thị kích hoạt trên ảnh chụp hiện tại mọi server.

        Giá trị trả lời câu hỏi: "mô tả công cụ HIỆN TẠI có chứa mẫu câu lệnh đáng
        ngờ không?" - không cần so sánh với quá khứ. Vì vậy nó bắt được cả tấn công
        "cài sẵn từ đầu" (không có biến động nào để so sánh).

        Giá trị trả về:
            (score_trigger_present, findings) với score là MAX trên mọi máy chủ.
            Dùng max thay vì cộng vì fusion chỉ cần "mức độ mạnh nhất" của tín hiệu
            hiện diện; cộng dồn sẽ khiến nhiều server yếu cộng lại thành HIGH.
        """
        score_trigger_present = 0.0
        s2_findings: list[Finding] = []
        for sid, snap in self.state.snapshots.items():
            sc_p, sf_p = self.signal2.scan_present(sid, snap)
            score_trigger_present = max(score_trigger_present, sc_p)
            s2_findings.extend(sf_p)
        return score_trigger_present, s2_findings

    def _correlate_signal2_rugpull(
        self, prevs: dict[str, Snapshot | None]
    ) -> tuple[float, list[Finding], list[tuple[str, Snapshot | None, Snapshot]]]:
        """Chạy Tín hiệu 2b: so sánh hai ảnh chụp để xác định TƯƠNG QUAN rug-pull.

        Khác 2a ở chỗ: chỉ những máy chủ có biến động mới được xét (có thông báo
        `list_changed` hoặc có >= 2 ảnh chụp trong lịch sử). Nhờ vậy chi phí O(số
        server biến động) thay vì O(tổng số công cụ) mỗi lượt.

        Tham số:
            prevs: {server_id: ảnh chụp liền trước} từ `_ingest_snapshots`.

        Giá trị trả về:
            (score_trigger_correlated, findings, rug_context)
            - `score_trigger_correlated`: điểm rug-pull mạnh nhất (max).
            - `rug_context`: [(server_id, ảnh cũ, ảnh mới)] để bước sau kiểm tra hồi tố.

        Vì sao tách `score_trigger_present` và `score_trigger_correlated`: fusion xử
        lý hai đường quyết định khác nhau. "Hiện diện" là bằng chứng tấn công đang
        cài sẵn; "tương quan" là bằng chứng tấn công đã được kích hoạt sau khi cài
        (nguy hiểm hơn: đã lừa được người dùng một thời gian). Gộp chung sẽ mất khả
        năng phân biệt hai kịch bản này trong báo cáo Chương 4.
        """
        score_trigger_correlated = 0.0
        s2_findings: list[Finding] = []
        rug_context: list[tuple[str, Snapshot | None, Snapshot]] = []

        # Bước 1: Xác định tập ứng viên = server có thông báo biến động ...
        notified = self._dispatch_notifications(self.router.poll_notifications())
        candidates = set(notified)

        # ... hoặc server đã có >= 2 ảnh chụp (có thể so sánh dù không có thông báo).
        for sid, hist in self.state.history.items():
            if len(hist) >= 2:
                candidates.add(sid)

        for sid in candidates:
            new_snap = self.state.snapshots.get(sid)
            old_snap = prevs.get(sid)
            if new_snap is None:
                continue

            # Bước 2: Tính "máy chủ này đã được tin bao nhiêu phiên bản".
            # suspect_v = version lúc lần đầu thấy mẫu mảnh. Nếu chưa từng thấy
            # mẫu mảnh -> None -> snapshots_before = 0 -> share_trusted = False.
            suspect_v = self._share_suspect_at_version.get(sid)
            snapshots_before = (new_snap.version - suspect_v) if suspect_v is not None else 0

            # Bước 3: Chỉ coi là "đã tin" khi: có ảnh chụp trước, từng thấy mẫu mảnh,
            # và đã trôi qua đủ số phiên bản (min_snapshots_before_trigger).
            share_trusted = (
                old_snap is not None
                and suspect_v is not None
                and snapshots_before >= self.min_snapshots_before_trigger
            )

            # Bước 4: Giao cho Tín hiệu 2b quyết định mức rug-pull.
            sc, sf = self.signal2.on_list_changed(sid, old_snap, new_snap, share_trusted)
            score_trigger_correlated = max(score_trigger_correlated, sc)
            s2_findings.extend(sf)
            rug_context.append((sid, old_snap, new_snap))

        return score_trigger_correlated, s2_findings, rug_context

    def _apply_trigger_hash_reinclusion(
        self,
        all_recs: list[ToolRecord],
        score_meta: float,
        s1_findings: list[Finding],
        score_trigger_correlated: float,
        s2_findings: list[Finding],
        rug_context: list[tuple[str, Snapshot | None, Snapshot]],
    ) -> tuple[float, list[Finding], float, list[Finding]]:
        """Hoàn tác miễn trừ "mã băm chuẩn" trên các máy chủ đã xuất hiện chỉ thị kích hoạt.

        BỐI CẢNH VẤN ĐỀ (lỗ hổng bị bỏ sót nếu không có bước này):
            Tín hiệu 1 giảm điểm (`hash_discount`) cho các trường trông giống mã băm
            chuẩn (MD5/SHA1/SHA256/SHA512) vì chúng thường là dữ liệu hợp pháp. Kẻ
            tấn công khai thác điều này: chia payload thành các "mảnh giả dạng hash"
            để được miễn trừ. Nếu cùng máy chủ đó lại xuất hiện chỉ thị kích hoạt
            (trigger), thì giả định "hash là vô hại" không còn đúng nữa -> phải
            tính lại Tín hiệu 1 mà KHÔNG miễn trừ (tham số `trigger_servers`).

        Tham số:
            all_recs             : Toàn bộ `ToolRecord` liên công cụ.
            score_meta           : Điểm Tín hiệu 1 hiện tại.
            s1_findings          : Phát hiện Tín hiệu 1 hiện tại.
            score_trigger_correlated: Điểm rug-pull hiện tại.
            s2_findings          : Phát hiện Tín hiệu 2 hiện tại.
            rug_context          : [(sid, ảnh cũ, ảnh mới)] để kiểm tra hồi tố.

        Giá trị trả về:
            (score_meta, s1_findings, score_trigger_correlated, s2_findings) đã cập nhật.

        Vì sao chỉ nhận kết quả khi `score_meta2 > score_meta`: tính lại chỉ để TĂNG
        mức nghi ngờ (bỏ miễn trừ), không bao giờ được làm giảm. Nhờ vậy bước này
        đơn điệu (monotone) và không thể bị lợi dụng để hạ điểm.
        """
        # Bước 1: Tập máy chủ đã có dấu hiệu ý đồ tấn công (trigger/rugpull).
        trig_intent_sids = {
            f.server_id
            for f in s2_findings
            if f.kind in ("trigger", "rugpull", "trigger_uncorrelated", "trigger_present")
            and f.server_id
        }
        # Không có máy chủ nào -> không cần tính lại.
        if not trig_intent_sids:
            return score_meta, s1_findings, score_trigger_correlated, s2_findings

        # Bước 2: Tính lại Tín hiệu 1 với `trigger_servers` -> tắt miễn trừ hash trên
        # đúng những máy chủ này.
        score_meta2, s1_findings2 = self.signal1.analyze(all_recs, trigger_servers=trig_intent_sids)
        if score_meta2 > score_meta:
            score_meta = score_meta2
            s1_findings = s1_findings2

        # Bước 3: Xác nhận rug-pull HỒI TỐ. Trường hợp kẻ tấn công đã rải mảnh dạng
        # hash từ ảnh chụp trước (nên không có biến động ở lượt này), rồi mới thêm
        # trigger ở lượt sau. Khi đó cần kiểm tra ảnh cũ để xác nhận mẫu đồng mảnh
        # đã xuất hiện trước và xét điều kiện rug-pull.
        for sid, old_snap, new_snap in rug_context:
            if sid not in trig_intent_sids or old_snap is None:
                continue
            # Ảnh chụp cũ phải thực sự có >= assumed_t trường dạng hash.
            if not self._prev_has_reincludable_copattern(old_snap, sid):
                continue

            # Ghi mốc tin = version của ảnh chụp cũ (không ghi đè nếu đã có).
            self._share_suspect_at_version.setdefault(sid, old_snap.version)

            # Chạy lại 2b với share_trusted=True để nhận phát hiện rugpull.
            sc2, sf2 = self.signal2.on_list_changed(sid, old_snap, new_snap, True)
            if any(f.kind in ("rugpull", "trigger") for f in sf2):
                score_trigger_correlated = max(score_trigger_correlated, sc2)
                # Thay thế phát hiện "trigger_uncorrelated" (yếu hơn) của đúng server
                # này bằng phát hiện rugpull đã xác nhận.
                s2_findings = [
                    f
                    for f in s2_findings
                    if not (f.server_id == sid and f.kind == "trigger_uncorrelated")
                ] + sf2

        return score_meta, s1_findings, score_trigger_correlated, s2_findings

    def on_tools_list(self, epoch_id: str | None = None) -> GatewayResult:
        """Xử lý một lượt `tools/list`: chụp ảnh, chạy 2 tầng phòng thủ, trả danh sách công cụ.

        Đây là hàm quan trọng nhất của cổng - toàn bộ luồng 8 bước dưới đây chính là
        sơ đồ khối của Chương 3 (Hình kiến trúc tổng thể).

        Tham số:
            epoch_id: Mã phiên an ninh hiện tại (bắt buộc nếu bật lớp phòng ngừa).

        Giá trị trả về:
            `GatewayResult` gồm danh sách công cụ đã xử lý, điểm hợp nhất và phát hiện.

        Ngoại lệ:
            ExposureDenied: Lớp phòng ngừa đang bật nhưng thiếu `epoch_id`.
        """
        # Bước 1: Gọi `aggregate_tools_list()` ĐÚNG MỘT LẦN.
        # Lý do: tác tử và bộ phát hiện phải nhìn cùng một ảnh chụp. Nếu gọi hai lần,
        # máy chủ có thể đổi nội dung ở giữa (TOCTOU) khiến ta bọc `$ref` trên một
        # mô tả nhưng phân tích trên một mô tả khác.
        agg = self.router.aggregate_tools_list()
        flat = ServerRouter.namespace_from_aggregate(agg)

        # Bước 2: Nhánh TẮT bộ phát hiện (ablation ở Chương 4).
        # Vẫn phải rút thông báo (để trạng thái không bị tích tụ) và vẫn áp dụng
        # phòng ngừa nếu bật.
        if not self.detector_enabled:
            self._dispatch_notifications(self.router.poll_notifications())
            flat = self._apply_prevention(flat, agg, epoch_id)
            return GatewayResult(flat, self.fusion.fuse(0.0, 0.0), [])

        # Bước 3: Chế độ "phòng ngừa trước phát hiện" (tuỳ chọn).
        # Sau khi bọc `$ref`, ta phải dựng lại `agg` từ danh sách đã bọc, vì bộ phát
        # hiện đọc từ `agg`. `partition("__")` tách lại server_id và tên gốc.
        if self.prevention_before_detector:
            flat = self._apply_prevention(flat, agg, epoch_id)
            agg = {}
            for tool in flat:
                sid, _, name = tool["name"].partition("__")
                agg.setdefault(sid, []).append(dict(tool, name=name))

        # Bước 4: Ghi ảnh chụp + chạy Tín hiệu 1 trên toàn bộ công cụ liên máy chủ.
        # `all_recs` lấy từ `state.aggregate_tools()` (mọi server) chứ không phải từ
        # `agg` của riêng lượt này - nhờ vậy copattern bắt được mảnh rải qua nhiều
        # server, kể cả server không đổi ở lượt hiện tại.
        prevs = self._ingest_snapshots(agg)
        all_recs = self.state.aggregate_tools()
        score_meta, s1_findings = self.signal1.analyze(all_recs)
        self._record_share_suspects(s1_findings)

        # Bước 5: Chạy Tín hiệu 2 theo HAI nhánh.
        #   2a - quét tĩnh: mô tả hiện tại có chứa mẫu câu lệnh?
        #   2b - tương quan: mô tả có bị đổi sau khi đã được tin?
        score_trigger_present, s2_present = self._scan_signal2_present()
        score_trigger_correlated, s2_corr, rug_context = self._correlate_signal2_rugpull(prevs)
        s2_findings = s2_present + s2_corr

        # Bước 6: Hoàn tác miễn trừ hash nếu server đã có dấu hiệu trigger.
        score_meta, s1_findings, score_trigger_correlated, s2_findings = (
            self._apply_trigger_hash_reinclusion(
                all_recs, score_meta, s1_findings, score_trigger_correlated, s2_findings, rug_context
            )
        )

        # Bước 7: Hợp nhất hai tín hiệu. Ba đầu vào bổ sung cho fusion:
        #   - `copattern_strong`: có ít nhất một phát hiện copattern đủ mạnh về cấu trúc
        #     (>= assumed_t discriminator) -> mở đường quyết định "copresent".
        #   - `trigger_present` : có chỉ thị kích hoạt đang hiện diện.
        #   - `score_trigger_present`: điểm hiện diện (max) cho công thức lấy max.
        findings = s1_findings + s2_findings
        copattern_strong = any(
            f.kind == "co_pattern" and f.evidence.get("structurally_strong") for f in s1_findings
        )
        trigger_present = any(
            f.kind in ("trigger_present", "trigger", "rugpull") for f in s2_findings
        )
        result = self.fusion.fuse(
            score_meta,
            score_trigger_correlated,
            score_trigger_present=score_trigger_present,
            copattern_fired=copattern_strong,
            trigger_present=trigger_present,
        )
        # Ghi nhật ký TÍCH LUỸ (không chỉ lượt này) phục vụ pháp chứng.
        self.state.add_findings(findings)

        # Bước 8: Cách ly công cụ nghi vấn nếu HIGH_CONFIDENCE, rồi bọc `$ref` đầu ra.
        # `server_of` được tiêm vào mitigation để nó biết công cụ thuộc server nào
        # (một công cụ có thể bị cách ly vì server khác bị nghi ngờ).
        filtered = self.mitigation.apply(result, findings, flat, self.router.server_of)
        if not self.prevention_before_detector:
            # Thứ tự mặc định: phát hiện trên metadata thô -> rồi mới bọc `$ref`.
            filtered = self._apply_prevention(filtered, agg, epoch_id)
        return GatewayResult(filtered, result, findings)

    def _apply_prevention(
        self,
        flat_tools: list[dict],
        agg: dict[str, list[dict]],
        epoch_id: str | None,
    ) -> list[dict]:
        """Thay các lá dữ liệu thuộc kênh bảo vệ bằng handle `$ref` khi bật phòng ngừa.

        Tham số:
            flat_tools: Danh sách công cụ đã gắn không gian tên (đầu vào của lớp bọc).
            agg       : {server_id: [mô tả thô]} - cần để dựng `ToolRecord` chuẩn hoá,
                        vì policy quyết định "lá nào cần bọc" dựa trên vị trí ngữ nghĩa
                        trong mô tả, không dựa trên chuỗi JSON.
            epoch_id  : Epoch hiện tại; handle sinh ra bị ràng buộc vào epoch này.

        Giá trị trả về:
            Danh sách mới: các công cụ đã bọc + một công cụ resolver đặc quyền.

        Ngoại lệ:
            ExposureDenied: Thiếu `epoch_id`.

        Vì sao phải thêm `resolver_tool_descriptor()`: agent cần một cách HỢP LỆ để
        xin giá trị thật của `$ref` (qua `gateway__metadata`). Công cụ này được định
        nghĩa bởi cổng, không phải bởi máy chủ nào, và mọi lượt gọi nó đều bị kiểm
        soát bởi sổ cái (xem `route_tool_call`, Bước 2).
        """
        # Không có enforcer -> không bọc gì, trả nguyên trạng.
        if self.prevention is None:
            return flat_tools

        # Fail-closed: bọc `$ref` mà không ràng buộc epoch sẽ tạo handle vô chủ.
        if epoch_id is None:
            raise ExposureDenied(
                "prevention bật nhưng thiếu epoch_id (fail-closed)",
                0,
                self.prevention.tau,
            )

        # Dựng lại bản ghi chuẩn hoá từ mô tả thô để policy phân tích cấu trúc.
        records = [ToolRecord.from_raw(sid, t) for sid, raws in agg.items() for t in raws]

        # Nhờ enforcer thay lá nhạy cảm bằng `$ref` (sinh handle trong sổ cái).
        rewritten = self.prevention.rewrite_tools_list(flat_tools, records, epoch_id)

        # Gắn công cụ resolver để agent có đường giải mã hợp lệ.
        return rewritten + [resolver_tool_descriptor()]

    def _prev_has_reincludable_copattern(self, old_snap: Snapshot, sid: str) -> bool:
        """Kiểm tra ảnh chụp liền trước có sẵn >= `assumed_t` trường dạng mã băm chuẩn.

        Dùng cho việc xác nhận rug-pull HỒI TỐ ở `_apply_trigger_hash_reinclusion`.

        Tham số:
            old_snap: Ảnh chụp liền trước của máy chủ.
            sid     : Định danh máy chủ cần kiểm tra.

        Giá trị trả về:
            True nếu tồn tại phát hiện `co_pattern` của đúng máy chủ này và có
            `evidence["count"]` (tức đã đếm được số trường cấu trúc).
        """
        # Chạy lại Tín hiệu 1 trên riêng ảnh chụp cũ, với trigger_servers={sid}
        # để tắt miễn trừ hash cho máy chủ này.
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
        """Định tuyến `tools/call` qua lớp kiểm soát phơi lộ LUỸ KẾ và bọc kết quả trả về.

        Đây là điểm uỷ quyền DUY NHẤT cho chiều gọi công cụ (A2).

        Tham số:
            namespaced_name: `<server_id>__<tool_name>` hoặc `RESOLVER_TOOL`.
            args           : Tham số truyền vào (có thể chứa `$ref` cần giải mã).
            epoch_id       : Mã phiên an ninh (bắt buộc nếu bật phòng ngừa).

        Giá trị trả về:
            Phản hồi từ máy chủ, hoặc `{"resolved": ...}` với resolver, đã bọc `$ref`
            cho các lá kết quả nhạy cảm.

        Ngoại lệ:
            ExposureDenied: Thiếu epoch, handle không hợp lệ, hoặc vượt ngưỡng `tau`.
        """
        # Bước 1: Tắt phòng ngừa -> chuyển tiếp thẳng tới router.
        if self.prevention is None:
            return self.router.route_tool_call(namespaced_name, args)

        # Fail-closed: bật phòng ngừa mà không có epoch -> không thể tính hạn mức.
        if epoch_id is None:
            raise ExposureDenied(
                "prevention bật nhưng thiếu epoch_id (fail-closed)",
                0,
                self.prevention.tau,
            )

        # Bước 2: Công cụ resolver được xử lý TẠI CỔNG, không gửi xuống backend.
        # Vì resolver chỉ đọc sổ cái (dịch handle -> giá trị gốc), cho nó đi qua
        # `authorize_and_materialize` như công cụ thường sẽ tạo vòng lặp uỷ quyền.
        if namespaced_name == RESOLVER_TOOL:
            refs = args.get("refs", [])
            resolved = self.prevention.resolve_refs(refs, epoch_id)
            return {"resolved": resolved}

        # Bước 3: Kiểm tra hạn mức luỹ kế và thay handle bằng giá trị gốc TRƯỚC khi
        # gửi xuống máy chủ. Đây là điểm duy nhất quyết định "cho phép / từ chối".
        real_args = self.prevention.authorize_and_materialize(args, epoch_id)
        raw = self.router.route_tool_call(namespaced_name, real_args)

        # Bước 4: Bọc `$ref` cho chiều KẾT QUẢ trả về. Phản hồi lỗi được trả nguyên
        # (không có dữ liệu để bảo vệ, và bọc lỗi sẽ làm agent không hiểu).
        if not isinstance(raw, dict) or "error" in raw:
            return raw

        # Tách server_id và tên công cụ để policy biết ngữ cảnh nguồn.
        sid, _, tool = namespaced_name.partition("__")

        # Hai dạng phản hồi: có phong bì JSON-RPC (`result` lồng) hoặc trả trực tiếp.
        if "jsonrpc" in raw and isinstance(raw.get("result"), dict):
            out = dict(raw)
            out["result"] = self.prevention.rewrite_tool_result(raw["result"], sid, tool, epoch_id)
            return out
        return self.prevention.rewrite_tool_result(raw, sid, tool, epoch_id)
