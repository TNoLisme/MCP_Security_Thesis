"""Cổng bảo mật trung tâm (`DetectorGateway`) điều phối hai lớp phòng thủ.

THUỘC: Chương 3, thành phần 1 (router chuẩn hoá & lịch sử ảnh chụp) là điểm nối
của bốn phần: `ServerRouter`, `DetectorState`, hai tín hiệu + `FusionEngine`,
`PreventionEnforcer`.
ĐẦU VÀO: `tools/list` (kèm `epoch_id` khi bật phòng ngừa), `tools/call`
         (tên đã gắn không gian tên + đối số + `epoch_id`), và các kênh
         `resources/*`, `prompts/*`.
ĐẦU RA: `GatewayResult(flat_tools, fusion, findings)`; phong bì JSON-RPC với
         lá nhạy cảm đã thay bằng `$ref`; `ExposureDenied` khi vi phạm (fail-closed).

Cổng chỉ là nơi duy nhất agent thấy danh sách công cụ khi giả định A1 được giữ
(agent không gọi thẳng máy chủ). Với ablation, có thể tắt bộ phát hiện nhưng vẫn
giữ lớp phòng ngừa.
"""

from __future__ import annotations

import copy
import json
import os
from dataclasses import dataclass
from typing import Callable

from ..detector.context_content import ContextContentAnalyzer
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
from .prompt_policy import (
    PromptApprovalRegistry,
    PromptDenied,
    PromptIdentity,
    build_identity,
    descriptor_fingerprint,
)
from .router import ServerRouter
from .state import DetectorState, Finding, Snapshot, ToolRecord

# Số ảnh chụp TỐI THIỂU mà mảnh nghi vấn (`co_pattern`) phải tồn tại TRƯỚC khi chỉ
# thị kích hoạt xuất hiện, để được coi là "đã được tin" (rugged-pull có chủ đích).
#   = 1  : chỉ cần một ảnh chụp trước đó có mẫu mảnh là đủ để kết luận rug-pull.
#   = 0  : tắt điều kiện "phải tồn tại trước" -> mọi biến động kèm trigger đều tính.
# Tăng giá trị này làm bộ phát hiện bảo thủ hơn (giảm dương tính giả, tăng âm tính giả).
DEFAULT_MIN_SNAPSHOTS_BEFORE_TRIGGER = 1


class ResourceOriginAmbiguous(Exception):
    """Ném khi cùng một URI tài nguyên xuất hiện ở NHIỀU máy chủ nên không thể định tuyến an toàn.

    Vì sao phải ném thay vì chọn đại một máy chủ: nếu hai máy chủ cùng công bố
    `file:///etc/passwd` (hoặc cùng một URI proxy), việc chọn sai nguồn sẽ trả dữ
    liệu của máy chủ khác - vi phạm tính toàn vẹn nguồn gốc. Fail-closed an toàn hơn.
    """


class ResourceNotSerializable(Exception):
    """Ném khi phản hồi tài nguyên không tuần tự hoá được thành JSON (từ chối an toàn).

    Vì sao cần: sổ cái phơi lộ tính `root_id` bằng cách băm nội dung đã tuần tự hoá.
    Nếu nội dung chứa bytes thô hoặc tham chiếu vòng, không thể băm ổn định -> không
    thể kiểm soát hạn mức -> phải từ chối thay vì cho qua mù.
    """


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
        router          : `ServerRouter` - nguồn dữ liệu công cụ/tài nguyên/prompt.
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
        context_analyzer: ContextContentAnalyzer | None = None,
        context_event_sink: Callable[[dict], None] | None = None,
        prompt_approval_path: str | None = None,
        prompt_approval_ttl_seconds: float = 86_400,
        trusted_host_identity: str = "local-trusted-host",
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
            context_analyzer          : Bộ phân tích nội dung kênh resource/prompt.
            context_event_sink        : Callback nhận phát hiện ngữ cảnh (ghi artifact).
            prompt_approval_path      : Đường dẫn SQLite lưu phê duyệt prompt; None ->
                                        đọc biến môi trường SHARELOCK_PROMPT_APPROVAL_DB.
            prompt_approval_ttl_seconds: Hạn hiệu lực của một phê duyệt prompt (mặc định
                                        86 400 giây = 24 giờ). Hết hạn -> phải duyệt lại.
            trusted_host_identity     : Nhãn định danh của ứng dụng chủ tin cậy, dùng để
                                        tách phê duyệt của từng host.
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

        # Phân tích nội dung kênh resource/prompt (kênh mở rộng, thuộc A5).
        self.context_analyzer = context_analyzer or ContextContentAnalyzer()
        self.context_event_sink = context_event_sink
        self.trusted_host_identity = trusted_host_identity

        # Import cục bộ: tránh phụ thuộc vòng gateway <-> prompt_approval_store.
        from .prompt_approval_store import SQLitePromptApprovalStore

        # Đường dẫn DB phê duyệt: ưu tiên tham số, sau đó biến môi trường.
        approval_path = prompt_approval_path or os.getenv("SHARELOCK_PROMPT_APPROVAL_DB")
        # Không cấu hình đường dẫn -> không có store bền vững, phê duyệt chỉ nằm
        # trong bộ nhớ (phù hợp demo/test).
        approval_store = (
            SQLitePromptApprovalStore(approval_path, prompt_approval_ttl_seconds)
            if approval_path
            else None
        )
        self._prompt_approvals = PromptApprovalRegistry(
            store=approval_store,
            host_identity=trusted_host_identity,
            ttl_seconds=prompt_approval_ttl_seconds,
        )

        # `_resource_routes`: proxy_uri -> (server_id, uri_gốc, epoch_id).
        # Cần cả epoch_id để từ chối proxy của epoch cũ (chống dùng lại handle).
        self._resource_routes: dict[str, tuple[str, str, str]] = {}
        # `_resource_origins`: uri -> (server_id, uri). Chỉ dùng khi TẮT phòng ngừa.
        self._resource_origins: dict[str, tuple[str, str]] = {}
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
        """Đóng chu kỳ an ninh `epoch_id`: thu hồi mọi handle và tuyến tài nguyên.

        Vì sao phải thu hồi cả `_resource_routes`: proxy URI của epoch đã đóng không
        được phép dùng lại. Nếu để sót, agent có thể đọc tài nguyên của epoch cũ
        sau khi sổ cái đã reset -> vượt hạn mức.
        """
        if self.prevention is None:
            raise RuntimeError("end_epoch cần prevention được bật")

        # Bước 1: Đóng epoch trong enforcer (xoá ledger, vô hiệu handle).
        self.prevention.end_epoch(epoch_id, host_secret)

        # Bước 2: Dọn các tuyến tài nguyên thuộc epoch này (route[2] là epoch_id).
        self._resource_routes = {
            proxy: route
            for proxy, route in self._resource_routes.items()
            if route[2] != epoch_id
        }

    # ---------------- Xử lý thông báo biến động giao thức ----------------
    def _dispatch_notifications(self, notes: list[tuple[str, dict]]) -> set[str]:
        """Rút và áp dụng thu hồi trạng thái cho mọi thông báo; trả tập server có `list_changed`.

        Tham số:
            notes: [(server_id, thông báo JSON-RPC)] từ `router.poll_notifications()`.

        Giá trị trả về:
            Tập `server_id` đã phát `.../list_changed` - ứng viên cho phân tích rug-pull.

        Ba loại thông báo được xử lý (theo đặc tả MCP):
            - `notifications/tools/list_changed`     : đánh dấu ứng viên rug-pull.
            - `notifications/resources/list_changed` : huỷ tuyến tài nguyên của server.
            - `notifications/prompts/list_changed`   : thu hồi phê duyệt prompt.
        """
        notified: set[str] = set()
        for server_id, note in notes:
            method = note.get("method", "")

            # Bước 1: Biến động danh sách công cụ -> ứng viên cho Tín hiệu 2b.
            if "list_changed" in method:
                notified.add(server_id)

            # Bước 2: Biến động tài nguyên -> phải huỷ tuyến proxy cũ ngay, vì URI
            # có thể đã trỏ sang nội dung khác (chống confused deputy).
            if "resources/list_changed" in method:
                self._invalidate_resource_routes(server_id)

            # Bước 3: Biến động prompt -> thu hồi phê duyệt, buộc host duyệt lại.
            if "prompts/list_changed" in method:
                self._prompt_approvals.revoke_server(server_id)
        return notified

    def _invalidate_resource_routes(self, server_id: str) -> None:
        """Xoá mọi tuyến proxy tài nguyên thuộc `server_id` (cả bảng route và origin).

        Tham số:
            server_id: Máy chủ vừa công bố biến động danh sách tài nguyên.
        """
        # Dọn bảng route đang hoạt động (route[0] = server_id).
        self._resource_routes = {
            proxy: route
            for proxy, route in self._resource_routes.items()
            if route[0] != server_id
        }
        # Dọn bảng origin dùng ở chế độ chỉ-phát-hiện (origin[0] = server_id).
        self._resource_origins = {
            uri: origin
            for uri, origin in self._resource_origins.items()
            if origin[0] != server_id
        }
        # Yêu cầu enforcer vô hiệu hoá proxy tương ứng trong sổ cái.
        if self.prevention is not None:
            self.prevention.invalidate_resource_proxies(server_id)

    # ---------------- Kênh mở rộng: Resource ----------------
    def _detector_only_resource_origins(
        self, aggregated: dict[str, list[dict]]
    ) -> dict[str, tuple[str, str]]:
        """Ánh xạ URI tài nguyên -> máy chủ nguồn khi TẮT phòng ngừa.

        Tham số:
            aggregated: {server_id: [mô tả tài nguyên]}.

        Giá trị trả về:
            {uri: (server_id, uri)}.

        Ngoại lệ:
            ResourceOriginAmbiguous: Nếu một URI xuất hiện ở nhiều máy chủ.

        Vì sao vẫn kiểm tra trùng URI dù đã tắt phòng ngừa: định tuyến sai nguồn là
        lỗi toàn vẹn dữ liệu, không liên quan tới việc có bật hạn mức hay không.
        """
        # Bước 1: Gom tập máy chủ công bố từng URI.
        seen: dict[str, set[str]] = {}
        for server_id, items in aggregated.items():
            for resource in items:
                uri = resource.get("uri")
                # Chỉ xét URI là chuỗi khác rỗng (bỏ qua mô tả hỏng).
                if isinstance(uri, str) and uri:
                    seen.setdefault(uri, set()).add(server_id)

        # Bước 2: Lọc ra các URI do từ 2 máy chủ trở lên cùng công bố.
        ambiguous = {uri: sorted(sids) for uri, sids in seen.items() if len(sids) > 1}
        if ambiguous:
            raise ResourceOriginAmbiguous(
                f"URI trùng giữa nhiều server, không định tuyến an toàn được: {ambiguous}"
            )

        # Bước 3: Ánh xạ 1-1 (mỗi URI còn đúng một nguồn).
        return {uri: (next(iter(sids)), uri) for uri, sids in seen.items()}

    def on_resources_list(self, epoch_id: str | None = None) -> dict:
        """Liệt kê tài nguyên từ các máy chủ; ẩn URI gốc bằng proxy URI khi bật phòng ngừa.

        Vì sao phải ẩn URI gốc: URI thật (ví dụ `file:///home/user/secret.txt`) là
        thông tin nhạy cảm và cũng là "khoá" để đọc dữ liệu. Nếu agent thấy URI gốc,
        nó có thể gọi thẳng máy chủ mà bỏ qua sổ cái. Proxy URI buộc mọi lượt đọc
        phải đi qua `read_resource` của cổng.

        Tham số:
            epoch_id: Bắt buộc khi bật phòng ngừa (fail-closed nếu thiếu).

        Giá trị trả về:
            {"resources": [...]} - danh sách đã ẩn URI gốc.

        Ngoại lệ:
            ExposureDenied: Thiếu `epoch_id` khi prevention bật.
        """
        # Bước 1: Lấy danh sách tài nguyên và xử lý thông báo biến động trước.
        aggregated = self.router.aggregate_resources_list()
        self._dispatch_notifications(self.router.poll_notifications())

        # Bước 2 (nhánh tắt phòng ngừa): trả nguyên danh sách, chỉ kiểm tra trùng URI.
        if self.prevention is None:
            self._resource_origins = self._detector_only_resource_origins(aggregated)
            return {"resources": [r for items in aggregated.values() for r in items]}

        # Bước 3 (nhánh bật phòng ngừa): bắt buộc có epoch_id - fail-closed.
        if epoch_id is None:
            raise ExposureDenied("prevention bật nhưng thiếu epoch_id (fail-closed)", 0, self.prevention.tau)

        # Bước 4: Nhờ enforcer sinh proxy URI + bảng tuyến cho epoch này.
        public, routes = self.prevention.rewrite_resource_list(aggregated, epoch_id)

        # Bước 5: Dọn tuyến cũ của cùng epoch rồi ghi tuyến mới.
        self._resource_routes = {
            proxy: route
            for proxy, route in self._resource_routes.items()
            if route[2] != epoch_id
        }
        self._resource_routes.update(routes)
        return {"resources": public}

    def _emit_context_finding(self, finding) -> None:
        """Gửi một phát hiện ngữ cảnh ra callback bên ngoài (nếu có), nuốt lỗi callback.

        Vì sao nuốt lỗi: ghi artifact là tiện ích quan sát, không được phép làm hỏng
        luồng bảo mật. Nếu sink ném lỗi mà ta để lọt, agent sẽ nhận lỗi 500 thay vì
        bị chặn đúng cách - tức là biến lỗi quan sát thành lỗi từ chối dịch vụ.
        """
        if self.context_event_sink is not None:
            try:
                self.context_event_sink(finding.to_dict())
            except Exception:
                return

    def _analyze_resource(self, server_id: str, result: dict) -> None:
        """Phân tích nội dung một phản hồi `resources/read` và phát phát hiện ngữ cảnh."""
        self._emit_context_finding(self.context_analyzer.analyze_resource(result, server_id))

    def _analyze_prompt(self, server_id: str, prompt_name: str, result: dict) -> None:
        """Phân tích nội dung một prompt đã kết xuất và phát phát hiện ngữ cảnh."""
        self._emit_context_finding(
            self.context_analyzer.analyze_prompt(result, server_id, prompt_name)
        )

    def _serialize_resource_result(self, result: dict) -> str:
        """Tuần tự hoá JSON để tính dấu vân tay nội dung; từ chối nếu dữ liệu không hợp lệ.

        Tham số:
            result: Phản hồi `resources/read` (dict).

        Giá trị trả về:
            Chuỗi JSON chuẩn hoá: `sort_keys=True` (thứ tự khoá cố định) và
            `separators=(",", ":")` (không khoảng trắng) để hai nội dung giống nhau
            luôn cho cùng một chuỗi -> cùng một `root_id`.

        Ngoại lệ:
            ResourceNotSerializable: Khi gặp bytes thô hoặc tham chiếu vòng.

        Vì sao phải chuẩn hoá: `root_id` được tính bằng SHA-256 trên chuỗi này
        (prevention/policy.py). Nếu chuỗi khác nhau chỉ vì thứ tự khoá, cùng một
        tài nguyên sẽ sinh nhiều root_id và sổ cái đếm sai hạn mức.
        """
        try:
            return json.dumps(result, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            raise ResourceNotSerializable(
                "resource response không serialize được thành JSON (ví dụ raw bytes hoặc "
                "tham chiếu vòng); MCP yêu cầu blob ở dạng chuỗi base64"
            ) from exc

    def read_resource(self, proxy_uri: str, epoch_id: str | None = None) -> dict:
        """Đọc tài nguyên theo proxy URI và kiểm soát hạn mức phơi lộ khi bật phòng ngừa.

        Tham số:
            proxy_uri: URI proxy do `on_resources_list` cấp (không phải URI gốc).
            epoch_id : Epoch hiện tại (bắt buộc khi bật phòng ngừa).

        Giá trị trả về:
            Phản hồi `resources/read` với `uri` trong `contents` đã đổi về proxy.

        Ngoại lệ:
            KeyError      : URI không tồn tại (chế độ tắt phòng ngừa).
            ExposureDenied: Thiếu epoch, proxy không tồn tại, hoặc proxy của epoch khác.
            ResourceNotSerializable: Phản hồi không phải JSON object.
        """
        # Bước 1: Rút thông báo biến động TRƯỚC khi tra tuyến, để URI vừa bị thu hồi
        # không còn dùng được trong cùng lượt gọi này.
        self._dispatch_notifications(self.router.poll_notifications())

        # ---- Nhánh tắt phòng ngừa: tra bảng origin trực tiếp ----
        if self.prevention is None:
            route = self._resource_origins.get(proxy_uri)
            if route is None:
                raise KeyError(f"resource URI không tồn tại: {proxy_uri}")
            server_id, raw_uri = route
            result = self.router.read_resource(server_id, raw_uri)
            self._analyze_resource(server_id, result)
            return result

        # ---- Nhánh bật phòng ngừa ----
        # Bước 2: Xác thực epoch trước khi tin bất kỳ proxy nào.
        if epoch_id is None:
            raise ExposureDenied("prevention bật nhưng thiếu epoch_id (fail-closed)", 0, self.prevention.tau)
        self.prevention._subject_of_or_deny(epoch_id)

        # Bước 3: Tra tuyến proxy. Không có -> proxy bịa hoặc đã bị thu hồi.
        route = self._resource_routes.get(proxy_uri)
        if route is None:
            raise ExposureDenied("resource URI forged/unknown — fail-closed", 0, self.prevention.tau)

        server_id, raw_uri, route_epoch = route

        # Bước 4: Proxy phải thuộc ĐÚNG epoch hiện tại. Ngăn dùng lại handle cũ để
        # lách hạn mức đã reset sau `end_epoch`.
        if route_epoch != epoch_id:
            raise ExposureDenied("resource proxy thuộc epoch khác — fail-closed", 0, self.prevention.tau)

        # Bước 5: Đọc dữ liệu thật từ máy chủ nguồn.
        result = self.router.read_resource(server_id, raw_uri)
        if not isinstance(result, dict):
            raise ResourceNotSerializable(
                "resource response phải là JSON object (MCP ReadResourceResult)"
            )

        # Bước 6: Nếu là phản hồi lỗi, vẫn phải tính vào sổ cái (một lượt đọc đã xảy ra)
        # nhưng KHÔNG phân tích nội dung (không có nội dung).
        if "error" in result:
            self.prevention.authorize_resource_release(
                server_id, raw_uri, self._serialize_resource_result(result), epoch_id
            )
            return result

        # Bước 7: Tuần tự hoá để tính root_id và xin phép giải ngân trên sổ cái.
        serialized = self._serialize_resource_result(result)
        self.prevention.authorize_resource_release(server_id, raw_uri, serialized, epoch_id)

        # Bước 8: Trả bản sao sâu (không lộ tham chiếu gốc) và đổi `uri` về proxy
        # để agent không học được URI thật.
        public_result = copy.deepcopy(result)
        self._analyze_resource(server_id, result)
        for content in public_result.get("contents", []):
            if isinstance(content, dict):
                content["uri"] = proxy_uri
        return public_result

    # ---------------- Kênh mở rộng: Prompt ----------------
    @staticmethod
    def _public_prompt_descriptor(prompt: dict) -> dict:
        """Tạo bản sao SÂU mô tả prompt công khai để đối chiếu dấu vân tay phê duyệt.

        Vì sao chỉ giữ `name` và `arguments`: descriptor dùng để băm dấu vân tay.
        Nếu đưa cả `description` vào, mọi thay đổi văn bản mô tả (kể cả vô hại) sẽ
        làm phê duyệt mất hiệu lực. Ta chỉ quan tâm hình dạng giao diện của prompt.

        Vì sao `deepcopy`: `arguments` là list lồng nhau; nếu giữ tham chiếu, việc
        sửa descriptor sau đó có thể làm hỏng đối tượng gốc của máy chủ.

        Tham số:
            prompt: Mô tả prompt thô từ máy chủ.

        Giá trị trả về:
            dict {"name": ..., "arguments": [...]}.
        """
        return {
            "name": prompt.get("name"),
            "arguments": copy.deepcopy(prompt.get("arguments", [])),
        }

    def _find_prompt_descriptor(self, server_id: str, prompt_name: str) -> dict | None:
        """Tìm descriptor công khai của một prompt theo (server_id, tên).

        Giá trị trả về:
            dict descriptor, hoặc None nếu không tìm thấy.
        """
        for prompt in self.router.aggregate_prompts_list().get(server_id, []):
            if prompt.get("name") == prompt_name:
                return self._public_prompt_descriptor(prompt)
        return None

    def _require_prompt_host_secret(self, host_secret: str | None) -> None:
        """Bắt buộc xác thực host tin cậy trước khi đọc/duyệt prompt.

        Vì sao prompt cần mức bảo vệ cao hơn: nội dung prompt là văn bản chỉ dẫn
        trực tiếp cho LLM, tức bề mặt prompt-injection mạnh nhất. Chỉ host tin cậy
        (không phải agent) mới được duyệt.

        Ngoại lệ:
            ExposureDenied: Không có prevention, host_secret sai, hoặc chưa cấu hình.
        """
        if self.prevention is None:
            raise ExposureDenied("prompt approval cần trusted host secret", 0, 0)

        # `check_host_secret` so sánh bằng hmac.compare_digest (chống timing attack).
        self.prevention.check_host_secret(host_secret)

        # Enforcer chưa cấu hình secret -> mọi phê duyệt đều không đáng tin.
        if self.prevention.host_secret is None:
            raise ExposureDenied("prompt approval cần host_secret được cấu hình", 0, self.prevention.tau)

    def preview_prompt(
        self,
        server_id: str,
        prompt_name: str,
        arguments: dict | None = None,
        host_secret: str | None = None,
    ) -> tuple[PromptIdentity, dict, dict]:
        """Xem trước prompt đã kết xuất để ứng dụng chủ tin cậy phê duyệt.

        Luồng hai bước (preview -> approve) tồn tại vì host cần thấy nội dung THẬT
        trước khi cam kết. Nếu gộp lại, host sẽ phải duyệt mù.

        Tham số:
            server_id  : Máy chủ chứa prompt.
            prompt_name: Tên prompt.
            arguments  : Tham số truyền vào (mặc định {}).
            host_secret: Bí mật host tin cậy.

        Giá trị trả về:
            (identity, result, descriptor) - `identity` là dấu vân tay để truyền lại
            cho `approve_prompt`; `result` là nội dung kết xuất; `descriptor` là mô tả.

        Ngoại lệ:
            KeyError      : Prompt không tồn tại.
            ExposureDenied: Xác thực host thất bại.
        """
        self._require_prompt_host_secret(host_secret)
        args = arguments or {}

        descriptor = self._find_prompt_descriptor(server_id, prompt_name)
        if descriptor is None:
            raise KeyError(f"prompt không tồn tại: {server_id}/{prompt_name}")

        # Kết xuất nội dung thật - đây là thứ host sẽ đọc và duyệt.
        result = self.router.get_prompt(server_id, prompt_name, args)

        # `build_identity` băm (server, name, args, descriptor, result) thành một
        # danh tính duy nhất. Chỉ cần một trong các thành phần đổi -> identity đổi.
        return build_identity(server_id, prompt_name, args, descriptor, result), result, descriptor

    def approve_prompt(
        self,
        server_id: str,
        prompt_name: str,
        arguments: dict,
        identity: PromptIdentity,
        host_secret: str | None = None,
    ) -> None:
        """Lưu phê duyệt của ứng dụng chủ tin cậy cho một danh tính prompt cụ thể.

        Tham số:
            server_id  : Máy chủ chứa prompt.
            prompt_name: Tên prompt.
            arguments  : Tham số đã dùng khi preview.
            identity   : Danh tính nhận từ `preview_prompt` (phải khớp từng byte).
            host_secret: Bí mật host tin cậy.

        Ngoại lệ:
            ExposureDenied: Xác thực host thất bại.
        """
        self._require_prompt_host_secret(host_secret)
        self._prompt_approvals.approve(
            server_id, prompt_name, arguments, identity, self.trusted_host_identity
        )

    def on_prompts_list(self, epoch_id: str | None = None) -> dict:
        """Chỉ công bố prompt có dấu vân tay descriptor KHỚP phê duyệt còn hiệu lực.

        Vì sao lọc ở đây thay vì chặn khi gọi: nếu agent thấy một prompt chưa được
        duyệt, nó sẽ thử gọi và lặp lại - tạo nhiễu log và lãng phí token. Ẩn ngay
        từ danh sách là cách "không cho thấy bề mặt tấn công" hiệu quả hơn.

        Tham số:
            epoch_id: Bắt buộc khi bật phòng ngừa.

        Giá trị trả về:
            {"prompts": [{"serverId", "name", "arguments"}]}.

        Ngoại lệ:
            ExposureDenied: Thiếu epoch_id khi prevention bật.
        """
        # Bước 1: Kiểm tra epoch (fail-closed) nếu có phòng ngừa.
        if self.prevention is not None:
            if epoch_id is None:
                raise ExposureDenied("prevention bật nhưng thiếu epoch_id (fail-closed)", 0, self.prevention.tau)
            self.prevention._subject_of_or_deny(epoch_id)

        # Bước 2: Xử lý thông báo (có thể vừa thu hồi phê duyệt của một server).
        self._dispatch_notifications(self.router.poll_notifications())

        prompts = []
        for server_id, items in self.router.aggregate_prompts_list().items():
            for prompt in items:
                descriptor = self._public_prompt_descriptor(prompt)
                name = descriptor.get("name")

                # Bỏ qua prompt không có tên hợp lệ (mô tả hỏng).
                if not isinstance(name, str) or not name:
                    continue

                # Bước 3: Phải có phê duyệt còn hiệu lực của host tin cậy.
                approved = self._prompt_approvals.approved_identity(
                    server_id, name, self.trusted_host_identity
                )
                if approved is None:
                    continue

                # Bước 4: Descriptor hiện tại phải khớp dấu vân tay đã duyệt.
                # Đây là chốt chống "đổi giao diện prompt sau khi đã được duyệt".
                if descriptor_fingerprint(server_id, name, descriptor) != approved.descriptor_fp:
                    continue

                prompts.append(
                    {"serverId": server_id, "name": name, "arguments": descriptor["arguments"]}
                )
        return {"prompts": prompts}

    def get_prompt(
        self,
        server_id: str,
        prompt_name: str,
        arguments: dict | None = None,
        epoch_id: str | None = None,
    ) -> dict:
        """Kết xuất prompt nếu nội dung VÀ descriptor khớp đúng phê duyệt còn hạn.

        Tham số:
            server_id  : Máy chủ chứa prompt.
            prompt_name: Tên prompt.
            arguments  : Tham số (mặc định {}).
            epoch_id   : Epoch hiện tại (bắt buộc khi bật phòng ngừa).

        Giá trị trả về:
            Nội dung prompt đã kết xuất.

        Ngoại lệ:
            KeyError      : Prompt không tồn tại.
            ExposureDenied: Thiếu epoch.
            PromptDenied  : Nội dung/descriptor không khớp phê duyệt.
        """
        # Bước 1: Kiểm tra epoch (fail-closed).
        if self.prevention is not None:
            if epoch_id is None:
                raise ExposureDenied("prevention bật nhưng thiếu epoch_id (fail-closed)", 0, self.prevention.tau)
            self.prevention._subject_of_or_deny(epoch_id)

        # Bước 2: Xử lý thông báo trước khi tin mô tả hiện tại.
        self._dispatch_notifications(self.router.poll_notifications())

        # Bước 3: Tra descriptor và kết xuất nội dung.
        args = arguments or {}
        descriptor = self._find_prompt_descriptor(server_id, prompt_name)
        if descriptor is None:
            raise KeyError(f"prompt không tồn tại: {server_id}/{prompt_name}")
        result = self.router.get_prompt(server_id, prompt_name, args)

        # Bước 4: Phân tích nội dung (phát hiện ngữ cảnh) - ghi nhận, không chặn.
        self._analyze_prompt(server_id, prompt_name, result)

        # Bước 5: Dựng danh tính thực tế và so với phê duyệt. Đây là chốt chặn cuối:
        # kể cả khi descriptor khớp, nội dung kết xuất cũng phải khớp identity đã duyệt
        # (chống đầu độc tham số làm đổi nội dung).
        identity = build_identity(server_id, prompt_name, args, descriptor, result)
        if not self._prompt_approvals.is_approved(
            server_id, prompt_name, args, identity, self.trusted_host_identity
        ):
            raise PromptDenied("rendered prompt chưa được trusted host duyệt")
        return result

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
