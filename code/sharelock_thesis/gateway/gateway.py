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


class ResourceOriginAmbiguous(Exception):
    """Cùng một Resource URI xuất hiện ở nhiều server — không thể định tuyến an toàn."""


class ResourceNotSerializable(Exception):
    """Backend trả giá trị không serialize được thành JSON — từ chối release (fail-closed)."""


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
        context_analyzer: ContextContentAnalyzer | None = None,
        context_event_sink: Callable[[dict], None] | None = None,
        prompt_approval_path: str | None = None,
        prompt_approval_ttl_seconds: float = 86_400,
        trusted_host_identity: str = "local-trusted-host",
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
        self.prevention = prevention
        self.context_analyzer = context_analyzer or ContextContentAnalyzer()
        self.context_event_sink = context_event_sink
        self.trusted_host_identity = trusted_host_identity
        from .prompt_approval_store import SQLitePromptApprovalStore
        approval_path = prompt_approval_path or os.getenv("SHARELOCK_PROMPT_APPROVAL_DB")
        approval_store = (SQLitePromptApprovalStore(approval_path, prompt_approval_ttl_seconds)
                          if approval_path else None)
        self._prompt_approvals = PromptApprovalRegistry(
            store=approval_store, host_identity=trusted_host_identity,
            ttl_seconds=prompt_approval_ttl_seconds,
        )
        self._resource_routes: dict[str, tuple[str, str, str]] = {}
        self._resource_origins: dict[str, tuple[str, str]] = {}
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
        self._resource_routes = {
            proxy: route for proxy, route in self._resource_routes.items()
            if route[2] != epoch_id
        }

    # ---------------- Notification dispatch (một nguồn sự thật) ----------------
    def _dispatch_notifications(self, notes: list[tuple[str, dict]]) -> set[str]:
        """Áp invalidation cho mọi primitive; trả set server vừa phát list_changed.

        MỌI điểm drain notification phải đi qua đây. Trước đây mỗi entry point tự lọc một
        phần rồi vứt phần còn lại, nên `prompts/list_changed` bị nuốt khi agent chỉ gọi
        `tools/list` — approval cũ sống tiếp và phục vụ schema đã đổi.
        """
        notified: set[str] = set()
        for server_id, note in notes:
            method = note.get("method", "")
            if "list_changed" in method:
                notified.add(server_id)
            if "resources/list_changed" in method:
                self._invalidate_resource_routes(server_id)
            if "prompts/list_changed" in method:
                self._prompt_approvals.revoke_server(server_id)
        return notified

    def _invalidate_resource_routes(self, server_id: str) -> None:
        self._resource_routes = {
            proxy: route for proxy, route in self._resource_routes.items()
            if route[0] != server_id
        }
        self._resource_origins = {
            uri: origin for uri, origin in self._resource_origins.items()
            if origin[0] != server_id
        }
        if self.prevention is not None:
            self.prevention.invalidate_resource_proxies(server_id)

    # ---------------- Resource channel ----------------
    def _detector_only_resource_origins(
        self, aggregated: dict[str, list[dict]]
    ) -> dict[str, tuple[str, str]]:
        """Ánh xạ URI -> origin khi prevention tắt; fail-closed nếu URI trùng đa server.

        Detector-only không có vault nên giữ raw URI để bảo toàn tương thích. Nhưng nếu
        hai server cùng công bố một URI thì không tồn tại cách định tuyến đúng: từ chối
        ngay ở `resources/list` thay vì để server cuối ghi đè origin của server đầu.
        """
        seen: dict[str, set[str]] = {}
        for server_id, items in aggregated.items():
            for resource in items:
                uri = resource.get("uri")
                if isinstance(uri, str) and uri:
                    seen.setdefault(uri, set()).add(server_id)
        ambiguous = {uri: sorted(sids) for uri, sids in seen.items() if len(sids) > 1}
        if ambiguous:
            raise ResourceOriginAmbiguous(
                f"URI trùng giữa nhiều server, không định tuyến an toàn được: {ambiguous}"
            )
        return {uri: (next(iter(sids)), uri) for uri, sids in seen.items()}

    def on_resources_list(self, epoch_id: str | None = None) -> dict:
        """List Resource descriptors without exposing origin URIs or free-form text."""
        aggregated = self.router.aggregate_resources_list()
        self._dispatch_notifications(self.router.poll_notifications())
        if self.prevention is None:
            self._resource_origins = self._detector_only_resource_origins(aggregated)
            return {"resources": [r for items in aggregated.values() for r in items]}
        if epoch_id is None:
            raise ExposureDenied("prevention bật nhưng thiếu epoch_id (fail-closed)", 0, self.prevention.tau)
        public, routes = self.prevention.rewrite_resource_list(aggregated, epoch_id)
        self._resource_routes = {
            proxy: route for proxy, route in self._resource_routes.items()
            if route[2] != epoch_id
        }
        self._resource_routes.update(routes)
        return {"resources": public}

    def _emit_context_finding(self, finding) -> None:
        if self.context_event_sink is not None:
            try:
                self.context_event_sink(finding.to_dict())
            except Exception:
                return

    def _analyze_resource(self, server_id: str, result: dict) -> None:
        self._emit_context_finding(self.context_analyzer.analyze_resource(result, server_id))

    def _analyze_prompt(self, server_id: str, prompt_name: str, result: dict) -> None:
        self._emit_context_finding(
            self.context_analyzer.analyze_prompt(result, server_id, prompt_name)
        )

    def _serialize_resource_result(self, result: dict) -> str:
        """Serialize response để fingerprint; từ chối rõ ràng giá trị không hợp lệ JSON."""
        try:
            return json.dumps(result, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError) as exc:
            # TypeError: raw bytes/không serialize được. ValueError: circular reference.
            raise ResourceNotSerializable(
                "resource response không serialize được thành JSON (ví dụ raw bytes hoặc "
                "tham chiếu vòng); MCP yêu cầu blob ở dạng chuỗi base64"
            ) from exc

    def read_resource(self, proxy_uri: str, epoch_id: str | None = None) -> dict:
        """Resolve a gateway Resource URI, enforce shared exposure, then return MCP content."""
        # Drain notification ở CẢ HAI chế độ: route cấp trước `resources/list_changed` không
        # được phục vụ tiếp, kể cả khi prevention tắt (detector-only không hứa bound nhưng
        # hành vi phải nhất quán với chế độ prevention).
        self._dispatch_notifications(self.router.poll_notifications())
        if self.prevention is None:
            route = self._resource_origins.get(proxy_uri)
            if route is None:
                raise KeyError(f"resource URI không tồn tại: {proxy_uri}")
            server_id, raw_uri = route
            result = self.router.read_resource(server_id, raw_uri)
            self._analyze_resource(server_id, result)
            return result
        if epoch_id is None:
            raise ExposureDenied("prevention bật nhưng thiếu epoch_id (fail-closed)", 0, self.prevention.tau)
        self.prevention._subject_of_or_deny(epoch_id)
        route = self._resource_routes.get(proxy_uri)
        if route is None:
            raise ExposureDenied("resource URI forged/unknown — fail-closed", 0, self.prevention.tau)
        server_id, raw_uri, route_epoch = route
        if route_epoch != epoch_id:
            raise ExposureDenied("resource proxy thuộc epoch khác — fail-closed", 0, self.prevention.tau)
        result = self.router.read_resource(server_id, raw_uri)
        if not isinstance(result, dict):
            raise ResourceNotSerializable(
                "resource response phải là JSON object (MCP ReadResourceResult)"
            )
        if "error" in result:
            self.prevention.authorize_resource_release(
                server_id, raw_uri, self._serialize_resource_result(result), epoch_id
            )
            return result
        # Serialize TRƯỚC khi authorize: response không đóng gói được thì không tiêu budget.
        serialized = self._serialize_resource_result(result)
        self.prevention.authorize_resource_release(server_id, raw_uri, serialized, epoch_id)
        public_result = copy.deepcopy(result)
        self._analyze_resource(server_id, result)
        for content in public_result.get("contents", []):
            if isinstance(content, dict):
                content["uri"] = proxy_uri
        return public_result

    # ---------------- Prompt channel ----------------
    @staticmethod
    def _public_prompt_descriptor(prompt: dict) -> dict:
        """Descriptor công bố cho agent — đúng thứ được đưa vào descriptor fingerprint.

        Deepcopy là bắt buộc: backend in-process trả object trực tiếp của server, nên nếu
        giữ tham chiếu tới `prompt["arguments"]` thì server thêm field vào đúng list đó sau
        khi list sẽ khiến client thấy nội dung mới mà không cần duyệt lại — vòng qua binding.
        """
        return {
            "name": prompt.get("name"),
            "arguments": copy.deepcopy(prompt.get("arguments", [])),
        }

    def _find_prompt_descriptor(self, server_id: str, prompt_name: str) -> dict | None:
        for prompt in self.router.aggregate_prompts_list().get(server_id, []):
            if prompt.get("name") == prompt_name:
                return self._public_prompt_descriptor(prompt)
        return None

    def _require_prompt_host_secret(self, host_secret: str | None) -> None:
        if self.prevention is None:
            raise ExposureDenied("prompt approval cần trusted host secret", 0, 0)
        self.prevention.check_host_secret(host_secret)
        if self.prevention.host_secret is None:
            raise ExposureDenied("prompt approval cần host_secret được cấu hình", 0, self.prevention.tau)

    def preview_prompt(
        self, server_id: str, prompt_name: str, arguments: dict | None = None,
        host_secret: str | None = None,
    ) -> tuple[PromptIdentity, dict, dict]:
        """Fetch exact rendered prompt + descriptor for trusted-host review; does not approve.

        Trusted host phải duyệt CẢ hai fingerprint: nội dung render và descriptor công bố.
        """
        self._require_prompt_host_secret(host_secret)
        args = arguments or {}
        descriptor = self._find_prompt_descriptor(server_id, prompt_name)
        if descriptor is None:
            raise KeyError(f"prompt không tồn tại: {server_id}/{prompt_name}")
        result = self.router.get_prompt(server_id, prompt_name, args)
        return build_identity(server_id, prompt_name, args, descriptor, result), result, descriptor

    def approve_prompt(
        self, server_id: str, prompt_name: str, arguments: dict,
        identity: PromptIdentity, host_secret: str | None = None,
    ) -> None:
        self._require_prompt_host_secret(host_secret)
        self._prompt_approvals.approve(
            server_id, prompt_name, arguments, identity, self.trusted_host_identity
        )

    def on_prompts_list(self, epoch_id: str | None = None) -> dict:
        """Chỉ công bố Prompt có descriptor fingerprint HIỆN TẠI khớp approval còn hạn.

        Đối chiếu trạng thái hiện tại (không dựa vào notification) nên approval cũ không
        thể phục vụ schema đã đổi kể cả khi server không phát `prompts/list_changed`.
        """
        if self.prevention is not None:
            if epoch_id is None:
                raise ExposureDenied("prevention bật nhưng thiếu epoch_id (fail-closed)", 0, self.prevention.tau)
            self.prevention._subject_of_or_deny(epoch_id)
        self._dispatch_notifications(self.router.poll_notifications())
        prompts = []
        for server_id, items in self.router.aggregate_prompts_list().items():
            for prompt in items:
                descriptor = self._public_prompt_descriptor(prompt)
                name = descriptor.get("name")
                if not isinstance(name, str) or not name:
                    continue
                approved = self._prompt_approvals.approved_identity(
                    server_id, name, self.trusted_host_identity
                )
                if approved is None:
                    continue
                if descriptor_fingerprint(server_id, name, descriptor) != approved.descriptor_fp:
                    continue
                prompts.append({"serverId": server_id, "name": name,
                                "arguments": descriptor["arguments"]})
        return {"prompts": prompts}

    def get_prompt(
        self, server_id: str, prompt_name: str, arguments: dict | None = None,
        epoch_id: str | None = None,
    ) -> dict:
        """Return rendered prompt only after exact trusted-host approval of content + descriptor."""
        if self.prevention is not None:
            if epoch_id is None:
                raise ExposureDenied("prevention bật nhưng thiếu epoch_id (fail-closed)", 0, self.prevention.tau)
            self.prevention._subject_of_or_deny(epoch_id)
        self._dispatch_notifications(self.router.poll_notifications())
        args = arguments or {}
        descriptor = self._find_prompt_descriptor(server_id, prompt_name)
        if descriptor is None:
            raise KeyError(f"prompt không tồn tại: {server_id}/{prompt_name}")
        result = self.router.get_prompt(server_id, prompt_name, args)
        self._analyze_prompt(server_id, prompt_name, result)
        identity = build_identity(server_id, prompt_name, args, descriptor, result)
        if not self._prompt_approvals.is_approved(
            server_id, prompt_name, args, identity, self.trusted_host_identity
        ):
            raise PromptDenied("rendered prompt chưa được trusted host duyệt")
        return result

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
            # Detector tắt vẫn phải rút notification khỏi router và áp invalidation, nếu
            # không `prompts/list_changed`/`resources/list_changed` bị nuốt ở đường này.
            self._dispatch_notifications(self.router.poll_notifications())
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
        # Đi qua helper chung: notification của Resource/Prompt cũng phải được áp ở đây,
        # nếu không chúng bị drain khỏi router mà không thu hồi approval tương ứng.
        notified = self._dispatch_notifications(self.router.poll_notifications())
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
