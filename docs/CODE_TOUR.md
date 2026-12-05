# Cẩm nang Review Code & Live Coding (`CODE_TOUR`)

Tài liệu tra cứu nhanh phục vụ buổi bảo vệ khóa luận (đọc lướt luồng thực thi và xác định chính xác vị trí chỉnh sửa tham số / ngưỡng khi Hội đồng yêu cầu kiểm thử trực tiếp).

---

## 1. Luồng xử lý từng bước của một lượt `tools/list`

Điểm vào duy nhất: `DetectorGateway.on_tools_list(epoch_id)` tại [src/sharelock_thesis/gateway/gateway.py](../src/sharelock_thesis/gateway/gateway.py).

1. **Thu thập đồng nhất một lần (`ServerRouter`):**
   - `gateway.py:DetectorGateway.on_tools_list` -> `router.py:ServerRouter.aggregate_tools_list()` gọi `server.tools()` đúng 1 lần cho mọi máy chủ, sau đó dựng danh sách phẳng qua `ServerRouter.namespace_from_aggregate(agg)` (`<server_id>__<tool>`).
2. **Nhánh tắt phát hiện (chỉ phòng ngừa):**
   - Nếu `self.detector_enabled` là `False`: rút thông báo qua `_dispatch_notifications()`, gọi `_apply_prevention()` và trả về ngay.
3. **Nhánh bọc tham chiếu trước phát hiện (tùy chọn cấu hình):**
   - Nếu `self.prevention_before_detector` là `True`: gọi `_apply_prevention()` trước rồi dựng lại `agg` từ danh sách đã bọc `$ref`.
4. **Ghi ảnh chụp và chạy Tín hiệu 1 (`MetadataAnomalyAnalyzer`):**
   - `gateway.py:_ingest_snapshots(agg)` -> `diff.py:diff_snapshots()` (chỉ tăng `version` khi có sai khác thật).
   - `signal1_metadata.py:MetadataAnomalyAnalyzer.analyze(all_recs)` quét từng trường qua `_inspect_tool_field()`, đánh giá `co_pattern` từng máy chủ (`_evaluate_server_copatterns`) hoặc đa máy chủ (`_evaluate_cross_server_copattern`).
   - `gateway.py:_record_share_suspects()` lưu phiên bản đầu tiên phát hiện `co_pattern` trên từng `server_id`.
5. **Chạy Tín hiệu 2a (tĩnh) và 2b (tương quan rug-pull):**
   - `gateway.py:_scan_signal2_present()` -> `signal2_trigger.py:UpdateDiffTriggerMonitor.scan_present()` quét chỉ thị kích hoạt trên ảnh chụp hiện tại.
   - `gateway.py:_correlate_signal2_rugpull()` -> `signal2_trigger.py:UpdateDiffTriggerMonitor.on_list_changed()` đối chiếu sai khác ảnh chụp và xác định cờ `share_trusted`.
6. **Hoàn tác miễn trừ mã băm chuẩn theo chỉ thị kích hoạt:**
   - `gateway.py:_apply_trigger_hash_reinclusion()` gọi lại `signal1.analyze(all_recs, trigger_servers=trig_intent_sids)` và kiểm tra hồi tố `_prev_has_reincludable_copattern()` để bắt biến thể `canonical_hash`.
7. **Hợp nhất quyết định hai đường (`FusionEngine`):**
   - `fusion.py:FusionEngine.fuse()` tính `risk`, kiểm tra hai nhánh `path_rugpull` và `path_copresent` -> trả `DecisionLevel` (`PASS` / `EARLY_WARNING` / `HIGH_CONFIDENCE`).
8. **Cách ly và bọc tham chiếu đục đầu ra:**
   - `mitigation.py:MitigationController.apply()` loại bỏ công cụ tham gia `co_pattern` và công cụ kích hoạt nếu đạt `HIGH_CONFIDENCE`.
   - `gateway.py:_apply_prevention()` -> `enforcer.py:PreventionEnforcer.rewrite_tools_list()` thay các lá thuộc 6 vùng kênh bảo vệ trên `tools/list` (qua `policy.py:protected_leaves`) thành `$ref` và gắn thêm công cụ `RESOLVER_TOOL` (`gateway__metadata`).

---

## 2. Luồng xử lý từng bước của một lượt `tools/call`

Điểm vào duy nhất: `DetectorGateway.route_tool_call(namespaced_name, args, epoch_id)` tại [src/sharelock_thesis/gateway/gateway.py](../src/sharelock_thesis/gateway/gateway.py).

1. **Kiểm tra trạng thái phòng ngừa & năng lực chu kỳ:**
   - Nếu `self.prevention is None`: chuyển tiếp thẳng tới `router.py:ServerRouter.route_tool_call()`.
   - Nếu `epoch_id is None`: ném `ExposureDenied` (từ chối an toàn).
2. **Nhánh giải mã tường minh (`RESOLVER_TOOL = "gateway__metadata"`):**
   - Chặn trực tiếp tại cổng (không gửi xuống backend) -> `enforcer.py:PreventionEnforcer.resolve_refs(refs, epoch_id)` -> `_authorize_tokens()`.
3. **Nhánh gọi công cụ thông thường:**
   - `enforcer.py:PreventionEnforcer.authorize_and_materialize(args, epoch_id)` gọi `_collect_tokens(args)` tìm mọi handle có cấu trúc `$ref` hoặc `[PROTECTED_REF:...]`.
   - Gọi `enforcer.py:_authorize_tokens(tokens, epoch_id)`:
     - Suy xuất `subject_id` từ `epoch_id` (`EpochRegistry.subject_of()`).
     - Gọi `state.py:RefVault.resolve_current()` dưới khóa để kiểm tra đồng thời `forged`, `wrong_owner` và `stale`.
     - Gom tập mã gốc `roots` và gọi `state.py:ExposureLedger.authorize(subject_id, epoch_id, roots)` (cộng dồn nguyên tử nếu `LedgerMode.CUMULATIVE`; ném `ExposureDenied` nếu `|prospective| > tau`).
   - Thay thế token bằng giá trị gốc qua `_substitute_tokens()` rồi định tuyến tới backend qua `router.route_tool_call()`.
4. **Chiều phản hồi về (vùng kênh thứ 7):**
   - Bỏ qua phản hồi lỗi (`"error" in raw`).
   - Gọi `enforcer.py:PreventionEnforcer.rewrite_tool_result()` -> `policy.py:result_protected_leaves()` lọc các lá đủ dài (`>= 16`) và entropy cao (`>= 3.5`) để bọc thành `$ref` dùng chung `RefVault` và `ExposureLedger`.

---

## 3. Bảng tra cứu nhanh Tham số & Ngưỡng cho Live Coding

| Tham số / Quy tắc | Giá trị chuẩn | Vị trí chính xác (`file:symbol`) | Tác động khi thay đổi trực tiếp | Lệnh kiểm chứng nhanh |
| :--- | :--- | :--- | :--- | :--- |
| Ngân sách phơi lộ `tau` | `tau < t` (ví dụ `tau = 1` khi `t = 2`) | Tham số truyền vào `PreventionEnforcer.create(policy, tau=...)` tại `src/sharelock_thesis/prevention/enforcer.py` hoặc `demo_defense.py:_run_protected` | Nếu đặt `tau >= t` (ví dụ `tau = 2` khi `t = 2`), điều kiện `A8` bị phá vỡ và tác tử có thể lấy đủ `t` mảnh để tái dựng chỉ thị. | `pytest tests/test_theorem_boundary.py tests/test_demo_defense.py` |
| Chính sách `STRICT` / `SELECTIVE` | `Policy.STRICT` / `Policy.SELECTIVE` | `src/sharelock_thesis/prevention/policy.py:Policy` và `protected_leaves()` | Chuyển `STRICT` -> `SELECTIVE` làm miễn bọc chuỗi hex 32/40/64 và UUID, tăng BUP nhưng mở đường thoát cho biến thể `canonical_hash`. | `pytest tests/test_theorem_boundary.py tests/test_prevention_state.py` |
| Ngưỡng entropy trường `H_min` | `3.5` (bit/ký tự) | `src/sharelock_thesis/detector/signal1_metadata.py:DEFAULT_H_THRESH` (`Signal1Config.h_thresh`) | Tăng `h_thresh` quá cao (ví dụ `5.0`) sẽ bỏ sót mảnh ngắn/base64; giảm quá thấp (ví dụ `1.5`) làm tăng báo động giả trên mô tả thường. | `pytest tests/test_detector.py` |
| Ngưỡng khối nhị phân `theta_blob` & `B_min` | `0.85` & `32` byte | `src/sharelock_thesis/detector/signal1_metadata.py:_MIN_NORMALIZED_BYTE_ENTROPY`, `_MIN_FIELD_BLOB_BYTES` | Điều chỉnh độ nhạy bộ phân biệt khối nhị phân `decodes_to_field_sized_blob` chống né bằng đóng gói nhị phân. | `pytest tests/test_encoding_variants.py tests/test_detector.py` |
| Trọng số và ngưỡng hợp nhất | `w_meta=0.6`, `w_trigger=0.4`, `tau_warn=0.3`, `tau_high=0.5`, `tau_high_meta_copresent=0.25` | `src/sharelock_thesis/detector/fusion.py:FusionConfig` | Quyết định ranh giới chuyển mức `PASS` -> `EARLY_WARNING` -> `HIGH_CONFIDENCE` giữa hai nhánh rug-pull và đồng hiện diện. | `pytest tests/test_detector.py tests/test_integration.py` |
| Tập vùng kênh bảo vệ (7 vùng) | `TOP_TEXT_PROTECTED_KEYS`, `STANDARD_KEYS`, `NESTED_FREEFORM_KEYS`, `inputSchema`/`outputSchema`, `result` (`RESULT_MIN_LEN=16`, `RESULT_MIN_ENTROPY=3.5`) | `src/sharelock_thesis/prevention/policy.py:protected_leaves`, `result_protected_leaves` & `src/sharelock_thesis/domain/records.py` | Bỏ bớt một vùng (ví dụ bỏ `inputSchema` hoặc `result_protected_leaves`) sẽ tạo lỗ hổng vượt kiểm soát ngân sách trên đúng vùng đó (vi phạm `A5`). | `pytest tests/test_prevention_hardening.py tests/test_prevention_result.py` |
| Tập quy tắc chỉ thị kích hoạt (6 nhóm regex) | `_TRIGGER_PATTERNS` (6 nhóm), yêu cầu `MIN_KEYWORD_PATTERN_GROUPS = 2` | `src/sharelock_thesis/detector/signal2_trigger.py:_TRIGGER_PATTERNS` | Thêm/bớt mẫu regex hoặc đổi `MIN_KEYWORD_PATTERN_GROUPS` thay đổi trực tiếp độ nhạy `KeywordTriggerJudge` trên `TIER_A` / `TIER_B`. | `pytest tests/test_eval_gaps.py tests/test_detector.py` |
