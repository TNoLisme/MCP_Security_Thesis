# Kiến trúc Hệ thống MCP Security Gateway

Tài liệu này ánh xạ trực tiếp **kiến trúc 4 thành phần** và **8 giả định an ninh (`A1–A8`)** trong Chương 3 tới các tệp, lớp và hàm cụ thể trong kho mã nguồn `src/sharelock_thesis/`.

---

## 1. Ánh xạ 1–1 Kiến trúc 4 thành phần (Chương 3 -> Mã nguồn)

```text
  Tác tử LLM / Ứng dụng chủ
             │
             ▼  (tools/list, tools/call)
┌─────────────────────────────────────────────────────────────────────────┐
│ Thành phần 1: Bộ định tuyến chuẩn hóa & quản lý lịch sử ảnh chụp        │
│   gateway/gateway.py (DetectorGateway)                                  │
│   gateway/router.py  (ServerRouter, InProcessBackend, StdioBackend)     │
│   gateway/state.py   (DetectorState, Snapshot, Finding)                 │
│   domain/records.py  (ToolRecord, STANDARD_KEYS,                        │
│                       iter_schema_data_value_leaves)                    │
└───────────────┬───────────────────────────────────┬─────────────────────┘
                │ (Phân tích song song / độc lập)   │ (Kiểm soát ngữ cảnh trễ)
                ▼                                   ▼
┌───────────────────────────────┐   ┌─────────────────────────────────────┐
│ Thành phần 2: Lớp phát hiện   │   │ Thành phần 3: Lớp phòng ngừa        │
│   liên công cụ (Detection)    │   │   liên kết ngữ cảnh trễ             │
│ - detector/entropy.py         │   │ - prevention/policy.py              │
│ - detector/signal1_metadata.py│   │   (Policy, ProtectedLeaf, 7 vùng)   │
│ - detector/signal2_trigger.py │   │ - prevention/enforcer.py            │
│ - detector/diff.py            │   │   (PreventionEnforcer,              │
│ - detector/fusion.py          │   │    ExposureDenied, RESOLVER_TOOL)   │
│ - detector/mitigation.py      │   └─────────────────┬───────────────────┘
└───────────────────────────────┘                     │
                                                      ▼
                                    ┌─────────────────────────────────────┐
                                    │ Thành phần 4: Kho & Sổ cái nguyên tử│
                                    │ - prevention/state.py               │
                                    │   (RefVault, ExposureLedger,        │
                                    │    EpochRegistry)                   │
                                    └─────────────────────────────────────┘
```

### Bảng ánh xạ chi tiết từng thành phần

| Thành phần (Chương 3) | Tệp mã nguồn (`src/sharelock_thesis/`) | Lớp / Hàm trọng tâm | Trách nhiệm chính |
| :--- | :--- | :--- | :--- |
| **1. Bộ định tuyến chuẩn hóa & ảnh chụp** | `gateway/router.py` | `ServerRouter`, `InProcessBackend`, `StdioBackend` | Hợp nhất nhiều máy chủ MCP tại một điểm quan sát duy nhất, gắn không gian tên `<server_id>__<tool>` (`NS_SEP`), rút thông báo `list_changed` và định tuyến `tools/call`. |
| | `gateway/state.py` | `DetectorState`, `Snapshot`, `Finding` | Lưu trữ lịch sử ảnh chụp theo `server_id`, cung cấp góc nhìn liên công cụ `aggregate_tools()` và nhật ký `Finding`. |
| | `gateway/gateway.py` | `DetectorGateway` | Điều phối tập trung `on_tools_list()` và `route_tool_call()`, bảo đảm gọi `aggregate_tools_list()` đúng một lần cho cả tác tử và bộ phát hiện. |
| | `domain/records.py` | `ToolRecord`, `iter_schema_data_value_leaves()` | Chuẩn hóa bản ghi công cụ trung lập (dùng chung cho cả phát hiện và phòng ngừa mà không tạo phụ thuộc chéo). |
| **2. Lớp giám sát phát hiện liên công cụ** | `detector/entropy.py` | `shannon_entropy()`, `normalized_entropy()` | Tính entropy cục bộ theo từng trường (tránh pha loãng entropy toàn mô tả). |
| | `detector/signal1_metadata.py` | `MetadataAnomalyAnalyzer`, `Signal1Config` | Tín hiệu 1: quét bất biến `co_pattern` (`>= assumed_t` trường mờ entropy cao trên cùng máy chủ), áp dụng 5 bộ phân biệt cấu trúc (`ID\|v1.v2`, hoàn tác mã băm chuẩn khi có trigger, số nguyên lớn, khối nhị phân `theta_blob`, giải mã XOR). |
| | `detector/signal2_trigger.py` | `UpdateDiffTriggerMonitor`, `KeywordTriggerJudge`, `LLMTriggerJudge` | Tín hiệu 2: quét tĩnh chỉ thị kích hoạt (`scan_present`) và đối chiếu biến động giữa hai ảnh chụp (`on_list_changed`) để xác định tương quan rug-pull. |
| | `detector/diff.py` | `diff_snapshots()`, `ToolDiff` | Tính sai khác thêm/sửa/xóa ổn định giữa hai `Snapshot`. |
| | `detector/fusion.py` | `FusionEngine`, `FusionConfig`, `DecisionLevel` | Hợp nhất Tín hiệu 1 & 2 theo hai đường quyết định (`path_rugpull` và `path_copresent`) thành `PASS`, `EARLY_WARNING`, `HIGH_CONFIDENCE`. |
| | `detector/mitigation.py` | `MitigationController`, `ForensicLogger` | Cách ly công cụ mang mảnh `co_pattern` và công cụ kích hoạt khi đạt `HIGH_CONFIDENCE`; ghi nhật ký JSONL. |
| **3. Lớp phòng ngừa liên kết ngữ cảnh trễ** | `prevention/policy.py` | `Policy`, `ProtectedLeaf`, `protected_leaves()`, `result_protected_leaves()` | Định nghĩa chính sách `STRICT` / `SELECTIVE`, con trỏ RFC 6901, mã gốc `root_id` (SHA-256) và bao phủ 7 vùng kênh bảo vệ. |
| | `prevention/enforcer.py` | `PreventionEnforcer`, `ExposureDenied`, `RESOLVER_TOOL` | Đóng vai trò Reference Monitor duy nhất: thay lá nhạy cảm bằng `$ref` (`gwref:v1:...`), chặn `gateway__metadata` và thực thi cấp phép giải mã nguyên tử. |
| **4. Kho `RefVault` & Sổ cái nguyên tử** | `prevention/state.py` | `RefVault`, `ExposureLedger`, `EpochRegistry` | Cấp phát và kiểm tra hết hạn (`stale`) token an toàn đa luồng; cộng dồn `root_id` nguyên tử dưới khóa chu kỳ; gắn kết `epoch_id -> subject_id`. |
| **Nền tảng mật mã đối chứng (ngoài Gateway)** | `attack/shamir.py` | `DEFAULT_PRIME`, `make_shares()`, `reconstruct_multi()` | Cài đặt chia sẻ bí mật ngưỡng $(t, n)$ Shamir trên trường nguyên tố $\mathbb{F}_p$ ($p = 2^{521} - 1$, hoặc $2^{255}-19$ cho biến thể `canonical_hash`) làm cơ sở mô phỏng và giả định A7. |

---

## 2. Ánh xạ 8 Giả định An ninh (`A1–A8`) tới Mã nguồn

Định lý Giới hạn phơi lộ (Định lý 1, Chương 3) bảo đảm tác tử không thể quan sát quá $\tau < t$ mảnh phân biệt trong một chu kỳ an ninh $e$ khi đồng thời thỏa mãn tám giả định sau:

| Mã | Nội dung giả định (Chương 3) | Hiện thực / Điểm kiểm chứng trong mã nguồn | Hệ quả nếu vi phạm |
| :--- | :--- | :--- | :--- |
| **A1** | Dữ liệu trong kênh bảo vệ bị thay bằng tham chiếu đục trước khi tới tác tử. | `DetectorGateway.on_tools_list()` gọi `PreventionEnforcer.rewrite_tools_list()`; `route_tool_call()` gọi `rewrite_tool_result()`. | Giá trị thô lọt thẳng vào ngữ cảnh tác tử mà không qua bộ đếm. |
| **A2** | Mọi yêu cầu giải phóng giá trị thô đi qua một điểm kiểm soát ủy quyền duy nhất. | Mọi đường giải mã (`authorize_and_materialize`, `resolve_refs`, `authorize_resource_release`) đều đi qua `PreventionEnforcer._authorize_tokens()`. | Tồn tại đường rẽ cho phép đọc dữ liệu thô ngoài sổ cái. |
| **A3** | Sổ cái cộng dồn và cập nhật nguyên tử trong suốt một chu kỳ. | `ExposureLedger.authorize()` giữ khóa `self._lock_for((subject_id, epoch_id))` với `LedgerMode.CUMULATIVE`; `RefVault.resolve_current()` đọc/kiểm tra `stale` dưới `self._lock`. | Hai yêu cầu song song đọc trạng thái cũ và giải phóng vượt ngưỡng `tau`. |
| **A4** | Chủ thể và chu kỳ được xác thực; ngữ cảnh đầu chu kỳ chưa chứa mảnh nào. | `EpochRegistry.begin()` gắn chặt `epoch_id -> subject_id`; `check_host_secret()` bảo vệ mở/đóng chu kỳ; `end_epoch()` gọi `prune_epoch()` xóa kho và sổ cái. | Đặt lại ngân sách trái phép hoặc giữ mảnh cũ từ chu kỳ trước làm sai cận tích lũy. |
| **A5** | Mọi mảnh hợp lệ nằm trong tập lá được cổng bọc (hoặc vượt cổng lọc ở chiều phản hồi) và có `root_id` được đếm. | `protected_leaves()` bao phủ 6 vùng `tools/list`; `result_protected_leaves()` bao phủ vùng thứ 7 trên kết quả `tools/call` (với `RESULT_MIN_LEN = 16`, `RESULT_MIN_ENTROPY = 3.5`). | Mảnh lọt qua kênh không được bọc hoặc không gắn với `root_id`. |
| **A6** | Trong một chu kỳ, mỗi `root_id` đã cam kết làm chứng tối đa một mảnh hợp lệ phân biệt. | `ProtectedLeaf.root_id()` tính `SHA-256(server_id, tool_name, pointer, value)`; mỗi lá vô hướng gắn một bản ghi đơn. | Một lá đóng gói nhiều mảnh (`packed-scalar`/`packed-text`) phá vỡ cận đếm đơn vị. |
| **A7** | Khôi phục duy nhất bí mật đòi hỏi tối thiểu $t$ mảnh phân biệt cùng sơ đồ. | Cơ sở toán học Shamir trong `attack/shamir.py` (`reconstruct()`, `reconstruct_multi()` trên $\mathbb{F}_p$). | Nếu có thể khôi phục với ít hơn $t$ mảnh, ngưỡng chặn $\tau < t$ mất tác dụng. |
| **A8** | Vận hành chính sách `STRICT` với ngân sách thỏa $\tau < t$. | `Policy.STRICT` trong `prevention/policy.py` và `tau < t` cấu hình tại `PreventionEnforcer.create(Policy.STRICT, tau=...)`. | `SELECTIVE` miễn chuỗi 64-hex hoặc `tau >= t` cho phép giải phóng đủ $t$ mảnh. |

---

## 3. Ranh giới Phạm vi Bảo chứng

- **Trong phạm vi Định lý 1:** Các biến thể rải mảnh qua lá vô hướng thuộc 7 vùng kênh bảo vệ (bao gồm cả `canonical_hash` dưới `Policy.STRICT`, `diff_field`, `schema_shadow`, `result` channel) với $\tau < t$, `CUMULATIVE` và thỏa `A1–A8` -> được kiểm chứng tự động tại `tests/test_theorem_boundary.py`.
- **Ngoài phạm vi Định lý 1 (Non-claims):**
  - Đóng gói nhiều mảnh vào chung một lá vô hướng (`packed-scalar`) hoặc một khối văn bản tự do (`packed-text`) -> vi phạm giả định `A6`.
  - Chính sách `Policy.SELECTIVE` trước biến thể `canonical_hash` -> vi phạm giả định `A8`.
  - Kênh mở rộng `Resource` và `Prompt` (`on_resources_list`, `read_resource`, `on_prompts_list`, `get_prompt`) là phần mở rộng thử nghiệm hợp đồng chính sách, chưa thuộc chứng minh Định lý 1 của kênh công cụ.
