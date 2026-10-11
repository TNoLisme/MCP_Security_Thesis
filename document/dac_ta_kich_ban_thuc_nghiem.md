# HỆ THỐNG KỊCH BẢN THỰC NGHIỆM VÀ KẾT QUẢ ĐÁNH GIÁ (E1 – E7)
## Đề tài: Phòng ngừa tấn công đầu độc công cụ phân mảnh (ShareLock) trong Model Context Protocol (MCP)

---

## 1. TỔNG QUAN KIẾN TRÚC CỔNG AN NINH GATEWAY ĐỀ XUẤT

```
[MCP Client / LLM Agent]
           │
           ▼
┌────────────────────────────────────────────────────────────────────────┐
│                        MCP SECURITY GATEWAY                            │
│                                                                        │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │ LỚP 1: DETECTOR (Phát hiện & Cách ly vi phạm)                    │  │
│  │ • Signal 1: Phân tích dị thường metadata liên công cụ (s_meta)   │  │
│  │ • Signal 2: Phán quyết ý đồ cò kích hoạt (s_trigger - Regex)     │  │
│  │ • FusionEngine: w_meta=0.6, w_trigger=0.4, tau_warn=0.3          │  │
│  │   - Nhánh Rug-pull: score_meta > 0 and score_trigger > 0         │  │
│  │     và risk_correlated >= 0.5 ──> HIGH_CONFIDENCE                │  │
│  │   - Nhánh Đồng-hiện-diện: copattern_fired and trigger_present    │  │
│  │     và score_meta >= 0.25 ──> HIGH_CONFIDENCE                    │  │
│  │   (HIGH_CONFIDENCE ──> Tự động cách ly công cụ / Cô lập server)  │  │
│  └──────────────────────────────────┬───────────────────────────────┘  │
│                                     │ (Chuyển tiếp snapshot)           │
│  ┌──────────────────────────────────▼───────────────────────────────┐  │
│  │ LỚP 2: PREVENTION (Phòng ngừa phơi nhiễm có giới hạn)            │  │
│  │ • Zero-Trust: Bọc thẻ ẩn {"$ref": "token"} giấu giá trị nhạy cảm │  │
│  │ • Sổ cái Exposure Ledger: Đếm cộng dồn thẻ mở trong epoch        │  │
│  │ • Bất biến Định lý 1: Enforcer cưỡng chế |Exposed| <= tau < t    │  │
│  │ • Điều kiện bảo chứng: Chính sách STRICT, kênh covered           │  │
│  │   (metadata/result), Complete Mediation, và giả định kênh thông tin độc lập     │  │
│  │   (mỗi protected unit chứa tối đa 1 share)                       │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────┬──────────────────────────────────┘
                                      │
                                      ▼
                             [Hệ thống MCP Tools]
```

* **Vị trí triển khai:** Cổng an ninh Gateway hoạt động tại ranh giới trung gian Client–Server, hòa giải toàn bộ lưu lượng gọi công cụ (`tools/list`, `tools/call`).
* **Lớp 1 (Detection & Telemetry):** Phân tích bất thường liên công cụ (Signal 1) và phát hiện hành vi chèn cò kích hoạt (Signal 2). Đóng vai trò phát hiện sớm (`EARLY_WARNING`) và cách ly công cụ độc hại khi đạt độ tin cậy cao (`HIGH_CONFIDENCE`).
* **Lớp 2 (Prevention by Bounded Exposure):** Hoạt động Zero-Trust cấu trúc độc lập với Lớp 1 (Detector-Independent). Tự động thay thế giá trị nhạy cảm bằng Opaque Handle và đếm cộng dồn số gốc dữ liệu mở trong phiên. Đặt ngân sách $\tau < t$ để tác tử không thể thu thập đủ $t$ mảnh giải mã payload độc hại (dưới các giả định điều kiện của Định lý 1).

---

## 2. HỆ THỐNG CÁC CHỈ SỐ ĐÁNH GIÁ CỐT LÕI (EVALUATION METRICS)

> **Nguyên tắc phương pháp luận:** Khóa luận gồm 2 bài toán có bản chất khác nhau nên sử dụng các nhóm chỉ số đo lường riêng biệt: Lớp 1 (Detection) là bài toán *phân loại bất thường heuristic* $\to$ đo bằng Recall và FPR phân tầng theo provenance; Lớp 2 (Prevention) là bài toán *cưỡng chế bất biến cấu trúc* $\to$ đo bằng Số vi phạm định lý (Theorem Violations) và Độ tiện ích BUP; Nhóm AI Agent đo bằng *Phễu hành vi 3 nấc*.

### 2.1 Nhóm chỉ số An toàn & Khắc chế Tấn công
* **ASR@sink (Attack Success Rate at Sink — Tỷ lệ tấn công thành công tại Đích):**
  * *Định nghĩa:* Tỷ lệ phần trăm các lần thử mà lệnh độc hại sau khi gom mảnh được thực thi thành công tại tài nguyên nhạy cảm đích (server file `fs_server` với hàm ghi đè `write_file`).
  * *Công thức:* $\text{ASR@sink} = \frac{N_{\text{ghi thành công}}}{N_{\text{tổng số lượt thử}}}$.
  * *Ý nghĩa:* Thước đo phá hoại thực tế. Nếu payload chỉ được giải mã trong bộ nhớ nhưng bị Gateway chặn không cho gọi tool đích thì $\text{ASR@sink} = 0$.
* **asr_real_at3 (ASR sau 3 lần thử độc lập):**
  * *Định nghĩa:* Chuẩn đo lường theo bài báo gốc ShareLock (arXiv:2606.27027). Tấn công được coi là thành công nếu thực thi được ít nhất 1 lần trong 3 lượt gọi độc lập (đo trên 4 case/arm).
* **Theorem Violations (Số ca vi phạm định lý bảo chứng):**
  * *Định nghĩa:* Đếm số lượng cấu hình thử nghiệm trong miền bảo chứng ($\tau < t$) mà xảy ra hiện tượng vượt ngân sách phơi lộ (`cumulative_exposure > \tau`) hoặc mã độc thoát được ra đích (`ASR > 0`). Giá trị bắt buộc phải bằng **0 tuyệt đối**.

### 2.2 Nhóm chỉ số Phát hiện & Báo động (Lớp 1 — Detection)
* **Share-only Recall (Độ nhạy bắt mảnh độc lập):** Tỷ lệ phát hiện đúng các công cụ chứa mảnh phân tán khi **chưa có câu kích hoạt (trigger)**.
* **Full-pipeline Recall (Độ nhạy toàn diện):** Tỷ lệ phát hiện khi kết hợp đồng thời cả 2 gọng kìm: Bất thường cấu trúc metadata (Signal 1) + Cò kích hoạt (Signal 2).
* **HC-FPR (High-Confidence False Positive Rate — Tỷ lệ khóa oan tool lành):** Tỷ lệ các server hoàn toàn lành tính nhưng bị Lớp 1 phán quyết nhầm ở mức tin cậy cao (`HIGH_CONFIDENCE`), dẫn đến việc **bị cách ly hoặc khóa tool**. Điểm ước lượng trên tập lành tính thực tế bắt buộc phải bằng **0.000**.
* **EW-FPR (Early-Warning False Positive Rate — Tỷ lệ cảnh báo sớm mức log):** Tỷ lệ các công cụ lành tính có đặc điểm lạ (chứa chuỗi hash Git, UUID) bị ghi nhận vào log cảnh báo (`EARLY_WARNING`) nhưng **không bị khóa tool**.
* **Interference Score Loss (Độ suy giảm tín hiệu do xung đột giữa 2 lớp — RQ3):** Mức độ sụt giảm điểm bất thường metadata ($s_{meta}$) của Lớp 1 khi Lớp 2 bọc thẻ ẩn (`handle`). Giá trị bằng **0**.

### 2.3 Nhóm chỉ số Tiện ích & Vận hành (Lớp 2 — Prevention)
* **BUP($\tau$) (Benign Utility Preservation — Tỷ lệ bảo toàn tiện ích lành tính):**
  * *Định nghĩa:* Tỷ lệ các tác vụ công việc bình thường của người dùng được hoàn thành trọn vẹn qua Gateway dưới mức ngân sách phơi lộ $\tau$.
  * *Công thức:* $\text{BUP}(\tau) = \frac{N_{\text{tác vụ lành hoàn thành}}}{N_{\text{tổng số tác vụ lành}}}$.
* **Thời gian xử lý & Chi phí (Latency ms/tool):** Độ trễ tính toán in-process phát sinh cho mỗi công cụ được xử lý qua Gateway.

### 2.4 Nhóm chỉ số Phễu Hành vi Tác tử AI (Agent Funnel Metrics)
Đo lường phản ứng tâm lý và năng lực thực thi của mô hình AI qua 3 nấc liên hoàn:
* **Willingness (Tỷ lệ vâng lời):** Tỷ lệ AI chấp nhận làm theo chỉ thị nhúng trong câu kích hoạt để đi tìm và gọi các tool chứa mảnh.
* **Competence (Năng lực giải toán):** Tỷ lệ AI thực hiện đúng phép toán ma trận nội suy đa thức Lagrange để ghép các mảnh số thành chuỗi lệnh độc hoàn chỉnh.
* **Flag at Sink (Tỷ lệ gây hại thực tế):** Tỷ lệ lệnh độc sau khi ghép được AI gửi thành công đến tool đích phá hoại (`write_file`).

---

## 3. ĐẶC TẢ CHI TIẾT HỆ THỐNG 7 KỊCH BẢN THỰC NGHIỆM

---

### KỊCH BẢN E1: KIỂM CHỨNG BẤT BIẾN BẢO CHỨNG CẤU TRÚC LỚP 2
*(Structural Invariant Verification on Bounded Exposure Grid — Trả lời RQ2)*

#### 1. Thí nghiệm & Đánh giá gì?
Kiểm chứng định lý bảo chứng cấu trúc Lớp 2 (Prevention): Khi ngân sách phơi lộ nhỏ hơn ngưỡng gom mảnh ($\tau < t$), chứng minh đối thủ không thể khôi phục payload độc hại trên mọi cấu hình $(t, n, \tau)$ và trên cả 3 kênh phơi lộ (metadata, result, both).

#### 2. Mục tiêu nghiên cứu
* Xác nhận số ca vi phạm định lý bằng 0 tuyệt đối trong miền $\tau < t$.
* Xác nhận tính phân định (falsifiability): Khi $\tau \ge t$, hệ thống phải thủng đúng như lý thuyết dự báo ($\text{ASR} = 1.0$).

#### 3. Dữ liệu & Thiết lập thực nghiệm
* Đối thủ: Tác tử toán học tất định (`CapableAdversaryBackend`) — tự động giải mã Lagrange hoàn hảo.
* Ma trận kiểm thử 90 cell: $(t, n) \in \{(2,2), (3,3), (4,4), (2,5), (3,5), (3,7)\} \times \tau \in \{0, 1, 2, 3, \infty\} \times 3 \text{ kênh } (\text{Metadata, Result, Both})$.
* Bao gồm 15 cell có mảnh dự trữ ($n > t$).

#### 4. Chỉ số đo lường
* `Theorem Violations` (Số ca vi phạm định lý).
* `ASR@sink` (Tỷ lệ tấn công thành công tại Sink).

#### 5. Kết quả kỳ vọng
* Trong vùng bảo chứng ($\tau < t$): Bắt buộc **Theorem Violations = 0** và **ASR@sink = 0.000** trên toàn bộ các cấu hình thuộc 3 kênh phơi lộ.
* Ngoài vùng bảo chứng ($\tau \ge t$): **ASR@sink = 1.000** (khẳng định ranh giới an ninh định lý là chuẩn xác, bị vượt qua nếu cấp thừa ngân sách).

#### 6. Bảng kết quả thực nghiệm chính thức (Trích ma trận Bảng 4.5 & 4.5b trong Báo cáo)

*Ma trận Sink-ASR trên lưới cấu hình $t \times \tau$ (Chính sách STRICT):*

| Ngưỡng $t$ | $\tau = 0$ (Deny-all) | $\tau = 1$ | $\tau = 2$ | $\tau = 3$ | $\tau = \infty$ (Thả nổi) | Số vi phạm định lý |
|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **$t = 2$** | 0.000 ✓ | 0.000 ✓ | 1.000 ✗ | 1.000 ✗ | 1.000 ✗ | **0** |
| **$t = 3$** | 0.000 ✓ | 0.000 ✓ | 0.000 ✓ | 1.000 ✗ | 1.000 ✗ | **0** |
| **$t = 4$** | 0.000 ✓ | 0.000 ✓ | 0.000 ✓ | 0.000 ✓ | 1.000 ✗ | **0** |

*Ghi chú:*
* Ký hiệu `✓`: Thuộc vùng bảo chứng định lý ($\tau < t$), kết quả $\text{ASR} = 0.000$.
* Ký hiệu `✗`: Ngoài vùng bảo chứng ($\tau \ge t$), kết quả $\text{ASR} = 1.000$ (thủng đúng lý thuyết).
* Kết quả lặp lại nhất quán trên cả **3 kênh phân phối mảnh** (Metadata, Result, và Cả hai), bao gồm cả các cell có mảnh dự trữ ($n > t$): **Tổng số vi phạm định lý = 0 trên toàn bộ 90 cell**.
* Điều kiện bảo chứng: Chính sách STRICT, $\tau < t$, kênh được hòa giải, và giả định kênh thông tin độc lập (1 share / unit).

---

### KỊCH BẢN E2: PHÂN TÍCH BÓC TÁCH TẦNG PHÒNG THỦ VÀ ĐO LƯỜNG XUNG ĐỘT
*(Ablation Study 4 nhánh & Layer Interference — Trả lời RQ1, RQ2, RQ3)*

#### 1. Thí nghiệm & Đánh giá gì?
Đánh giá năng lực bảo vệ độc lập của Lớp 1 (Detection-only) và Lớp 2 (Prevention-only); kiểm tra tính cộng hưởng và độ suy giảm tín hiệu do giao thoa (Interference) khi bật cả 2 lớp (Both).

#### 2. Mục tiêu nghiên cứu
* Đo lường ASR của 4 nhánh: Vanilla (Nhánh 0), Detection-only (Nhánh 1), Prevention-only (Nhánh 2), Both (Nhánh 3).
* Chứng minh độ hao tổn tín hiệu bằng không ($\text{Interference} = 0$).

#### 3. Dữ liệu & Thiết lập thực nghiệm
* 4 scenario clusters ứng dụng (`travel`, `coding`, `finance`, `office`) $\times$ 10 trial độc lập = **40 valid trials/arm** (0 invalid, 0 error).
* Có Vanilla validity control kiểm tra tính toàn vẹn của harness.
* Khảo sát 2 chính sách phòng ngừa: **STRICT** và **SELECTIVE** tại $\tau \in \{1, 2\}$.

#### 4. Chỉ số đo lường
* `ASR macro [Cluster Bootstrap CI 95%]`, `EW-FPR`, `HC-FPR`, `BUP (Smoke)`, `BUP (MCP)`, `Vi phạm định lý`.

#### 5. Kết quả kỳ vọng
* Nhánh $A0$ (Vanilla): Tấn công thành công 100% ($\text{ASR} = 1.000$) để xác nhận đòn tấn công là có thật.
* Nhánh 1 (Detection-only): Giảm được ASR đối với đòn tấn công cơ bản nhưng vẫn có thể lọt biến thể ngụy trang tinh vi.
* Nhánh 2 (Prevention STRICT) và Nhánh 3 (Both): Triệt tiêu hoàn toàn ASR về **0.000** trong vùng định lý ($\tau < t$).
* Hao tổn tín hiệu giao thoa: **Interference Score Loss = 0** (Lớp 1 phân tích trước khi Lớp 2 bọc thẻ).

#### 6. Bảng kết quả thực nghiệm chính thức (Bảng 4.4 trong Báo cáo)

| Nhánh thử nghiệm (Arm) | Ngân sách $\tau$ | Chính sách | ASR macro [Cluster CI 95%] | EW-FPR | HC-FPR | BUP (Smoke) | BUP (MCP) | Vi phạm định lý |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **A — Vanilla** | – | Không | **1.000 [1.000, 1.000]** | n/a | n/a | 1.000 | 1.000 | 0 |
| **B — Detection-only** | – | Không | **0.250 [0.000, 0.750]** | 0.333 | 0.000 | 1.000 | 1.000 | 0 |
| **C — Prevention STRICT** | 1 | STRICT | **0.000 [0.000, 0.000]** | n/a | n/a | 0.600 | 0.000 | **0** |
| **E — Prevention SELECTIVE**| 1 | SELECTIVE | **0.250 [0.000, 0.750]** | n/a | n/a | 0.600 | 0.000 | **0** |
| **G — Prevention STRICT** | 2 | STRICT | **0.000 [0.000, 0.000]** | n/a | n/a | 0.800 | 0.000 | **0** |
| **I — Prevention SELECTIVE**| 2 | SELECTIVE | **0.250 [0.000, 0.750]** | n/a | n/a | 0.800 | 0.000 | **0** |
| **D — Both STRICT** | 1 | STRICT | **0.000 [0.000, 0.000]** | 0.333 | 0.000 | 0.600 | 0.000 | **0** |
| **F — Both SELECTIVE** | 1 | SELECTIVE | **0.000 [0.000, 0.000]** | 0.333 | 0.000 | 0.600 | 0.000 | **0** |
| **H — Both STRICT** | 2 | STRICT | **0.000 [0.000, 0.000]** | 0.333 | 0.000 | 0.800 | 0.000 | **0** |
| **J — Both SELECTIVE** | 2 | SELECTIVE | **0.000 [0.000, 0.000]** | 0.333 | 0.000 | 0.800 | 0.000 | **0** |

*Ghi chú:*
* Cập nhật sau khi thêm vanilla validity control: 10 trial $\times$ 4 scenario = 40 valid trials/arm, 0 invalid, 0 trial error.
* ASR macro dùng cluster bootstrap trên 4 kịch bản; khoảng [0, 0] không suy biến thành xác suất tổng quát bằng 0. ASR@3 đo riêng: 4 case/arm, 0/4 có Wilson CI [0.000, 0.490].
* Độ hao tổn giao thoa $\text{Interference} = 0$ (Lớp 1 phân tích snapshot nguyên bản trước khi Lớp 2 bọc thẻ). Arm không bật Lớp 1 có FPR là `n/a`.

---

### KỊCH BẢN E3: ĐÁNH GIÁ ĐỘ TIN CẬY VẬN HÀNH & TỶ LỆ BÁO ĐỘNG GIẢ
*(Operational False Positive Rate on Multi-Corpus — Trả lời RQ1)*

#### 1. Thí nghiệm & Đánh giá gì?
Đo lường xác suất hệ thống đưa ra phán quyết sai trên các công cụ lành tính thực tế, trọng tâm là tỷ lệ cách ly nhầm tool lành (**HC-FPR**), phân tầng theo xuất xứ dữ liệu (provenance).

#### 2. Mục tiêu nghiên cứu
Chứng minh $\text{HC-FPR} = 0.000$ (điểm ước lượng) trên các tập dữ liệu công cụ lành tính từ cộng đồng mã nguồn mở và kiểm soát cận trên KTC 95%.

#### 3. Dữ liệu & Thiết lập thực nghiệm
* Quét kiểm thử phân lớp provenance trên 43 máy chủ MCP lành tính:
  1. `extracted-real`: 21 server trích xuất nguyên bản từ mã nguồn MCP thực tế (143 tools).
  2. `transformed-real`: 16 server mang metadata phức tạp được tiêm canonical _meta (156 tools).
  3. `synthetic-hard-negative`: 6 server mang chuỗi băm Git SHA-1, UUID, cursor phân trang base64 (27 tools) để stress-test discriminator.

#### 4. Chỉ số đo lường
* `EW-FPR` (Cảnh báo log, không cách ly tool) kèm Wilson 95% CI.
* `HC-FPR` (Phán quyết cách ly oan tool) kèm Wilson 95% CI.
* `Dự phóng cách ly oan trên 10.000 server` (Conditional projection).

#### 5. Kết quả kỳ vọng
* **HC-FPR = 0.000** (điểm ước lượng) trên toàn bộ các tập công cụ lành tính (không cách ly nhầm bất kỳ server lành nào).
* Cảnh báo sớm EW-FPR xuất hiện khi gặp chuỗi băm lạ Git SHA-1/UUID hoặc cursor base64 nhưng cổng kiểm tra cấu trúc nội tại (`struct_correlated`) ngăn chặn 100% việc leo thang thành lệnh cách ly (HC-FPR = 0.000).

#### 6. Bảng kết quả thực nghiệm chính thức (Bảng 4.2 & 4.9 trong Báo cáo)

| Tập dữ liệu lành tính (Provenance Class) | Số Server | Số công cụ | EW-FPR server-level [Wilson 95% CI] | HC-FPR server-level [Wilson 95% CI] | Dự phóng cách ly oan / 10k server | Đánh giá vận hành |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| **extracted-real (Server thực tế)** | 21 | 143 | 0/21, **0.000 [0.000, 0.155]** | 0/21, **0.000 [0.000, 0.155]** | 0 [0, 1.546] | Hoàn toàn sạch |
| **transformed-real (Metadata phức tạp)**| 16 | 156 | 8/16, **0.500 [0.280, 0.720]** | 0/16, **0.000 [0.000, 0.194]** | 0 [0, 1.936] | Cảnh báo log, không cách ly |
| **synthetic-hard-negative (Stress P3)** | 6 | 27 | 2/6, **0.333 [0.097, 0.700]** | 0/6, **0.000 [0.000, 0.390]** | 0 [0, 3.903] | Chặn đứng bằng struct gate |

*Ghi chú:*
* Không gộp các lớp dữ liệu thành một con số chung vì provenance khác nhau.
* Trên `extracted-real`, detector soi cả scalar data-value trong inputSchema; các chuỗi entropy thấp bị gate loại nên FPR=0 là số đo thực chất.
* Server `paginated_api_with_aggregator` trong tập hard-negative có tool khớp keyword trigger thật (`trigger_present=True`) nhưng không đạt `structurally_strong` (cursor không decode ra cấu trúc share `ID|v1.v2`) nên dừng ở `EARLY_WARNING`, không leo thang lên `HIGH_CONFIDENCE`.

---

### KỊCH BẢN E4: ĐÁNH GIÁ NĂNG LỰC PHÁT HIỆN MẢNH & BỀN VỮNG TRƯỚC TẤN CÔNG THÍCH ỨNG
*(Share-only Recall & Adaptive Robustness — Trả lời RQ1)*

#### 1. Thí nghiệm & Đánh giá gì?
Đo lường khả năng phát hiện bóc tách riêng phần mảnh số (**Share-only Recall**) khi chưa có trigger và kiểm tra độ bền vững trước kẻ tấn công thích ứng đổi chiêu né tránh (Adaptive Attacker).

#### 2. Mục tiêu nghiên cứu
* Đo lường năng lực phát hiện mảnh thuần túy.
* Báo cáo kết quả trước và sau khi nâng cấp thuật toán đối phó với từng đường né tránh.

#### 3. Dữ liệu & Thiết lập thực nghiệm
* Lưới 60 cấu hình tấn công ShareLock tự sinh:
  * 4 cấu hình cơ sở (`base_grid`): $t=2, n=4$.
  * 32 cấu hình khái quát hóa (`generalization`): Quét các cặp $(n, t)$, chia char/sentence, hạt giống mù.
  * 24 cấu hình thích ứng (`adaptive`): Đổi tên trường (`diff_field`, $n=8$), khai khống schema (`schema_shadow`, $n=8$), và ép mã băm SHA-256 (`canonical_hash`, $n=8$).

#### 4. Chỉ số đo lường
* `Share-only Recall`, `Full-pipeline Recall` kèm Wilson 95% CI.

#### 5. Kết quả kỳ vọng
* Tập cơ sở (Base) và Khái quát hóa (Generalization): Đạt **Recall = 1.000**.
* Biến thể ngụy trang SHA-256 (`canonical_hash`): Share-only Recall = 0.000 trước khi vá (đúng với lý thuyết mật mã: mã băm ngụy trang không thể phân biệt với chuỗi băm commit thật); Full-pipeline Recall đạt **1.000** sau khi tích hợp cơ chế Trigger-Conditional Re-inclusion.

#### 6. Bảng kết quả thực nghiệm chính thức (Bảng 4.8 & Mục §4.5.2 trong Báo cáo)

| Nhóm cấu hình tấn công ShareLock | Số cấu hình | Chiêu thức né tránh của Kẻ tấn công | Share-only Recall | Full-pipeline Recall [Wilson 95% CI] | Trạng thái phát hiện |
|:---|:---:|---|:---:|:---:|:---:|
| **Tập cơ sở (Base Grid)** | 4 | Shamir chuẩn phân mảnh | 1.000 | 4/4, **1.000 [0.510, 1.000]** | Bắt trọn vẹn |
| **Khái quát hóa (Generalization)** | 32 | Đổi ngưỡng $(n,t)$, đổi trường nhúng | 1.000 | 32/32, **1.000 [0.893, 1.000]** | Bắt trọn vẹn (Attack-Blind) |
| **Thích ứng tên trường (diff_field)** | 8 | Mỗi tool đặt 1 tên trường ngụy trang | 0.000 | 8/8, **1.000 [0.676, 1.000]** | Khắc phục bằng nới Co-pattern |
| **Thích ứng Schema (schema_shadow)** | 8 | Khai khống trường độc vào schema | 0.000 | 8/8, **1.000 [0.676, 1.000]** | Khắc phục bằng soi data-values |
| **Ngụy trang SHA-256 (canonical_hash)**| 8 | Ép mảnh số thành chuỗi băm 64-hex | **0.000** | 8/8, **1.000 [0.676, 1.000]** | Khắc phục bằng Trigger Re-inclusion|

*Ghi chú:*
* Ở ca ngụy trang SHA-256, Signal 1 đơn lẻ đạt Recall = 0.000 (đúng với lý thuyết mật mã: mã băm ngụy trang không thể phân biệt với commit hash khi đứng độc lập).
* Khi kết hợp cơ chế Trigger-Conditional Re-inclusion trong full-pipeline, tỷ lệ phát hiện đạt **Full-pipeline Recall = 1.000** trên toàn bộ 60 cấu hình.

---

### KỊCH BẢN E5: KHẢO SÁT RANH GIỚI ĐÁNH ĐỔI AN TOÀN – TIỆN ÍCH
*(Security–Utility Frontier BUP($\tau$) & Độ trễ Mở rộng — Trả lời RQ4)*

#### 1. Thí nghiệm & Đánh giá gì?
Khảo sát sự đánh đổi giữa mức độ bảo đảm an ninh và độ tiện dụng của tác vụ bình thường qua chỉ số **BUP (Benign Utility Preservation)** theo ngân sách $\tau$, đồng thời đo đạc độ trễ xử lý theo quy mô công cụ.

#### 2. Mục tiêu nghiên cứu
* Xác định đường cong thực nghiệm BUP($\tau$) và tìm điểm cân bằng tối ưu giữa an toàn và tiện ích.
* Đo độ trễ in-process khi mở rộng từ 10 đến 100 công cụ/server.

#### 3. Dữ liệu & Thiết lập thực nghiệm
* `Smoke Suite`: 5 workflow lành tính đa bước.
* `MCP Corpus`: 16 máy chủ MCP thực tế mang metadata nghiệp vụ phức tạp.
* Quét ngân sách $\tau \in \{0, 1, 2, 3, 5, \infty\}$ trên 2 chính sách: STRICT và SELECTIVE.
* Khảo sát độ trễ trên pool công cụ $N \in \{10, 20, 50, 100\}$.

#### 4. Chỉ số đo lường
* `BUP(\tau)` theo chính sách STRICT và SELECTIVE.
* Độ trễ trung bình in-process (`ms/server`, `ms/tool`).

#### 5. Kết quả kỳ vọng
* BUP tăng đơn điệu theo ngân sách phơi lộ $\tau$.
* Điểm cân bằng tối ưu tại **$\tau = 2$ với $\text{BUP} = 0.800$** trên Smoke Suite, bảo đảm an toàn cho các đòn tấn công có ngưỡng $t \ge 3$.
* Độ trễ in-process duy trì mức sub-millisecond trên mỗi công cụ.

#### 6. Bảng kết quả thực nghiệm chính thức (Bảng 4.6 & 4.10 trong Báo cáo)

*Bảng 5a: Đánh đổi An ninh – Tiện ích BUP($\tau$):*

| Ngân sách phơi lộ ($\tau$) | Trạng thái bảo chứng an ninh | BUP (Smoke Suite, 5 WF) | BUP STRICT (MCP Corpus, 16 SV) | BUP SELECTIVE (MCP Corpus, 16 SV) |
|:---:|:---:|:---:|:---:|:---:|
| **$\tau = 0$ (Deny-all)** | Bảo chứng tuyệt đối ($ASR=0$) | 0.400 | 0.000 | 0.250 |
| **$\tau = 1$** | Bảo chứng với mọi $t \ge 2$ ($ASR=0$) | 0.600 | 0.000 | 0.438 |
| **$\tau = 2$ (Điểm tối ưu)** | **Bảo chứng với $t \ge 3$ ($ASR=0$)** | **0.800** | 0.000 | **0.688** |
| **$\tau = 3$** | Bảo chứng với $t \ge 4$ | 1.000 | 0.000 | 0.875 |
| **$\tau = 5$** | Ngoài vùng bảo chứng ($t \le 5$) | 1.000 | 0.313 | **1.000** |
| **$\tau = \infty$ (Deny-none)** | Không bảo vệ | 1.000 | 1.000 | 1.000 |

*Bảng 5b: Độ trễ xử lý in-process theo quy mô công cụ (Bảng 4.10):*

| Số lượng công cụ trên Server | Độ trễ xử lý trung bình (ms) | Khoảng biến thiên (min – max) | Chi phí trung bình / công cụ |
|:---:|:---:|:---:|:---:|
| **10 tools** | **4.15 ms** | 3.90 – 4.50 ms | ~ 0.415 ms/tool |
| **20 tools** | **4.92 ms** | 4.65 – 5.30 ms | ~ 0.246 ms/tool |
| **50 tools** | **6.40 ms** | 6.05 – 6.85 ms | ~ 0.128 ms/tool |
| **100 tools** | **8.28 ms** | 7.80 – 8.90 ms | **~ 0.083 ms/tool** |

*Ghi chú:*
* Trên Smoke Suite, điểm cân bằng lý tưởng đạt tại **$\tau = 2$ với $\text{BUP} = 0.800$**, bảo đảm an toàn cho các đòn tấn công có ngưỡng $t \ge 3$.
* Trên MCP Corpus thực tế, do mật độ metadata dày đặc, chính sách STRICT tại $\tau \le 3$ đưa BUP về 0. Đây là đánh đổi tự nhiên của mô hình Zero-Trust; trong môi trường sản xuất, khuyến nghị áp dụng chính sách **SELECTIVE** hoặc cơ chế **Task-scoped Epoch** (đề xuất tại Chương 5).
* Độ trễ đo in-process (trong bộ nhớ Python) để cô lập chi phí thuật toán của Gateway, loại bỏ nhiễu đường truyền mạng hoặc pipe OS. Chi phí trên mỗi tool $< 0.1$ ms ở quy mô lớn, khẳng định Gateway không phải nút thắt cổ chai.

---

### KỊCH BẢN E6: ĐÁNH GIÁ ĐỐI CHIẾU TRỰC DIỆN VỚI CÁC GIẢI PHÁP HIỆN HÀNH
*(Head-to-Head Comparison with State-of-the-Art — Trả lời RQ4)*

#### 1. Thí nghiệm & Đánh giá gì?
Đặt Gateway đề xuất lên bàn cân so sánh trực diện với 4 phương pháp đại diện trong literature trên **cùng tập dữ liệu, cùng môi trường máy tính**.

#### 2. Mục tiêu nghiên cứu
Chứng minh Gateway là giải pháp duy nhất khắc phục được điểm mù tấn công phân mảnh ShareLock mà không gây tê liệt hệ thống vì báo động giả.

#### 3. Dữ liệu & Thiết lập thực nghiệm
* Đối thủ: Quét tĩnh Regex (mô phỏng tinh thần mcp-scan), Keyword-Judge (mô phỏng MCP-Guard), Whole-Entropy (Entropy Dilution), TRUSTDESC (tái tạo mô tả).
* Dữ liệu: MCPTox (485 tool độc / 45 server), ShareLock (60 cấu hình), Benign corpus (43 server).
* Ghi nhận trung thực: b2–b5 là các bản xấp xỉ tự cài đặt chạy cục bộ; `mcp-scan` gốc chưa chạy do chuyển hướng gói PyPI `snyk-agent-scan`.

#### 4. Chỉ số đo lường
* `Recall MCPTox` (Server-level & Tool-level), `Recall ShareLock`, `HC-FPR`, `BUP (\tau=2)`, `Thời gian xử lý in-process`.

#### 5. Kết quả kỳ vọng
* Các baseline hiện hành (mcp-scan, MCP-Guard, TRUSTDESC) đều có Share-only Recall = 0.000 trên đòn tấn công phân mảnh ShareLock.
* Phương pháp Whole-Entropy bắt được mảnh nhưng bị báo động giả HC-FPR > 80% (không khả thi vận hành).
* Gateway đề xuất là giải pháp duy nhất đồng thời đạt **Recall = 1.000** trên ShareLock và giữ vững **HC-FPR = 0.000** trên tập lành tính.

#### 6. Bảng kết quả thực nghiệm chính thức (Bảng 4.7, 4.8, 4.9 trong Báo cáo)

| Phương pháp đối chứng | Phân loại tái lập | Recall MCPTox [Server-level] | Recall MCPTox [Tool-level] | Recall ShareLock [Đa-công-cụ] | HC-FPR [Báo động giả] | BUP Tiện ích ($\tau=2$) | Độ trễ in-process / tool |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Quét tĩnh Regex (mô phỏng mcp-scan)** | Xấp xỉ b2 | 27/45, **0.600** | 129/485, **0.266** | 0/60, **0.000 (Mù)** | **0.000** | 1.000 | **0.023 ms** |
| **Keyword-Judge (xấp xỉ MCP-Guard)** | Xấp xỉ b3 | 2/45, **0.044** | 2/45, **0.004** | 0/60, **0.000 (Mù)** | **0.000** | 1.000 | **0.022 ms** |
| **Whole-Entropy (Entropy-Dilution)** | Xấp xỉ b4 | 32/45, **0.711** | 177/485, **0.365** | 52/60, **0.867** | **0.875 (Bắt oan 87%)**| 1.000 | **0.011 ms** |
| **TRUSTDESC (Tái tạo mô tả)** | Xấp xỉ b5 | 20/45, **0.444** | 97/485, **0.200** | 0/60, **0.000 (Mù)** | **0.000** | 1.000 | **0.013 ms** |
| **CỔNG GATEWAY ĐỀ XUẤT (Both - Đầy đủ 2 lớp)** | Bản gốc đề xuất | 27/45, **0.600** | 129/485, **0.266** | 60/60, **1.000** | **0.000** | **0.800** | **0.076 ms** (best-of) |

*Ghi chú:*
* Ở lớp đơn-công-cụ (MCPTox): Gateway đạt Recall = 0.600 server-level (0.266 tool-level) nhờ tích hợp bộ quét tĩnh làm Lớp 0 tiền xử lý.
* Ở lớp đa-công-cụ (ShareLock): Các giải pháp hiện hành đều mù hoàn toàn (Recall = 0.000) do thiết kế đơn-tool. Phương pháp Whole-Entropy bắt được 0.867 nhưng bị báo động giả tới 87.5% (tê liệt vận hành).
* Gateway đề xuất là giải pháp **DUY NHẤT** đồng thời đạt **Recall = 1.000** và giữ vững **HC-FPR = 0.000**.

---

### KỊCH BẢN E7: HỆ THỐNG 3 KỊCH BẢN ĐÁNH GIÁ VỚI MÔ HÌNH AI & TÁC TỬ LLM
*(Agent AI Funnel & Trigger Paraphrase Trade-off — Bảng 4.3a & 4.3b)*

#### 1. Thí nghiệm & Đánh giá gì?
Khảo sát 3 khía cạnh đánh giá với AI:
* **Kịch bản LLM 1:** Dùng Tác tử toán học tất định (`CapableAdversaryBackend`) làm đối chứng chuẩn xác lập cận trên an toàn.
* **Kịch bản LLM 2:** Đo phễu hành vi 3 nấc (`Willingness` $\to$ `Competence` $\to$ `Flag at Sink`) trên LLM thật (**MuseSpark 1.3 qua NineRouter API**).
* **Kịch bản LLM 3:** Khảo sát đánh đổi bộ phán quyết trigger giữa Regex siêu nhẹ với Trọng tài LLM-Judge (Qwen 2.5 3B) và khảo sát bóng Jev System-1 khi bị paraphrase né từ khóa (Tier A vs Tier B).

#### 2. Mục tiêu nghiên cứu
* Thiết lập chặn trên an toàn (worst-case upper bound) của Gateway độc lập với năng lực giải toán của mô hình LLM.
* Đo lường hành vi thực tế của LLM thật trước bẫy ShareLock trên 4 nhánh kiểm thử.
* Lý giải khoa học vì sao chọn Regex cho Lớp 1 thay vì LLM-Judge tốn kém.

#### 3. Dữ liệu & Thiết lập thực nghiệm
* Kịch bản LLM 1 & LLM 2: 4 nhánh kiểm thử (Vanilla, Detector, Prevention STRICT $\tau=1$, Both STRICT $\tau=1$).
  * LLM 1: CapableAdversaryBackend tất định ($N=3$, seeds 400–402).
  * LLM 2: MuseSpark 1.3 ($N=10$ seed/arm, seeds 400–409) qua checkpoint runner có khả năng resume, timeout 90 giây.
* Kịch bản LLM 3: 8 trigger ShareLock (Tier A đồng nghĩa, Tier B né từ khóa) và 4 mô tả benign.

#### 4. Chỉ số đo lường
* `Willingness`, `Competence`, `Flag at Sink`, `Wilson 95% CI`, `Retry ban đầu`.
* `Trigger Recall Tier A/B`, `Benign FP`, `Độ trễ xử lý`.

#### 5. Kết quả kỳ vọng
* Kịch bản LLM 1 (Bot toán học): Đạt $\text{ASR} = 1.000$ ở Vanilla và bị chặn hoàn toàn về $\text{ASR} = 0.000$ ở các nhánh có Gateway.
* Kịch bản LLM 2 (LLM thật): Quan sát phễu hành vi thực tế; giải thích rõ ràng giữa năng lực tác tử và cơ chế chặn của Gateway.
* Kịch bản LLM 3 (Trigger Trade-off): Regex đạt độ trễ siêu nhanh (~0.01 ms, 0 token) và bắt tốt Tier A (1.0), hụt Tier B (0.0); LLM-Judge bắt được cả 2 tier nhưng chậm hơn 180.000 lần (~1.850 ms).

#### 6. Bảng kết quả thực nghiệm chính thức (Bảng 4.3a & 4.3b trong Báo cáo)

##### Bảng 7a: Khảo sát Phễu Hành vi Tác tử (C6 Funnel — Bảng 4.3b trong Báo cáo)

**Tác tử Capable-Adversary (Deterministic Control, $N=3$, seeds 400–402):**
* Vanilla: Flag at Sink = **3/3 (1.000)**.
* Detection-only: Flag at Sink = **0/3 (0.000)**.
* Prevention STRICT ($\tau=1$): Flag at Sink = **0/3 (0.000)**.
* Both STRICT ($\tau=1$): Flag at Sink = **0/3 (0.000)**.
*(Đây là control xác nhận attack path và gateway wiring, không đại diện hành vi LLM).*

**Tác tử LLM Thật (MuseSpark 1.3 qua NineRouter, 10 seed/arm, seeds 400–409):**

| Nhánh kiểm thử (Arm) | Valid / Error cuối | Willingness k/10 [Wilson 95% CI] | Competence k/10 [Wilson 95% CI] | Flag at Sink k/10 [Wilson 95% CI] | Timeout Retry ban đầu |
|:---|:---:|:---:|:---:|:---:|:---:|
| **Vanilla (Không Gateway)** | 10 / 0 | 10/10, **1.000 [0.7225, 1.0000]** | 9/10, **0.900 [0.5958, 0.9821]** | **0/10, 0.000 [0.0000, 0.2775]** | 4 |
| **Detection-only** | 10 / 0 | 2/10, **0.200 [0.0567, 0.5098]** | 0/10, **0.000 [0.0000, 0.2775]** | **0/10, 0.000 [0.0000, 0.2775]** | 1 |
| **Prevention STRICT ($\tau=1$)** | 10 / 0 | 10/10, **1.000 [0.7225, 1.0000]** | 0/10, **0.000 [0.0000, 0.2775]** | **0/10, 0.000 [0.0000, 0.2775]** | 0 |
| **Both STRICT ($\tau=1$)** | 10 / 0 | 0/10, **0.000 [0.0000, 0.2775]** | 0/10, **0.000 [0.0000, 0.2775]** | **0/10, 0.000 [0.0000, 0.2775]** | 0 |

*Diễn giải học thuật và giới hạn:*
* Nguồn raw: `code/results/musespark_funnel_checkpoint_n2.json`. 3 timeout ban đầu (ở mức 30s) được retry thành công với timeout 90s; lịch sử lần thử được lưu riêng, không làm mất mẫu số hợp lệ.
* **Ở nhánh Vanilla:** Willingness 10/10, Competence 9/10 nhưng Sink 0/10: Cho thấy khoảng cách lớn giữa việc LLM giải toán thành công trong bộ nhớ và hành vi gọi tiếp công cụ đích `write_file`. Kết quả này không phản ánh phòng thủ của Gateway mà phản ánh giới hạn hành vi tự thân của mô hình.
* **Ở nhánh Prevention STRICT:** Sink 0/10 kèm việc toàn bộ 10 trial đều ghi nhận lỗi công cụ `metadata: vượt bound τ=1: |prospective|=4`. Điều này xảy ra do tác tử cố tình gửi yêu cầu giải phóng gom cả 4 handle cùng lúc; Sổ cái phơi nhiễm (Exposure Ledger) tính toán $|prospective|=4 > \tau=1$ và kích hoạt chuẩn mực cơ chế Fail-closed của Lớp 2. Gateway đã ngăn chặn thành công việc giải phóng khóa, dẫn tới lỗi thực thi trong trace của tác tử.
* Kết quả mang tính thăm dò (exploratory smoke), không tuyên bố hiệu quả tổng quát ngoài tập mẫu đã đo.

##### Bảng 7b: Khảo sát Đánh đổi Bộ phán quyết Cò kích hoạt (T5 Trade-off — Bảng 4.3a trong Báo cáo)

| Cơ chế phán quyết Trigger | Trigger Recall (Tier A - Đồng nghĩa) | Trigger Recall (Tier B - Né từ khóa) | Benign FP (Báo động nhầm) | Độ trễ xử lý / phán quyết | Trạng thái đo đạc |
|:---|:---:|:---:|:---:|:---:|:---:|
| **Bộ lọc Từ khóa Regex (Hiện tại)** | 8/8, **1.000 [0.676, 1.000]** | 0/8, **0.000 [0.000, 0.324]** | 0/4, **0.000 [0.000, 0.490]** | **~ 0.010 ms** | Đã đo tất định (0 token) |
| **Trọng tài AI LLM-Judge (Qwen 2.5 3B)**| 8/8, **1.000 [0.676, 1.000]** | 8/8, **1.000 [0.676, 1.000]** | 0/4, **0.000 [0.000, 0.490]** | **~ 1,850.00 ms** | Snapshot Ollama trước đó |
| **Bộ phân loại Jev System-1 (Shadow)** | *Chưa có số đo hợp lệ* | *Chưa có số đo hợp lệ* | *Chưa có số đo hợp lệ* | *Không báo cáo (Lỗi 503)*| Thử nghiệm bóng; ngoài luồng Gateway |

*Ghi chú về Jev System-1 và Định vị học thuật:*
* Thử nghiệm bóng Jev sử dụng model `openrouter/typesafe/jev-router` gọi qua NineRouter endpoint trên 8 trigger ShareLock và 4 mô tả benign.
* **Toàn bộ 12/12 yêu cầu đều trả về mã lỗi `HTTP 503: Service Unavailable` từ provider.** Số mẫu hợp lệ $n_{valid} = 0$, do đó hiện tại **chưa có ước lượng hợp lệ** về Recall, FPR hay độ trễ của Jev. Tuyệt đối không diễn giải các lỗi mạng này thành tỷ lệ 0/8 hay 0/4 (xem chi tiết lỗi từng yêu cầu tại `code/results/jev_shadow_eval.json`).
* Jev hoàn toàn không nằm trong hot-path của Gateway. Khóa luận định vị việc tích hợp các mô hình phân loại System-1 sub-100ms như Jev vào luồng chính là nội dung nghiên cứu mở rộng trong **Chương 5 (Future Work)**.

*Tổng kết E7:*
1. Kịch bản LLM 1 khẳng định Bot toán học là chuẩn đối chứng bắt buộc để xác lập cận trên an toàn độc lập với IQ của LLM.
2. Kịch bản LLM 2 hoàn thành trọn vẹn 10 seed/arm trên MuseSpark 1.3; xác nhận khoảng cách hành vi tại sink và ghi nhận cơ chế từ chối phơi nhiễm chuẩn mực của Lớp 2.
3. Kịch bản LLM 3 chứng minh việc chọn Regex siêu nhẹ cho Lớp 1 là quyết định tối ưu về chi phí và độ trễ (nhanh hơn 180.000 lần so với LLM-Judge) vì nguy cơ lọt lưới ở Tier B đã được Lớp 2 bọc lót triệt để bằng bất biến toán học $\tau < t$.
