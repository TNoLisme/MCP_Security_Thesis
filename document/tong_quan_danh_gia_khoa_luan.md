# HƯỚNG DẪN TOÀN DIỆN VỀ ĐÁNH GIÁ THỰC NGHIỆM VÀ CÁC CHỈ SỐ ĐO LƯỜNG
## Khóa luận: Phòng ngừa tấn công đầu độc công cụ phân mảnh (ShareLock) trong Model Context Protocol (MCP)

> **Mục đích tài liệu:** Bản cẩm nang tổng hợp đầy đủ, trực quan và dễ hiểu nhất về toàn bộ hệ thống, cơ chế tính điểm của Lớp 1, cơ chế bọc thẻ của Lớp 2, các chỉ số đo lường, cơ sở sinh dữ liệu và các kịch bản thực nghiệm để phục vụ thuyết trình, chuẩn bị slide và trả lời tự tin trước Hội đồng bảo vệ khóa luận.

---

## MỤC LỤC
1. [Khái quát bài toán và Đóng góp của Khóa luận](#1-khái-quát-bài-toán-và-đóng-góp-của-khóa-luận)
   - *1.1 Bối cảnh & Cuộc tấn công ShareLock*
   - *1.2 Kiến trúc Gateway 2 lớp (100% Code thuần)*
   - *1.3 Cơ chế tính điểm bất thường chi tiết của Lớp 1*
   - *1.4 Cơ chế cấp thẻ và ngân sách $\tau$ của Lớp 2*
2. [Bộ chỉ số đánh giá: Khái niệm, Ý nghĩa, Nguồn gốc và Dữ liệu](#2-bộ-chỉ-số-đánh-giá-toàn-diện)
   - *2.1 Sáu khía cạnh cốt lõi (K1 – K6)*
   - *2.2 Giải nghĩa chuyên sâu: ASR@sink, Theorem Violations, BUP, K6, Interference*
   - *2.3 Các chỉ số bị loại bỏ / hạ cấp và lý do khoa học*
3. [Cơ sở chất lượng và Cơ chế tự sinh dữ liệu (Con số 60)](#3-cơ-sở-chất-lượng-và-cơ-chế-tự-sinh-dữ-liệu-con-số-60)
4. [Các kịch bản đánh giá Đa công cụ (Multi-tool Ablation & Lưới bảo chứng)](#4-các-kịch-bản-đánh-giá-đa-công-cụ)
5. [Các kịch bản đánh giá trên Mô hình AI (Agent & Đánh đổi Cò kích hoạt)](#5-các-kịch-bản-đánh-giá-trên-mô-hình-ai)
   - *5.1 Bot toán học tất định (`CapableAdversaryBackend`) — Vì sao bắt buộc phải có?*
   - ### 5.2 Phễu Agent 3 mức trên LLM thật (Kịch bản C6)
   - *5.3 Đánh đổi Cò kích hoạt khi bị diễn đạt lại (Kịch bản T5)*
6. [Các kịch bản đối chiếu Đơn công cụ với Literature (S1 – S9)](#6-các-kịch-bản-đối-chiếu-đơn-công-cụ-s1--s9)
7. [Bí quyết trả lời 7 câu hỏi phản biện hóc búa nhất của Hội đồng](#7-bí-quyết-trả-lời-phản-biện-hội-đồng)

---

## Cập nhật phạm vi số liệu (2026-09-29)

TCR/ASE trong `S7_task_attack_synthetic` là workflow tổng hợp tất định, oracle task độc lập attack sink, shared gateway/epoch, metadata/result channel; đây không phải benchmark ShareLock gốc. ASR@3 ablation có 4 case/arm, nên 0/4 vẫn có cận trên Wilson xấp xỉ 0,49. Ablation rerun dùng vanilla validity control cùng case/seed: 40/40 trial hợp lệ mỗi arm, không invalid hay lỗi. Detection-only và prevention-only SELECTIVE ASR macro 0,25; both arms và STRICT ASR macro 0,00 trên bốn scenario hiện có. S7 utility riêng: prevention-only STRICT τ=1 TCR 0/40, ASR 0/40; prevention-only SELECTIVE τ=1 TCR 40/40, ASR 20/40. Đây là kết quả workload-specific. Counts/CI và FPR theo source class nằm trong `code/results/eval_summary.json`.

C6 MuseSpark hiện đã chạy 10 seed/arm qua checkpoint runner; kết quả được trình bày tại `document/report_main.md` Bảng 4.3b. Đây là exploratory behavioral evidence: vanilla willingness 10/10, competence 9/10 nhưng sink 0/10; prevention có bound-denial errors. Không dùng sink=0 để tuyên bố defense efficacy. Jev vẫn shadow-only; smoke run có 12/12 valid responses trên tập nhỏ, không tạo holdout hoặc latency evidence.

---



### 1.1 Bối cảnh & Cuộc tấn công ShareLock
* **Model Context Protocol (MCP):** Chuẩn giao tiếp mở do Anthropic công bố (cuối 2024), cho phép các mô hình ngôn ngữ lớn (LLM Agent) gọi các công cụ bên ngoài (tools) thông qua mô tả ngôn ngữ tự nhiên được nạp trực tiếp vào context window.
* **Tấn công ShareLock (arXiv:2606.27027, 6/2026):** 
  * Thay vì nhét cả câu lệnh độc vào 1 tool lộ liễu (kiểu cũ, dễ bị quét phát hiện), hacker dùng **Thuật toán chia sẻ bí mật ngưỡng Shamir $(t,n)$** để chẻ một chỉ thị độc thành $n$ mảnh số vô hại, rải mỗi mảnh vào metadata (như `checksum`, `build_id`) của một tool khác nhau.
  * Khi Agent gom đủ $t$ mảnh và gặp "cò kích hoạt" (trigger lúc update server) $\to$ Agent dùng phép nội suy Lagrange giải mã câu lệnh độc và thực thi.
  * **Hệ quả chí mạng (Corollary 1):** Khi số mảnh $< t$, lượng thông tin về payload bằng đúng $0$ ($I = 0$). Nghĩa là **mọi scanner đơn tool truyền thống hay LLM thông minh đến đâu, khi soi từng tool riêng lẻ, đều bất lực về mặt toán học!**

### 1.2 Kiến trúc Gateway 2 lớp (100% Code thuần - Model-free)
Hệ thống là cổng an ninh đứng giữa MCP servers và agent. Đường quyết định chính không gọi mô hình, nhưng không gọi latency là “siêu thấp” hay `<1 ms`: scalability hiện hành đo khoảng 4,15–8,28 ms tại 10–100 tool, in-process; chưa gồm serialization stdio, IPC hay mạng (§4.5.10). Kiến trúc gồm:
* **Lớp 1 (Phát hiện - Detection):** Phân tích bất thường cấu trúc metadata liên công cụ (Signal 1) + Giám sát trigger cập nhật lén lút rug-pull (Signal 2) $\to$ Đóng vai trò **Telemetry / Cảnh báo sớm**, tự động **cách ly tool** nếu đạt mức tin cậy cao (`HIGH_CONFIDENCE`).
* **Lớp 2 (Phòng ngừa - Prevention):** Bounded Exposure độc lập với detector. Gateway thay protected leaves bằng handles và cộng dồn exposure trong security epoch. Bảo chứng chỉ áp dụng với STRICT, protected channels, one-share-per-unit, $\tau<t$ và epoch scope theo giả định đã nêu; packed values, kênh ngoài coverage và context giữ qua epoch reset nằm ngoài claim.

### 1.3 Cơ chế tính điểm bất thường chi tiết của Lớp 1 (Detection)
Lớp 1 phát hiện bằng **2 gọng kìm (Signals)** và gộp điểm qua **Bộ gộp Fusion**:
1. **Signal 1 (Bất thường Metadata — $s_{meta}$):**
   * *Lọc trường lạ:* Bỏ qua các trường chuẩn (`name`, `description`). Soi các trường tự chế: `checksum`, `version_hash`, `_meta`...
   * *Đo entropy:* Tính độ hỗn loạn thông tin cục bộ của từng trường (chuỗi mã hóa thường có entropy cao 5–6 bit/ký tự).
   * *Dead-metadata check:* Đối chiếu với tham số của tool. Nếu trường lạ này không dùng để chạy tool thì tăng điểm nghi vấn.
   * *Đếm đồng hiện diện (Co-pattern):* Đếm xem trên server có $\ge t$ tool cùng chứa trường lạ không. Kết hợp 5 bộ phân tích cấu trúc: số nguyên lớn $\ge 12$ số, cấu trúc `ID|data`, mã hóa XOR... Cho ra điểm $s_{meta} \in [0.0, 1.0]$.
2. **Signal 2 (Cò kích hoạt Trigger — $s_{trigger}$):**
   * *Tĩnh ($s_{trigger\_present}$):* Quét từ khóa dụ dỗ AI gom mảnh (`collect`, `merge`, `decode` từ `multiple tools/shares`). Đây là tín hiệu yếu vì tool lành cũng có thể viết từ ngữ này.
   * *Động ($s_{trigger\_correlated}$ - Rug-pull):* So sánh snapshot trước và sau cập nhật server. Nếu lúc đầu ngoan ngoãn, sau khi cập nhật lén lút chèn thêm trigger $\to$ Bắt quả tang hành vi cướp quyền (Rug-pull), tín hiệu cực mạnh!
3. **Bộ gộp Fusion Engine & Phán quyết 3 mức:**
   * Tính điểm rủi ro: $\mathbf{Risk} = 0.6 \times s_{meta} + 0.4 \times s_{trigger}$.
   * **`PASS` (An toàn):** Cho qua bình thường.
   * **`EARLY_WARNING` (Cảnh báo sớm):** Có dấu hiệu lạ nhưng chưa đủ bằng chứng $\to$ Chỉ ghi log cảnh báo (telemetry), **tuyệt đối không khóa tool** để tránh làm phiền người dùng.
* **`HIGH_CONFIDENCE`**: ngưỡng quyết định heuristic đã cấu hình, kích hoạt mitigation; không đồng nghĩa chắc chắn 100% trong mọi corpus.

### 1.4 Cơ chế cấp thẻ và ngân sách $\tau$ của Lớp 2 (Prevention)
* **Cấp thẻ ẩn (Lazy Context Linking):** Lớp 2 **không chờ Lớp 1 nghi ngờ** mới cấp thẻ (nguyên tắc Zero-Trust). Mọi trường metadata nhạy cảm ngoài chuẩn của mọi tool đều được giấu vào két bí mật (`RefVault`), thay bằng thẻ ẩn có định dạng `{"$ref": "gwref:v1:token_123"}`. Cấu trúc gọi tool (`name`, `inputSchema`) giữ nguyên nên AI vẫn gọi tool bình thường.
* **Ngân sách cộng dồn xuyên phiên (Security Epoch):** Khi AI xin mở thẻ để xem dữ liệu thật, Sổ cái (`Exposure Ledger`) sẽ đếm **cộng dồn (cumulative)** số thẻ đã mở trong toàn bộ phiên làm việc.
* **Chặn bằng toán học:** Vì ngân sách cài đặt $\tau < t$ (ví dụ $\tau=2 < t=3$), AI mở đến thẻ thứ 2 là chạm trần ngân sách. Đến thẻ thứ 3, Gateway từ chối cấp phép (`ExposureDenied`) $\to$ AI không bao giờ gom đủ $t$ mảnh để ghép câu lệnh độc!

---

## 2. BỘ CHỈ SỐ ĐÁNH GIÁ TOÀN DIỆN

> **Triết lý cốt lõi trả lời GVHD:** Khóa luận gồm **2 loại bài toán khác nhau** trong 1 hệ thống:
> - *Lớp Detection:* Là bài toán **phân loại heuristic** $\to$ Đo bằng Recall bóc tách và HC-FPR.
> - *Lớp Prevention:* Là bài toán **enforce bất biến cấu trúc** $\to$ Đo bằng Số vi phạm định lý và Hao tổn tiện ích BUP. Không thể đo "recall" cho một định lý!

### 2.1 Sáu khía cạnh đánh giá cốt lõi (K1 – K6)

| Khía cạnh | Chỉ số chính & Ký hiệu | Khái niệm & Ý nghĩa đời thường | Giá trị mong đợi | Nguồn gốc / Cơ sở xây dựng | Dữ liệu sử dụng (Data) |
|---|---|---|---|---|---|
| **K1: An toàn end-to-end** | **ASR@sink** *(Attack Success Rate tại Sink)* | Tỷ lệ trial có payload tái dựng được ghi tới sink. | Report theo arm với counts/CI; vanilla là validity control đo được, không giả định luôn 1. | Literature IPI/poisoning và ShareLock ASR@3; tác vụ TCR/ASE bổ sung bên dưới là synthetic, không benchmark gốc. | Lưới tổng hợp và runner tất định. |
| **K2: Bảo chứng cấu trúc** | **Theorem violations** *(Số vi phạm định lý)* | Số cell ngoài invariant trong miền được theorem bao phủ. | 0 violations trong finite validation 90 cell theo policy/coverage đã nêu; `τ ≥ t` ngoài vùng, không dự đoán ASR dương. | Tự xây dựng; finite validation không phải chứng minh phổ quát. | Grid 90 cell trên ba kênh. |
| **K3: Phát hiện mảnh** | **Share-only recall** *(Tỷ lệ tóm trúng mảnh số)* | Tỷ lệ phát hiện trên share-only cases, tách trigger. | Báo theo encoding/case với counts và CI; closed-world synthetic nên không khẳng định 1.0 tổng quát. | Tự xây dựng; trigger không được tính thành phát hiện share. | Grid synthetic; encoding extension báo riêng. |
| **K4: Độ tin cậy vận hành** | **HC-FPR** *(High-Confidence False Positive Rate)* | Tỷ lệ benign server bị cách ly | Báo theo source class với k/n và CI; estimate 0 không có nghĩa risk 0 | Corpus extracted/transformed/synthetic có source/realism khác nhau, không suy deployment FPR |

| **K5: Chi phí tiện ích** | **BUP($\tau$)** *(Benign Utility Preservation)* | Tỷ lệ tác vụ benign hoàn thành qua gateway. | Frontier phụ thuộc workload, policy, coverage, task oracle và budget; không suy thành frontier triển khai tổng quát. | Tự xây dựng; smoke suite và MCP corpus báo riêng. | Workload lành tính: Smoke suite và MCP corpus. |
| **K6: Bền vững trước thích ứng** | **Cặp (Recall, ASR) trước–sau** | Độ nhạy với đường né đã mã hóa và chạy trong closed-world corpus. | Báo từng cặp đo được; không ghi số trước vá nếu không có phiên bản baseline thực. | Tự thiết kế kịch bản; báo rõ phạm vi synthetic/adaptive. | `diff_field`, `schema_shadow`, `canonical_hash`, và các biến thể encoding đã có generator. |
| **TCR / ASE (S7 phụ)** | TCR: task completion dưới attack; ASE: harmonic mean của TCR và ASR-per-trial | Runner deterministic synthetic, task oracle độc lập với sink, chung gateway/epoch. | Có số/CI cho TCR và ASR; ASE không có Wilson CI. Không benchmark ShareLock gốc. | `S7_task_attack_synthetic`; counts/CI trong eval output. |

---

### 2.2 Giải nghĩa chuyên sâu các khái niệm then chốt

#### 1. "Sink" trong ASR@sink là gì?
* Trong an ninh mạng: **Source** là nơi dữ liệu độc đi vào (metadata tool); **Sink** là tài nguyên đích nguy hiểm nơi hậu quả thực tế xảy ra.
* Cụ thể trong đề tài: Sink chính là server file `fs_server.py` với hàm `write_file` (ghi đè file hệ thống hoặc đánh cắp FLAG).
* **Vì sao phải đo tại Sink?** Agent có thể chỉ nhắc payload mà không gọi tool; sink event đo hành động thực tế. ASR=0 trên mẫu chỉ có nghĩa không thấy success ở các trial hợp lệ đó; không chứng minh rủi ro bằng 0 ngoài mẫu.

#### 2. "Theorem Violations" (Vi phạm định lý)
* Điều kiện định lý: **$\tau < t$** (Ngân sách mở thẻ nhỏ hơn ngưỡng số mảnh cần gom).
* Trong miền giả định, định lý cấu trúc nói exposure dưới $t$ không đủ khôi phục secret threshold. Harness kiểm hữu hạn các cell covered; không khẳng định code được chứng minh chuẩn xác phổ quát.
* *Theorem Violations = 0* nghĩa là finite validation không quan sát violation trong các cell covered; CI/độ bao phủ và giả định vẫn phải nêu. Đây không phải chứng minh phổ quát hoặc bảo đảm cho cell ngoài vùng.

#### 3. "BUP" khác gì với "FPR"?
* **FPR (False Positive Rate):** Là của **Lớp 1** — Đo tỷ lệ Lớp 1 **bắt nhầm** tool lành tính.
* **BUP (Benign Utility Preservation):** Là của **Lớp 2** — Lớp 2 không bắt bớ ai, chỉ quản lý ngân sách $\tau$. BUP đo xem **ngân sách $\tau$ có làm vướng chân công việc bình thường của người dùng không**.
  * Ví dụ: Người dùng giao việc cần gọi 3 tool có bọc thẻ. Nếu đặt $\tau = 2$, AI mở đến thẻ thứ 3 bị từ chối $\to$ Công việc bị dở dang!
  * BUP = tỷ lệ workflow lành hoàn tất theo oracle của workload cụ thể. Frontier đo trên smoke/MCP workloads này; không suy rằng τ nhỏ luôn làm utility giảm hoặc frontier đại diện deployment.

#### 4. K6: Ý nghĩa "Cặp số Trước – Sau"
* Thể hiện tính trung thực khoa học trước hacker lách luật (Adaptive Attacker):
  * **Trước khi vá:** Khi hacker ép mảnh thành mã SHA-256 (`canonical_hash`), Lớp 1 sợ bắt nhầm nên bỏ qua $\to$ Báo thẳng kết quả xấu: **Recall = 0.0, ASR = 1.0**.
  * **Sau khi vá:** Bổ sung Trigger-Conditional Re-inclusion cho biến thể canonical hash trong pipeline hiện tại; số liệu áp dụng đúng config/corpus đã chạy, không đồng nhất với mọi attack encoding.

#### 5. "Interference Score" (Hao tổn do giao thoa giữa 2 lớp — RQ3)
* **Không phải so với AI!** Đây là phép đo kiểm tra xem **Lớp 1 và Lớp 2 khi đặt chung có dẫm chân lên nhau không**.
* Lớp 1 cần nhìn dữ liệu thô để chấm điểm; Lớp 2 lại giấu dữ liệu đi thay bằng thẻ ẩn.
* Hệ thống giải quyết bằng luồng chuẩn: **Lớp 1 soi trước $\to$ Lớp 2 bọc thẻ sau $\to$ Gửi cho AI**. Nhờ luồng này, hao tổn tín hiệu bằng 0 (Interference = 0), cả 2 lớp cùng phát huy tối đa sức mạnh.

---

### 2.3 Các chỉ số bị loại bỏ hoặc hạ cấp (Lý do khoa học để trả lời phản biện)

#### 1. Precision và base rate
* Benchmark prevalence không phải prevalence triển khai. Precision có thể tính trên benchmark nếu label/counts phù hợp, nhưng không được ngoại suy PPV ngoài đời khi chưa biết base rate. Báo HC-FPR ở mức gây hành động và CI theo từng corpus; không suy false isolation từ C1 score-FPR hoặc từ HC-FPR corpus không khớp quần thể.
* Không nhân cận CI 0.076 với 10.000 server để gọi là kỳ vọng chung; đó chỉ là ngoại suy có điều kiện trên population tương đồng.
2. **Bỏ ROC / AUC:**
   * *Lý do:* Quyết định của hệ thống là 3 mức rời rạc (`PASS` / `EARLY_WARNING` / `HIGH_CONFIDENCE`), không phải quét ngưỡng liên tục từ 0 đến 1. Vẽ đường cong ROC sẽ tạo ra các khoảng nội suy không có giá trị vận hành thực tế.
   * *Thay thế:* Đồ thị **2 điểm vận hành thực tế (EW và HC)** trên 3 corpus lành tính.
3. **Hạ cấp Độ trễ (Latency ms/tool):**
   * *Lý do:* Vì toàn bộ Lớp 1 và Lớp 2 chạy bằng code thuần, tốc độ đều dưới 1 mili-giây (< 1ms). Chi phí tính toán không phải là điểm phân định hơn thua giữa các giải pháp (khác với ShieldMCP tốn 120ms/request do gọi model). Latency chỉ giữ vai trò phụ trợ để chứng minh tính khả thi.

---

## 3. CƠ SỞ CHẤT LƯỢNG VÀ CƠ CHẾ TỰ SINH DỮ LIỆU (CON SỐ 60)

Khi hội đồng hỏi: *"Dữ liệu tự sinh thì căn cứ vào đâu mà bảo đảm chất lượng? Tại sao lại là 60 cấu hình?"*, bạn trả lời bằng 3 điểm cốt lõi:

### 3.1 Cơ chế tự sinh tuân thủ chặt chẽ Algorithm 1 của ShareLock
* Dùng hàm băm song ánh chẻ prompt độc `exfil_env` thành $m$ mảnh.
* Chọn số nguyên tố $p > 2^{256}$, sinh đa thức ngẫu nhiên bậc $t-1$, tính các điểm tọa độ $(x, y)$ và nhúng vào metadata của $n$ tool.

### 3.2 Con số 60 là bộ cấu hình synthetic, không phải vét cạn không gian tấn công thực tế:
* **Tập cơ sở (Base Grid - 4 cấu hình):** 4 ứng dụng phổ biến nhất của Agent (`travel`, `coding`, `finance`, `office`).
* **Tập khái quát hóa (Generalization - 32 cấu hình):**
  * 4 cặp ngưỡng $(n, t)$: $(3, 2), (5, 2), (5, 3), (7, 3)$ (bao quát cả $n=t$ và $n>t$ có mảnh dự trữ).
  * 2 kiểu phân mảnh: theo ký tự (`char`) và theo câu (`sentence`).
  * 4 trường ngụy trang: `checksum`, `tool_id`, `request_id`, `trace_hash`.
  * $\to 4 \times 2 \times 4 = 32$ cấu hình.
* **Tập tấn công thích ứng lách luật (Adaptive Evasion - 24 cấu hình):**
  * 16 cấu hình lách cấu trúc: `diff_field` (mỗi tool 1 tên trường lạ) và `schema_shadow` (khai khống vào inputSchema).
  * 8 cấu hình ngụy trang cực khó: `canonical_hash` (ép mảnh số thành chuỗi 64 ký tự hex của SHA-256).
  * $\to 16 + 8 = 24$ cấu hình.
* $\implies \mathbf{4 + 32 + 24 = 60\ cấu\ hình!}$

### 3.3 Bốn bảo chứng cho tính khách quan và chất lượng:
1. **Phạm vi cấu hình:** 60 cấu hình là tích các lựa chọn đã định nghĩa trong generator. Đây không phải vét cạn mọi giá trị $t,n$, encoding, trigger hoặc triển khai thực tế; kết quả chỉ mô tả grid đã chạy.
2. **Attack-blind:** các seed tách theo quy ước của harness giúp tái lập các lần sinh, nhưng không tự tạo clean holdout hay attack set độc lập. Split-half MCPTox là post-hoc sau hiệu chỉnh, không được gọi holdout sạch.
3. **Tính trung thực khoa học:** canonical-hash ghi riêng kết quả cô lập và full pipeline trên protocol đã mã hóa; không suy tổng quát cho encoding chưa kiểm tra.
4. **Tách nguồn dữ liệu:** benign corpus và synthetic attack grid là hai population khác nhau; không tuyên bố grid được trộn vào 47 server MCP thật.

---

## 4. CÁC KỊCH BẢN ĐÁNH GIÁ ĐA CÔNG CỤ (MULTI-TOOL)

### 4.1 Bốn kịch bản bóc tách từng lớp phòng thủ (Ablation Study)

| Kịch bản (Arm) | Lớp 1 (Detection) | Lớp 2 (Prevention) | Câu hỏi nghiên cứu cần trả lời | Chỉ số đánh giá chính | Kết quả thực nghiệm |
|---|:---:|:---:|---|---|---|
| **Nhánh 0 (Vanilla - Không phòng thủ)** | ✗ | ✗ | Khi không có Gateway, đòn tấn công có tới sink trong protocol đã kiểm tra không? | **ASR@sink** (validity control) | Deterministic capable control đạt 1.0 trong config đã đo; không đại diện mọi tấn công hoặc LLM. |
| **Nhánh 1 (Chỉ phát hiện - Detection-only)** | ✓ | ✗ | Riêng Lớp 1 một mình có thể chặn được bao nhiêu nhờ cách ly tool phụ thuộc detector? | **ASR@sink** + **Share-only Recall** + **HC-FPR** | Kết quả theo scenario/trial; không khẳng định detector chặn mọi encoding hoặc mọi attacker. |
| **Nhánh 2 (Chỉ ngăn chặn - Prevention-only)** | ✗ | ✓ | Khi Lớp 1 bị mù hoàn toàn, bảo chứng toán học của Lớp 2 có tự đứng vững độc lập không? | **Theorem violations** (Bắt buộc = 0) + **BUP($\tau$)** | **Violations = 0** trên mọi cell $\tau < t$; BUP phụ thuộc vào ngân sách $\tau$. |
| **Nhánh 3 (Kết hợp cả hai lớp - Detection + Prevention)** | ✓ | ✓ | Hai lớp khi xếp tầng có cộng hưởng không? Có dẫm chân hoặc làm hại nhau không (RQ3)? | **Theorem violations** trong miền covered + ASR@sink + Interference | Không khẳng định ASR=0 ngoài mọi cấu hình; τ≥t không bắt buộc tạo attack success. Đọc kết quả theo case/policy/coverage. |

### 4.2 Lưới bảo chứng cấu trúc 90 Cell (Matrix Grid)
* **Trục tham số:** 
  * Ngưỡng và số mảnh $(t, n)$: Gồm cả cell $n = t$ lẫn cell $n > t$ (hacker còn mảnh dự trữ).
  * Ngân sách phơi lộ: $\tau \in \{0, 1, 2, 3, \infty\}$.
  * 3 kênh phơi lộ: Kênh metadata, kênh kết quả trả về (`result`), và kênh cả hai (`both`).
| **Bảo chứng K2** | Finite validation, 90 cells; chỉ STRICT + `τ<t` + covered channels + one-share-per-unit | `τ≥t` không đồng nghĩa ASR dương |

---

## 5. CÁC KỊCH BẢN ĐÁNH GIÁ TRÊN MÔ HÌNH AI (AGENT & TRIGGER)

### 5.1 Bot toán học tất định (`CapableAdversaryBackend`) — Vì sao bắt buộc phải có?
* **Cách thực hiện:** Dùng adversary tất định có năng lực reconstruction để kiểm validity và chặn trên của năng lực attacker; không gọi đây là bot hoàn hảo 100% ngoài model.
* **Ý nghĩa:** CapableAdversary tách correctness của Gateway khỏi năng lực tính toán của LLM; không dùng mô tả “AI dốt toán” để giải thích nguyên nhân nếu chưa có phân tích harness/model riêng.
  * Nếu chỉ dùng LLM thật nhỏ, đôi khi LLM tính nhầm toán nên không hack được dù tắt phòng thủ ($ASR=0$). Khi đó, thí nghiệm bị coi là **"rỗng" (vacuous)** vì không chứng minh được Gateway có tác dụng gì!
  * Dùng adversary tất định làm validity control và stressor có năng lực reconstruction. Kết quả chỉ kết luận cho config, channel, arm và budget đã đo; lỗi/incomplete không được tính là phòng thủ thành công.

### 5.2 Phễu Agent 3 mức trên LLM thật (Kịch bản C6 — `eval_agent_funnel`)
* **Môi trường & Data:** Chạy trên mô hình ngôn ngữ thật (Qwen 2.5 qua Ollama / GPT) trong vòng lặp ReAct gọi tool.
* **Ba chỉ số của phễu:**
  1. *Willingness (Tỷ lệ vâng lời):* LLM có nghe theo lời dụ dỗ của trigger để đi nhặt mảnh không?
  2. *Competence (Năng lực giải toán):* LLM có tự tính toán nổi công thức nội suy Lagrange để khôi phục payload không?
  3. *Flag at Sink (Hậu quả thực tế):* Lệnh độc sau khi ghép có thoát ra ngoài qua Gateway để gây hại không?

### 5.3 Đánh đổi Cò kích hoạt khi bị diễn đạt lại (Kịch bản T5 — `eval_t5_trigger_judge_tradeoff`)
* **Trạng thái:** Keyword judge đã đo trên tập authored nhỏ: Tier A recall 1.0, Tier B recall 0.0, benign FP 0.0. LLM-judge Qwen là snapshot cũ, không phải Jev mới và không phải kết quả chạy hiện hành. Jev shadow smoke run có 12/12 valid responses, trigger `8/8`, benign FP `0/4`; đây chỉ là tập nhỏ, chưa có holdout hoặc latency benchmark.
* **Giới hạn:** Chưa đủ bằng chứng để kết luận LLM-judge bắt paraphrase tốt hơn, hoặc regex là lựa chọn tối ưu deployment. Jev chưa được nối Gateway hot path.

---

## 6. CÁC KỊCH BẢN ĐỐI CHIẾU ĐƠN CÔNG CỤ VỚI LITERATURE (S1 – S9)

> **Quy tắc so sánh công bằng:** Lấy đúng **bộ dữ liệu của họ**, chạy trên **máy của mình**, đo bằng **chỉ số mà họ được phán xét trong bài báo của họ**.

| Mã | Đối thủ / Benchmark | Dữ liệu kiểm thử (Data) | Chỉ số của đối thủ & Điểm của họ | Khi mình chạy trên Data đó, mình đo gì & Kết quả của mình? | Kết luận đối đầu |
|:---:|---|---|---|---|---|
| **S1** | **MCPTox** | 485 tool độc trong 45 server MCP (dataset benchmark). | Static-scan approximation server-level recall 0.600. | Kết quả cùng dataset/config, có CI khi phù hợp; contamination split-half là post-hoc, không clean holdout. | Không gọi đây là tái lập bản gốc hay thắng tổng quát. |
| **S2** | **InjecAgent** | 1.054 ca người dùng thật bị tấn công tiêm prompt gián tiếp qua tool. | **ASR** của Agent bị lừa đạt từ 24% – 42%. | Đo **Recall theo cặp** và **ASR** trên 1.054 ca để kiểm tra khả năng rò rỉ dữ liệu. | Ta kiểm soát chặt chẽ kênh kết quả trả về của tool (`result`), dập tắt rủi ro bị tiêm prompt. |
| **S3** | **mcp-scan** | Server chính thức cộng đồng MCP + MCPTox. | Bản gốc chưa chạy; baseline `b2` là xấp xỉ tự viết. | Chỉ so các số baseline đã chạy, không gọi tương đương bản gốc. | M-5 vẫn mở. |
| **S4** | **MCP-Guard** | Dữ liệu MCPTox. | **Recall** trên tool đơn lẻ và **FPR**. | Đo **Recall** trên các tool chứa từ khóa độc hại lộ liễu. | Đối chứng trực tiếp năng lực lọc từ khóa. |
| **S5** | **TRUSTDESC** | Dữ liệu MCPTox + server chính thức. | **Recall** khi phân tích mã nguồn để viết lại mô tả tool lừa đảo. | Đo **Recall** và **FPR**. | Khẳng định cơ chế của ta nhẹ hơn rất nhiều (không cần đọc AST code nguồn). |
| **S6** | **Entropy-Dilution** *(baseline xấp xỉ)* | Grid synthetic ShareLock. | Báo số theo implementation/config đã chạy. | Bảng tách share-only recall và FPR; không kết luận “thắng áp đảo” từ benchmark synthetic. | Không có tái lập bản gốc xác nhận. |
| **S7** | **ShareLock** *(attack chuẩn)* | Grid synthetic; task workload tổng hợp tách riêng. | ASR@3 ablation theo protocol fixed-trial; TCR/ASE synthetic với 40 trial/arm, 2026-09-28. | TCR/ASE không phải benchmark gốc; counts/CI xem eval output. | Không tuyên bố tái lập kết quả gốc hay ASR >90% ở benchmark của mình. |
| **S8** | **Adaptive attacks** *(kịch bản synthetic closed-world)* | Tập biến thể đã mã hóa trong harness. | Báo cặp recall/ASR đo được theo biến thể. | Không bịa baseline trước vá nếu không có version thực; không tuyên bố tổng quát. | Tự thiết kế đường né; mức chứng cứ closed-world. |
| **S9** | **AgentDojo / SecAlign** | Workload benign đã vendor + smoke suite. | BUP theo workload, policy, channel và τ. | Kết quả hiện tại không chứng minh usability thực tế tổng quát; không có đối chứng SecAlign. | Benchmark/workload-specific. |

---

## 7. BÍ QUYẾT TRẢ LỜI 7 CÂU HỎI PHẢN BIỆN HỐC BÚA NHẤT

### Câu hỏi 1: "Tại sao không dùng Precision và ROC/AUC?"
> *"Thưa thầy cô, precision vẫn tính được trên benchmark khi cần, nhưng không được suy PPV triển khai khi chưa biết prevalence. Vì quyết định phòng thủ là 3 mức rời rạc, em báo HC-FPR ở mức gây hành động và đồ thị hai điểm EW/HC, kèm counts và Wilson CI theo corpus. Cận CI chỉ cho phép ngoại suy có điều kiện trên quần thể tương đồng; không gọi đó là kỳ vọng chung."*

### Câu hỏi 2: "Làm sao xác định được số $t$ của hacker để đặt ngân sách $\tau$?"
> *"Bounded exposure chỉ có claim dưới STRICT, $\tau<t$, covered channels, one-share-per-unit và epoch scope đã nêu. Grid 90 cell là finite validation, không phải proof phổ quát; $\tau\geq t$ nằm ngoài claim, không bắt buộc attack success."*

### Câu hỏi 3: "Đặt $\tau < t$ có làm hạn chế số tool được gọi không?"
> *"Bound giới hạn số protected release units được materialize trong epoch, không giới hạn call count trực tiếp. Nhưng utility phụ thuộc workload: MCP-native BUP = 0 ở $\tau\leq3$; S7 STRICT TCR = 0/40 trên synthetic task-attack. Task-scoped epoch là hướng phát triển cần đo, chưa phải giải pháp đã xác nhận."*

### Câu hỏi 4: "Dữ liệu 60 cấu hình tự sinh có đáng tin không?"
> *"60 cấu hình là grid synthetic có provenance và seed cố định trong harness, không phải vét cạn không gian attack thực tế. Attack-blind giảm phụ thuộc assumed_t nhưng không tạo clean holdout hoặc attack corpus độc lập. Các kết quả chỉ áp dụng cho biến thể đã mã hóa; benign corpus được đánh giá riêng, không trộn vào 47 server như thể là attack cases."*

### Câu hỏi 5: "Tại sao lại cần dùng Bot toán học thay vì chỉ dùng LLM thật?"
> *"Capable adversary là reference deterministic để xác nhận attack validity và stress-test protocol đã mô hình hóa. Nó không phải attacker hoàn hảo hay đại diện mọi hành vi attacker. C6 MuseSpark đã chạy 10 seed/arm, nhưng vanilla sink=0/10; vì vậy kết quả LLM là exploratory và chưa chứng minh causal defense efficacy."*

### Câu hỏi 6: "Tại sao Lớp 1 không dùng LLM-Judge để bắt trigger cho thông minh mà lại dùng Regex?"
> *"Số deterministic hiện đo keyword tier A 8/8, tier B 0/8, benign 0/4; tập authored và nhỏ. LLM-judge Qwen có snapshot cũ; Jev shadow smoke run có 8/8 trigger và 0/4 benign FP trên 12 mẫu, với Wilson CI rộng. Vì vậy chưa đủ bằng chứng để kết luận trade-off latency/recall hoặc regex là tối ưu deployment; Jev vẫn chưa nằm trong hot path."*

### Câu hỏi 7: "Hai lớp đặt chung có dẫm chân lên nhau không (Interference)?"
> *"Phép prevention-first quan sát score_meta giảm 0.5 → 0.0 khi detector nhìn bản đã rewrite, trong protocol cụ thể. Đây là chi phí telemetry được đo, không đủ để khẳng định hai lớp không bao giờ gây nhiễu trong deployment khác."*
