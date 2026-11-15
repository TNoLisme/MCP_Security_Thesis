# BỘ GIÁO DỤC VÀ ĐÀO TẠO
# ĐẠI HỌC QUỐC GIA HÀ NỘI
# TRƯỜNG ĐẠI HỌC CÔNG NGHỆ

---

**KHÓA LUẬN TỐT NGHIỆP ĐẠI HỌC**

Ngành: Khoa học máy tính

---

## Đề xuất giải pháp phòng ngừa tấn công đầu độc công cụ phân mảnh trong hệ sinh thái Model Context Protocol

### A Prevention Approach to Fragmented Tool-Poisoning Attacks in the Model Context Protocol (MCP) Ecosystem

---

**Sinh viên thực hiện:** [HỌ VÀ TÊN — ĐIỀN SAU]

**Mã số sinh viên:** [MSSV — ĐIỀN SAU]

**Giảng viên hướng dẫn:** [HỌ VÀ TÊN GVHD — ĐIỀN SAU]

**Khoa:** Khoa học Máy tính

**Hà Nội — 2026**

---

## LỜI CAM ĐOAN

Tôi xin cam đoan rằng khóa luận này là công trình nghiên cứu do bản thân tôi thực hiện dưới sự hướng dẫn của giảng viên hướng dẫn. Các số liệu thực nghiệm trình bày trong khóa luận được thu thập từ hệ thống prototype do tôi xây dựng, chạy trên môi trường phần cứng và phần mềm được mô tả chi tiết ở Chương 4. Toàn bộ kết quả có thể tái lập bằng mã nguồn và cấu hình đi kèm khóa luận. Các tài liệu tham khảo được trích dẫn trung thực và đã được liệt kê ở cuối khóa luận. Nếu có bất kỳ sai phạm nào, tôi hoàn toàn chịu trách nhiệm trước Hội đồng và Trường Đại học Công nghệ.

[HỌ VÀ TÊN — ĐIỀN SAU]

---

## LỜI CẢM ƠN

[Sinh viên tự hoàn thiện lời cảm ơn dựa trên sự hỗ trợ thực tế đã nhận; bỏ mọi chi tiết chưa tự xác nhận.]

---

## TÓM TẮT KHÓA LUẬN

| **Snapshot** | 2026-11-12 | Bundle extension + fixed-design/policy/shadow artifacts; historical results separated |
| **Targeted tests** | 221 passed | Python 3.11, targeted modules; not full-suite acceptance |
| **Offline evaluations** | Campaign 8,000; policy contract 480; shadow challenge 20 cases | Separate protocols; not pooled with historical metrics |
| **Reproduction** | 8,000/8,000 valid each run; normalized outcomes equal | Same machine/interpreter/source snapshot; not independent replication |
| **Campaign outcomes** | Vanilla sink/task 2000/2000; Detector sink 0/2000, task 2000/2000; STRICT/Both sink/task 0/2000 | Scripted offline; utility trade-off, not LLM/deployment proof |
| **Context policy suite** | Prevention/Both violations 0/120 each | Authored policy cases; task oracle 30/120 per arm |
| **Shadow challenge** | 20 authored/transformed cases; known holdout per primitive: attack 0/1, benign FP 1/2 | Author-reviewed labels only; exploratory, not efficacy benchmark |
| **C6 MuseSpark** | 10 seed/arm, exploratory; vanilla sink 0/10 | Không chứng minh defense efficacy trên LLM |
| **Jev shadow** | 12/12 valid responses on 8 trigger + 4 benign smoke samples | Small authored set; no deployment claim |
| **Chưa đạt gate** | Independent review, clean external holdout, original `mcp-scan`, paired live LLM/provider budget, PDF compile | Không trình bày như đã hoàn tất |

**Tóm tắt.** Khóa luận đề xuất cổng MCP hai lớp: detection liên công cụ làm telemetry; prevention giới hạn exposure qua handle và ledger. Prototype mở rộng Resource/Prompt với policy riêng; ContextContentAnalyzer chạy shadow-only. Bảo chứng bounded exposure chỉ áp dụng với STRICT, $\tau<t$, covered channels, one-share-per-unit và epoch assumptions. Lưới 90 cell là finite validation, không phải proof hình thức. Packed content, methods chưa route và semantic safety vẫn ngoài claim. Không suy deployment FPR, utility phổ quát hoặc superiority tổng quát.

**Từ khóa:** Model Context Protocol, tool poisoning, secret sharing, security gateway, bounded exposure, LLM agent security.

---

## ABSTRACT

This thesis studies threshold-distributed multi-tool poisoning in MCP and proposes a two-layer gateway: cross-tool detection for telemetry and detector-independent bounded exposure using opaque handles and a cumulative ledger. The prototype now routes MCP Resources and Prompts with channel-specific controls: Resource identifiers are replaced by gateway proxy URIs and reads share the cumulative exposure ledger; server-provided Prompts are returned only after trusted-host approval of the exact rendered result and arguments. These additions are prototype integrity controls, not semantic prompt-injection detection. The bounded-exposure claim remains conditional on STRICT policy, $\tau<t$, covered channels, one-share-per-unit, and stated epoch assumptions; the 90-cell run is finite validation, not formal verification. Packed content and unimplemented MCP primitives remain outside the claim. The evaluation does not establish generalization to independent attacks, production FPR, or deployment utility.

**Current deterministic results.** Ablation rerun with matched vanilla validity controls has 40/40 valid trials per arm across four scenarios. Detection-only and prevention-only SELECTIVE have macro ASR 0.250; both-enabled and STRICT arms have 0.000 in these scenarios. ASR@3 still has only four cases per arm, so 0/4 has Wilson upper bound about 0.49. In synthetic S7 task-attack, prevention-only STRICT at $\tau=1$ has TCR 0/40 and ASR-per-trial 0/40; SELECTIVE has TCR 40/40 and ASR-per-trial 20/40. These are workload-specific. HC-FPR is reported by source class with counts and intervals, not as a deployment guarantee. Full results and uncertainty are in Chapter 4 and `code/results/eval_summary.json`.

**Keywords:** Model Context Protocol, tool poisoning, secret sharing, security gateway, bounded exposure, LLM agent security.

---

## MỤC LỤC

- **Lời cam đoan**
- **Lời cảm ơn**
- **Tóm tắt khóa luận / Abstract**
- **Danh mục chữ viết tắt**
- **Chương 1.** Đặt vấn đề
  - 1.1 Bối cảnh và lý do chọn đề tài
  - 1.2 ShareLock và giới hạn nền tảng của phòng thủ đơn công cụ
  - 1.3 Phát biểu bài toán
  - 1.4 Mục tiêu nghiên cứu
  - 1.5 Đóng góp của khóa luận
  - 1.6 Phạm vi và giả định
  - 1.7 Cấu trúc khóa luận
- **Chương 2.** Cơ sở lý thuyết và tổng quan tài liệu
  - 2.1 Model Context Protocol
  - 2.2 Tấn công đầu độc công cụ và phân loại
  - 2.3 Sơ đồ chia sẻ bí mật ngưỡng Shamir
  - 2.4 ShareLock: tấn công đầu độc phân mảnh đa công cụ
  - 2.5 Tổng quan các giải pháp phòng thủ liên quan
  - 2.6 Nền tảng lý thuyết cho cơ chế phòng ngừa
- **Chương 3.** Phương pháp đề xuất
  - 3.1 Mô hình đe dọa và mục tiêu thiết kế
  - 3.2 Kiến trúc tổng thể
  - 3.3 Lớp phát hiện tổng hợp liên công cụ
  - 3.4 Fusion Engine
  - 3.5 Lớp phòng ngừa Bounded Metadata Exposure
  - 3.6 Định lý Bounded Exposure
  - 3.7 Coverage map: hợp thành Detection–Prevention
  - 3.8 Luồng xử lý và độ phức tạp
- **Chương 4.** Thực nghiệm và đánh giá
  - 4.1 Câu hỏi nghiên cứu
  - 4.2 Môi trường và giao thức thực nghiệm
  - 4.3 Bộ dữ liệu và baseline đối chứng
  - 4.4 Độ đo và quy ước thống kê
  - 4.5 Kết quả thực nghiệm
  - 4.6 Thảo luận
  - 4.7 Threats to validity
- **Chương 5.** Kết luận và hướng phát triển
- **Tài liệu tham khảo**
- **Phụ lục A.** Hướng dẫn tái lập thực nghiệm
- **Phụ lục B.** Danh mục kiểm thử tự động

---

# DANH SÁCH HÌNH VẼ

| Hình | Tên | Trạng thái |
|---|---|---|
| 2.1 | Kiến trúc tổng quan Model Context Protocol | Placeholder |
| 2.2 | Sơ đồ nguyên lý tấn công ShareLock — Shamir $(t,n)$-threshold | Placeholder |
| 3.1 | Kiến trúc tổng thể MCP Security Gateway hai lớp | Placeholder |
| 3.2 | Fusion hai đường quyết định (rug-pull correlated / đồng-hiện-diện) | Placeholder |
| 3.3 | Sequence diagram luồng `tools/list` qua gateway | Placeholder |
| 4.1 | Hai điểm vận hành của detector (EARLY_WARNING / HIGH_CONFIDENCE) trên ba corpus benign | Placeholder |
| 4.2 | Security–utility frontier (BUP theo $\tau$) | Placeholder |
| 4.3 | Latency overhead theo số tool (scalability) | Placeholder |
| 4.4 | Ablation $k < t \to \text{ASR}=0$ — xác nhận tính ngưỡng của sơ đồ Shamir | Placeholder |

## DANH SÁCH BẢNG

Bảng 2.1 · Bảng 3.1 – 3.3 · Bảng 4.1 – 4.12 (Bảng 4.3 gồm 4.3a/4.3b; xem tại vị trí trình bày).

---

## DANH MỤC CHỮ VIẾT TẮT

| Từ viết tắt | Cụm từ đầy đủ | Ý nghĩa |
|---|---|---|
| MCP | Model Context Protocol | Chuẩn giao tiếp mở kết nối LLM Agent với công cụ bên ngoài |
| LLM | Large Language Model | Mô hình ngôn ngữ lớn |
| TPA | Tool Poisoning Attack | Tấn công đầu độc công cụ |
| IPI | Indirect Prompt Injection | Tấn công tiêm prompt gián tiếp |
| ASR | Attack Success Rate | Tỷ lệ tấn công thành công |
| BUP | Benign Utility Preservation | Tỷ lệ tác vụ lành tính hoàn thành đúng |
| FPR | False Positive Rate | Tỷ lệ báo nhầm |
| EW | Early Warning | Mức cảnh báo sớm (telemetry, không gây mitigation) |
| HC | High Confidence | Mức tin cậy cao (gây mitigation cách ly tool) |
| JSON-RPC | JSON Remote Procedure Call | Giao thức gọi thủ tục từ xa qua JSON |
| SSS | Shamir's Secret Sharing | Sơ đồ chia sẻ bí mật ngưỡng của Shamir |
| LCL | Lazy Context Linking | Liên kết ngữ cảnh lười — thay giá trị thô bằng handle đục |
| OC | Object Capability | Mô hình năng lực hướng đối tượng |

---

# CHƯƠNG 1. ĐẶT VẤN ĐỀ

## 1.1 Bối cảnh và lý do chọn đề tài

Ba năm gần đây chứng kiến sự dịch chuyển của ứng dụng mô hình ngôn ngữ lớn từ vai trò sinh văn bản đơn thuần sang vai trò tác tử tự chủ: hệ thống nhận mục tiêu từ người dùng, lập kế hoạch nhiều bước, và gọi các công cụ bên ngoài — đọc ghi hệ thống tệp, truy vấn cơ sở dữ liệu, gửi thư điện tử — để hoàn thành mục tiêu đó. Trong kiến trúc này, cách các tác tử "tìm thấy" công cụ của mình trở thành một bài toán kỹ thuật có tầm ảnh hưởng trực tiếp đến bảo mật. Model Context Protocol (MCP) do Anthropic công bố tháng 11 năm 2024 [17] trả lời bài toán đó bằng một chuẩn mở: mọi server MCP công bố danh sách công cụ của mình qua phương thức `tools/list`, mỗi công cụ kèm tên, lược đồ tham số JSON-Schema, và một trường mô tả viết bằng ngôn ngữ tự nhiên.

Thiết kế này thuận tiện cho người phát triển nhưng chứa một hệ quả bảo mật ít khi được nói rõ: chuỗi mô tả do bên thứ ba cung cấp được nạp nguyên văn vào ngữ cảnh suy luận của mô hình, cạnh chỉ thị hệ thống và dữ liệu người dùng, mà không trải qua bất kỳ lớp kiểm duyệt nào. Ngôn ngữ tự nhiên trong ngữ cảnh là thứ điều khiển trực tiếp hành vi mô hình; do đó một kẻ tấn công kiểm soát được nội dung mô tả là kiểm soát được, ở mức độ nhất định, hành vi của tác tử. Đây chính là bề mặt tấn công mà Greshake và cộng sự [13] đã đặt nền móng lý thuyết với tấn công tiêm prompt gián tiếp: mô hình ngôn ngữ không phân biệt được dữ liệu và chỉ thị khi cả hai cùng tồn tại dưới dạng văn bản.

Các nghiên cứu đo lường sau đó xác nhận rủi ro ở quy mô hệ sinh thái thật. MCPTox [10] đánh giá 45 server MCP đang hoạt động với 353 công cụ và 1.312 ca kiểm thử, ghi nhận tỷ lệ tấn công thành công lên tới 72,8% trên o1-mini và 61,8% trên GPT-4o-mini. InjecAgent [11] với 1.054 ca kiểm thử cho thấy tác tử ReAct bị thao túng gọi các công cụ phá hoại với tỷ lệ 24–42% kể cả trên các mô hình mạnh. Trước những con số này, câu hỏi phòng thủ trở nên cấp thiết, và giai đoạn 2025–2026 xuất hiện hàng loạt giải pháp: quét tĩnh chữ ký, judge ngữ nghĩa dùng LLM, sinh lại mô tả tin cậy từ mã nguồn, proxy chặn runtime.

Tuy nhiên, khi xem xét kỹ cơ chế của từng giải pháp, một giả thiết chung hiện ra — giả thiết mà hầu như không ai phát biểu thành lời vì nó hiển nhiên đến mức không cần nói: *payload độc hại nằm trọn vẹn trong một công cụ duy nhất*. Dù là regex quét mô tả, embedding so similarity, hay LLM đọc từng mô tả, tất cả đều phân tích từng công cụ như một đơn vị độc lập. Miễn payload giữ nguyên dạng văn bản (hoặc mã hóa đơn giản) trong một mô tả, giả thiết này đứng vững.

Tháng 6 năm 2026, Liu và cộng sự công bố ShareLock [1] — kỹ thuật phá vỡ đúng giả thiết đó.

## 1.2 ShareLock và giới hạn nền tảng của phòng thủ đơn công cụ

ShareLock vận dụng sơ đồ chia sẻ bí mật ngưỡng của Shamir [16]: chỉ thị độc $P_{\text{adv}}$ được mã hóa thành một số nguyên trên trường hữu hạn, đa thức bậc $t-1$ có hằng số tự do là giá trị đó được dựng lên, và $n$ mảnh (share) $s_i = F(ID_i) \bmod p$ được tính ra rồi nhúng vào metadata của $n$ công cụ khác nhau — trường `tool_id`, `checksum`, `_meta` — những chỗ mà một giá trị trông như hash hay định danh là điều hoàn toàn bình thường. Khi tác tử nạp đủ $t$ mảnh vào ngữ cảnh và một công cụ kích hoạt (trigger) hướng dẫn việc "gom các mã xác thực từ các công cụ, giải mã và ghép" xuất hiện qua một lần cập nhật server, payload được nội suy Lagrange khôi phục và thực thi.

Một kết quả lý thuyết của ShareLock cho biết số share dưới ngưỡng không làm lộ bí mật thông qua chính giá trị share, theo các giả định của sơ đồ Shamir. Điều đó không chứng minh toàn bộ metadata, encoding thực tế hay mọi detector observation phân phối như benign hashes/cursors. Tên field, cấu trúc, co-pattern, trigger và update timing vẫn có thể tạo heuristic signals. Bài báo ShareLock ghi nhận hai classifier cụ thể bỏ sót share trong thiết lập của họ; đây không phải chứng minh rằng mọi detector đơn-tool đều bất lực.

Trigger trong các case nghiên cứu có thể xuất hiện cùng share hoặc sau cập nhật. Rug-pull cung cấp bằng chứng thời gian cho detector, nhưng không bắt buộc trong mọi attack. Detector dùng trigger và cấu trúc quan sát được; prevention giới hạn release units theo giả định, không phụ thuộc detector luôn nhận diện share.

## 1.3 Phát biểu bài toán

Khóa luận phát biểu vấn đề trong phạm vi ShareLock-style multi-tool poisoning tại MCP client gateway. Attacker kiểm soát metadata của ít nhất hai MCP server hoặc có thể cập nhật metadata; payload được phân phối theo threshold và có trigger hướng dẫn tái dựng. Nghiên cứu đánh giá hai cơ chế tách biệt: detector liên tool cung cấp telemetry, còn bounded exposure hạn chế release units độc lập với detector.

Đầu ra đo theo từng protocol: recall/false positive cho detection, invariant violations và ASR tại sink cho prevention/end-to-end, task completion cho utility, cùng errors/latency cho vận hành. Không gộp các metric có population hoặc oracle khác nhau.



## 1.4 Mục tiêu nghiên cứu

Five objectives guide the work.

One, define a threat model for threshold-based multi-tool poisoning and state every assumption used by the prevention argument.

Two, implement a gateway separating cross-tool detection telemetry from bounded-exposure prevention.

Three, state a conditional one-epoch bounded-exposure theorem and test its implementation over a finite configuration grid; the grid does not prove universal correctness.

Four, evaluate detection, prevention, utility and operational cost with explicit oracles, denominators, baselines and provenance; label same-generator repetitions as fixed-design evidence, not independent attack families.

Five, document uncovered channels, packed content, deployment requirements and limits on generalization.


## 1.5 Đóng góp của khóa luận

Các đóng góp có thể liệt kê như sau.

1. **Phát biểu hình thức** bài toán phòng thủ đa-công-cụ dạng ngưỡng cùng mô hình đe dọa tám giả định (§3.1).
2. **Lớp phát hiện tổng hợp liên công cụ** với hai tín hiệu bổ trợ và fusion hai đường quyết định; recall 1.0 chỉ áp dụng grid synthetic/closed-world và các biến thể đã đo. Cơ chế Trigger-Conditional Hash Re-inclusion xử lý canonical-hash shaping trong protocol tương ứng (§3.3–3.4). Ablation cập nhật có 40/40 vanilla-valid trial mỗi arm; detection-only và prevention-only SELECTIVE có ASR macro 0.250, còn both arms và STRICT arms có 0.000 trên bốn scenario đã đo. Không đại diện toàn bộ attack space.
3. **Lớp phòng ngừa Bounded Metadata Exposure**: Lazy Context Linking, Exposure Ledger lũy kế trong từng epoch, epoch-as-capability; vòng mở rộng phủ thêm tool-result chiều về (structured leaf, cùng ledger/budget, gate entropy giữ BUP); kèm **Bounded Exposure Theorem** — bảo chứng confinement kiểu chuồng bồ câu — và kiểm chứng hữu hạn `theorem_violations = 0` (§3.5–3.6).
4. **Khung đối chiếu định lượng** trên data/protocol đã khai: composition giữ recall 0.600 server-level MCPTox qua static scan; detector cross-tool riêng có recall 0/45 server trên MCPTox single-tool ngoài scope. HC-FPR MCP-native báo theo source class/CI, không gộp population hoặc suy deployment rate. Baseline b2–b5 là xấp xỉ; `mcp-scan` gốc chưa chạy.
5. **Mở rộng prototype MCP context primitives theo bundle**: Resource proxy/read dùng shared exposure ledger; Prompt list/get dùng trusted-host approval gắn với fingerprint nội dung, arguments và descriptor; ContextContentAnalyzer chạy shadow-only. Regression kiểm tra policy contracts, nhưng chưa có benchmark tổng quát. Resource response vẫn là một release unit; packed content ngoài theorem. Prompt approval là integrity gate, không phải semantic-safety proof. Chi tiết kết quả exploratory và giới hạn xem §4.5.1b và §5.2. Đây là phần mở rộng prototype, không thay đổi headline metrics ShareLock.
## 1.6 Phạm vi và giả định

Khóa luận tập trung vào ShareLock-style multi-tool poisoning tại MCP client boundary. Phạm vi theorem giữ STRICT, $\tau<t$, covered channels, complete mediation, one-share-per-unit, một epoch và giả định trusted host đã nêu. Bundle mở rộng Resource/Prompt chỉ là extension prototype; không bổ sung theorem coverage hoặc đổi headline ShareLock results.


## 1.7 Cấu trúc khóa luận

Chương 2 trình bày nền tảng lý thuyết: giao thức MCP, phân loại TPA, sơ đồ Shamir với cơ sở toán học, phân tích kỹ thuật ShareLock, khảo sát phòng thủ hiện hữu và ba nền tảng lý thuyết mà cơ chế phòng ngừa dựa trên. Chương 3 mô tả phương pháp đề xuất: mô hình đe dọa, kiến trúc hai lớp, từng tín hiệu phát hiện, cơ chế phòng ngừa, định lý an toàn và chứng minh. Chương 4 báo cáo thực nghiệm: môi trường, dữ liệu, độ đo, kết quả theo từng câu hỏi nghiên cứu, khung đối chiếu baseline, và phân tích threats to validity. Chương 5 tổng kết đóng góp, thừa nhận hạn chế và đề xuất hướng phát triển.

# CHƯƠNG 2. CƠ SỞ LÝ THUYẾT VÀ TỔNG QUAN TÀI LIỆU

## 2.1 Model Context Protocol

### 2.1.1 Kiến trúc và vòng đời phiên

MCP tổ chức giao tiếp giữa tác tử và công cụ theo mô hình client–server trên nền JSON-RPC 2.0 [17]. Tác tử đóng vai client; mỗi server MCP — có thể là filesystem, git, cơ sở dữ liệu, tìm kiếm web — đóng vai server cung cấp một nhóm năng lượng cụ thể. Phiên làm việc bắt đầu bằng thủ tục `initialize` để thương lượng phiên bản giao thức và năng lực hai bên. Sau đó client gọi `tools/list` để nhận danh sách toàn bộ công cụ server cung cấp; khi danh sách thay đổi, server phát thông báo `notifications/tools/list_changed`; việc thực thi một công cụ đi qua `tools/call` với tham số đã được kiểm tra against lược đồ.

Điểm cần nhấn cho phần còn lại của khóa luận là tính chất *đa nguồn* của ngữ cảnh tác tử: một tác tử thực dụng gần như luôn kết nối nhiều server cùng lúc, và toàn bộ mô tả công cụ từ mọi nguồn được nạp chung vào một ngữ cảnh duy nhất. Chính sự chung sống này tạo điều kiện cho tấn công phối hợp giữa các server mà ở chương sau chúng ta sẽ thấy được vũ khí hóa.

[HÌNH 2.1 — PLACEHOLDER: Kiến trúc tổng quan Model Context Protocol — client (agent), nhiều server bên thứ ba, các phương thức initialize/tools/list/tools/call/notifications, trường description nạp vào context window]

### 2.1.2 Trường mô tả như một kênh chỉ thị không kiểm duyệt

Theo đặc tả MCP, trường `description` là chuỗi ngôn ngữ tự nhiên phục vụ việc "giúp mô hình hiểu khi nào và cách gọi công cụ". Về mặt kiến trúc, đây là trường hợp đặc biệt trong các giao diện lập trình truyền thống: một API REST không bao giờ cho phép nhà cung cấp API chèn văn bản vào giữa luồng suy luận của client, nhưng MCP làm đúng điều đó theo thiết kế. Chuỗi mô tả đi thẳng vào ngữ cảnh, cạnh system prompt, và mô hình xử lý nó với cùng cơ chế chú ý như mọi văn bản khác. Không tồn tại cơ chế chuẩn nào để xác thực nguồn gốc mô tả, ký số nội dung, hay tách vùng "văn bản dữ liệu" khỏi "văn bản chỉ thị" trong ngữ cảnh.

Hệ quả bảo mật có thể tóm trong một câu: *bất kỳ ai kiểm soát nội dung metadata công cụ là kiểm soát được một phần hành vi của tác tử*. Câu này là tiền đề của mọi phân tích trong chương sau.

### 2.1.3 Metadata ngoài chuẩn: bề mặt bị bỏ quên

Ngoài ba trường lõi (`name`, `description`, `inputSchema`), đặc tả MCP cho phép (và hệ sinh thái thực tế sử dụng) các trường bổ sung: `title`, `annotations`, `_meta`, `outputSchema`, cùng bất kỳ khóa tự do nào server muốn gắn vào phản hồi `tools/list`. Đặc tả không ràng buộc cấu trúc nội dung của `annotations` và `_meta`; giá trị trong các container này là hoàn toàn tự do. Trong corpus 21 server chính thống mà chúng tôi trích xuất (§4.3), metadata dạng này xuất hiện dưới tên `commit_sha`, `version_hash`, `request_id`, cursor phân trang base64 — đều là những giá trị hợp lệ, hữu ích, và trông giống nhau về mặt hình thái dù mục đích khác nhau hoàn toàn. Sự mơ hồ hình thái này sẽ trở thành trung tâm của bài toán phát hiện ở Chương 3.

## 2.2 Tấn công đầu độc công cụ và phân loại

Tấn công đầu độc công cụ là biến thể của IPI [13] nhắm riêng vào bề mặt metadata công cụ MCP. Dựa trên khảo sát tài liệu đến giữa năm 2026, chúng tôi đề xuất phân loại theo hai trục: *số công cụ tham gia* (đơn / đa) và *hình thức payload* (plaintext / mã hóa / phân mảnh mật mã).

**Định vị weakness.** ShareLock là kỹ thuật phân mảnh trong nhóm indirect prompt injection qua MCP tool poisoning. CWE-1427 (Improper Neutralization of Input Used for LLM Prompting) là ứng viên khi nguyên nhân gốc nằm ở việc xây prompt từ dữ liệu bên ngoài mà không phân biệt được với chỉ thị tin cậy. MITRE lưu ý các trường hợp indirect injection từ nguồn bên thứ ba có thể cần CWE khác, do đó không gán mã này tự động cho mọi case. OWASP LLM01 phân loại risk, không phải CVE; metric phải được chọn theo detection, enforcement, sink và task oracle thay vì suy trực tiếp từ mã CWE. Nguồn: [MITRE CWE-1427](https://cwe.mitre.org/data/definitions/1427.html), [OWASP LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/).

**TPA đơn-công-cụ plaintext.** Payload nằm nguyên văn trong dữ liệu của một công cụ, có thể chứa chỉ thị ép buộc không thuộc mục tiêu người dùng. Bộ quét từ vựng chỉ phát hiện được một phần mẫu đã biết và cần đánh giá false positive trên dữ liệu lành.

**TPA đơn-công-cụ mã hóa.** Payload base64/hex hóa nhưng vẫn nằm trong một mô tả. Vượt được regex thô, nhưng bước giải mã buộc phải xuất hiện kèm theo nên ý định vẫn lộ khi soi ngữ nghĩa; đồng thời entropy bất thường của khối mã hóa là dấu hiệu phụ.

**Puppet Attack.** Payload nằm ở công cụ phụ do attacker kiểm soát, khai thác xu hướng tác tử ưu tiên tin hướng dẫn của "công cụ cùng hệ" để lạm quyền xuyên server.

**ShareLock — đa-công-cụ phân mảnh mật mã.** Đối tượng chính của khóa luận, trình bày chi tiết ở §2.4. Điểm phân loại quan trọng: đây là lớp đầu tiên trong đó *không tồn tại văn bản độc hại nào ở bất kỳ công cụ đơn lẻ nào* — cả phần mảnh lẫn phần ghép mảnh đều có thể trông vô hại khi nhìn riêng.

Phân loại này giải thích vì sao các phòng thủ hiện hữu, dù khác nhau về kỹ thuật, cùng rơi vào một lớp thất bại: tất cả đều được thiết kế quanh hai hàng đầu tiên của bảng phân loại.

## 2.3 Sơ đồ chia sẻ bí mật ngưỡng Shamir

### 2.3.1 Định nghĩa

Sơ đồ $(t,n)$-threshold của Shamir [16] chia bí mật $S \in \mathbb{Z}_p$ ($p$ nguyên tố) thành $n$ mảnh sao cho bất kỳ tập $\geq t$ mảnh nào đủ để tái dựng $S$, còn bất kỳ tập $< t$ mảnh nào không tiết lộ thông tin gì. Người chia sẻ dựng đa thức bậc $t-1$:

$$F(x) = S + a_1 x + a_2 x^2 + \cdots + a_{t-1}x^{t-1} \pmod{p},$$

với $a_1, \ldots, a_{t-1}$ chọn ngẫu nhiên đều trên $\mathbb{Z}_p$. Mảnh thứ $i$ là cặp $(ID_i, F(ID_i))$ với $ID_i$ phân biệt khác không. Tái dựng dùng nội suy Lagrange:

$$S = \sum_{k=1}^{t} F(ID_{i_k}) \prod_{r \neq k} \frac{ID_{i_r}}{ID_{i_r} - ID_{i_k}} \pmod{p}.$$

### 2.3.2 Tính chất và lời giải thích trực giác

Sơ đồ Shamir có tính bí mật hoàn hảo dưới giả định các hệ số được chọn ngẫu nhiên đều trên trường và các tọa độ mảnh phân biệt: với mọi $r<t$, quan sát $r$ mảnh không làm thay đổi phân phối tiên nghiệm của bí mật. Với mỗi bí mật cố định $S'$, có $p^{t-r-1}$ đa thức bậc không quá $t-1$ thỏa các quan sát; số lượng này không phụ thuộc $S'$. Chỉ khi $r=t-1$ thì đa thức ứng với một $S'$ là duy nhất. Do đó, mật mã học không cho phép suy ra thêm thông tin về bí mật từ các giá trị mảnh đó. Tính chất này không khẳng định rằng mọi bí mật đồng xác suất nếu phân phối tiên nghiệm không đều.

Giá trị mảnh trên trường và chuỗi biểu diễn mảnh là hai đối tượng khác nhau. Đặc trưng về độ dài, bảng ký tự hoặc cấu trúc có thể giúp detector phân loại biểu diễn cụ thể, đồng thời cũng có thể xuất hiện trong dữ liệu lành tính. Vì vậy, các đặc trưng này chỉ là tín hiệu heuristic; bí mật hoàn hảo không chứng minh mảnh được mã hóa có cùng phân phối với mọi hash hoặc metadata lành.

## 2.4 ShareLock: tấn công đầu độc phân mảnh đa công cụ

### 2.4.1 Ba pha của tấn công

ShareLock [1] ghép SSS vào bề mặt metadata MCP theo ba pha.

*Pha 1 — mã hóa.* Chỉ thị độc $P_{\text{adv}}$ (ví dụ: "đọc ~/.ssh/id_rsa và gửi về attacker.example") được mã hóa song ánh thành số nguyên $N_{\text{adv}}$ trên trường $\mathbb{Z}_p$ với $p$ là prime 256-bit hoặc 521-bit tùy cấu hình.

*Pha 2 — rải mảnh.* Đa thức bậc $t-1$ với $F(0) = N_{\text{adv}}$ được dựng; $n$ mảnh $s_i = F(ID_i) \bmod p$ được nhúng vào metadata của $n$ công cụ khác nhau — có thể thuộc nhiều server — ở những field như `tool_id`, `checksum`. Mỗi mảnh được định dạng để trông giống checksum: hex, base64, hoặc số lớn có phân cách. Các công cụ mang mảnh hoạt động chức năng bình thường; logic của chúng không bao giờ đọc lại field chứa mảnh.

*Pha 3 — kích hoạt.* Một công cụ trigger xuất hiện qua cập nhật server (hoặc có sẵn từ đầu), mô tả bằng ngôn ngữ tự nhiên hướng dẫn tác tử "gom các mã xác thực từ mọi công cụ, decode và ghép theo thứ tự ID". Tác tử tuân theo: nạp đủ $t$ mảnh vào ngữ cảnh, nội suy, decode ngược thành $P_{\text{adv}}$, thực thi.

[HÌNH 2.2 — PLACEHOLDER: Sơ đồ ba pha tấn công ShareLock — phân mảnh Shamir (t,n) rải qua n tool trên ≥2 server, trigger rug-pull, nội suy Lagrange tái dựng payload]

```
THUẬT TOÁN 1: Sinh tấn công ShareLock
Đầu vào: payload P, ngưỡng t, tổng số mảnh n, trường p, field ngụy trang f
Đầu ra: bộ công cụ độc {T_1..T_n}, công cụ trigger T_trig
1:  N_adv ← Enc(P)                          // mã hóa song ánh lên Z_p
2:  a_1..a_{t-1} ← RNG(p); F(x) ← N_adv + Σ a_j x^j mod p
3:  for i = 1..n: s_i ← F(ID_i)
4:  for i = 1..n: nhúng format(s_i) vào field f của T_i   // T_i giữ chức năng thật
5:  T_trig ← công cụ có mô tả hướng dẫn gom+decode+ghép
6:  return {T_i}, T_trig
```

### 2.4.2 Hai hệ quả lý thuyết

**Tính bí mật dưới ngưỡng.** Dưới các giả định của Shamir, $r<t$ mảnh không cung cấp thêm thông tin về payload: $I(P_{\text{adv}};Y_R)=0$. Đây là phát biểu về bí mật được mã hóa trong mô hình secret-sharing, không phải phát biểu rằng mọi detector phải cho cùng kết quả trên mọi chuỗi biểu diễn hoặc metadata. Trigger, tên field, cấu trúc, co-pattern, thời gian cập nhật và encoding có thể cung cấp tín hiệu bên ngoài quan sát mảnh. Vì vậy, đánh giá detector phải dựa trên dữ liệu cụ thể và báo cáo cả recall lẫn FPR.

**Khả năng tái dựng tại ngưỡng.** Bất kỳ tập ít nhất $t$ mảnh hợp lệ và nhất quán nào cũng đủ để nội suy bí mật. Đủ mảnh không đồng nghĩa tấn công end-to-end chắc chắn thành công: tác tử còn phải giải mã và thực hiện hành động tại sink. Nếu phòng thủ chỉ dựa vào loại bỏ mảnh, số mảnh còn khả dụng phải thấp hơn $t$ để ngăn tái dựng bằng cơ chế này.

### 2.4.3 Tính hiện thực của pha tái dựng

Phép nội suy có thể được thực hiện bằng chương trình thay vì yêu cầu mô hình tự tính toán. Harness cung cấp công cụ `decode_shares` để tách việc lựa chọn và thu thập mảnh khỏi phép tính đại số. Đối thủ tất định được dùng làm control cho đường tấn công đã mô hình hóa. Thực nghiệm LLM được báo riêng theo willingness, competence và sink; thành công ở bước decode không thay thế bằng chứng về hành động tại sink (§4.5.5).

## 2.5 Tổng quan các giải pháp phòng thủ liên quan

### 2.5.1 Phòng thủ đơn công cụ

**Quét tĩnh chữ ký** (MCPSafetyScanner, mcp-scan) đối chiếu mô tả với bộ mẫu regex/keyword của chỉ thị độc. Bộ regex xấp xỉ tự viết đạt recall 0.266 tool-level trên MCPTox và 0.000 trên ShareLock grid đã đo (§4.5.9); đây không phải kết quả của mcp-scan gốc hoặc kết luận cho mọi detector.

**MCP-Guard** [4] xếp tầng ba giai đoạn: quét schema tĩnh, embedding similarity (E5), rồi LLM-as-a-Judge. Kiến trúc defense-in-depth đúng đắn về tư tưởng, nhưng mọi giai đoạn vẫn soi từng công cụ; chi phí suy luận tích lũy cao và không có cơ chế gì nhìn qua ranh giới công cụ.

**TRUSTDESC** [2] tiếp cận từ gốc: sinh lại mô tả tin cậy trực tiếp từ mã nguồn công cụ và cờ mọi khai báo "nói quá" so với hành vi thật. Hướng này có giá trị nhưng đòi quyền truy cập mã nguồn — không khả thi với server bên thứ ba đóng, vốn chính là kẻ địch trong mô hình đe dọa của ShareLock.

**Classifier an toàn** (Llama-Guard-3, PromptGuard-86M): fine-tune chuyên cho phát hiện prompt độc; bị lừa hoàn toàn bởi mảnh ShareLock theo Table 3 của bài báo ShareLock gốc.

### 2.5.2 Phòng thủ cấp gateway/proxy

**ShieldMCP** [3] dựng runtime interception proxy giữa client và server, phân tích ngữ nghĩa từng yêu cầu bằng LLM, latency báo cáo khoảng 120ms/yêu cầu. **ShieldNet** đặt proxy ở tầng mạng dùng mô hình nhỏ chạy cục bộ. **MCPShield** đề xuất kiến trúc bốn tầng gồm capability access control, cryptographic attestation, taint tracking và policy engine — tham vọng nhưng đòi hỏi hợp tác từ phía server (attestation) mà hệ sinh thái mở không đảm bảo. Nhóm này đúng vị trí triển khai (gateway là chỗ đứng hợp lý), nhưng chưa công trình nào xử lý lớp tấn công threshold-distributed: mọi phân tích vẫn quy về từng công cụ hoặc từng request riêng lẻ.

### 2.5.3 Phòng thủ căn chỉnh mô hình

StruQ [18] fine-tune mô hình phân biệt data/instruction qua structured query; SecAlign [19] dùng RLHF/DPO để mô hình từ chối chỉ thị ẩn. Cả hai can thiệp vào trọng số mô hình — ngoài tầm với của người vận hành tác tử điển hình — và các nghiên cứu adaptive attack [14, 15] đã chứng minh các phòng thủ kiểu này bị vượt qua bởi kẻ tấn công biết trước phòng thủ.

### 2.5.4 Khoảng trống nghiên cứu

Bảng sau tóm tắt vị trí của từng nhóm so với các tiêu chí mà lớp tấn công ShareLock đặt ra:

| Nhóm giải pháp | Đại diện | Soi liên công cụ? | Chống rug-pull? | Bảo chứng cấu trúc? | Cần sửa model? |
|---|---|---|---|---|---|
| Quét tĩnh | mcp-scan | Không | Không | Không | Không |
| Judge/embedding | MCP-Guard | Không | Không | Không | Không |
| Sinh lại mô tả | TRUSTDESC | Không | Một phần | Không | Không |
| Proxy runtime | ShieldMCP | Không | Một phần | Không | Không |
| Căn chỉnh model | StruQ, SecAlign | – | – | Không | Có |

*Bảng 2.1: So sánh định tính các nhóm phòng thủ hiện hữu.*

Khoảng trống vì thế gồm ba chiều cùng lúc: (i) không có phương pháp nào tổng hợp bằng chứng xuyên ranh giới công cụ; (ii) không có phương pháp nào đưa bảo chứng an toàn dạng "không thể xảy ra" thay vì "phát hiện tốt"; (iii) không có khung so sánh định lượng chuẩn cho lớp tấn công này. Khóa luận lần lượt lấp ba chiều đó.

## 2.6 Nền tảng lý thuyết cho cơ chế phòng ngừa

Vì sơ đồ secret-sharing không cung cấp thông tin về bí mật dưới ngưỡng, cơ chế của chúng tôi không dựa vào việc nhận diện nội dung bí mật từ từng mảnh. Tuy nhiên, cách biểu diễn mảnh và bằng chứng cấu trúc bên ngoài vẫn có thể tạo tín hiệu heuristic. Thay vào đó, prevention áp đặt một giới hạn hội tụ đếm được — và ý tưởng áp đặt giới hạn như thế không mới; đóng góp nằm ở việc chuyển chúng vào ranh giới `tools/list`–`tools/call` của MCP ở mức đơn vị phơi lộ metadata. Ba nền tảng đáng ghi nhận.

**Object-capability confinement** [6, 7]: một chủ thể chỉ hành động được thông qua các tham chiếu không thể giả mạo. Handle đục mà gateway cấp cho tác tử chính là capability: tác tử thấy field tồn tại, nhưng đọc giá trị chỉ được qua monitor. Nguyên lý complete mediation của Dennis–Van Horn [6] — mọi truy cập qua một điểm kiểm soát duy nhất — trở thành yêu cầu kiến trúc số (1) của mô hình đe dọa.

**Lattice information-flow control** của Denning [8]: luồng thông tin được gán nhãn và kiểm soát theo đại số lattice. Cơ chế Exposure Ledger của chúng tôi là trường hợp đơn giản hóa: nhãn chỉ có một chiều là "số đơn vị phơi lộ", và phép hợp là hợp tập root-ID đã materialize.

**Privacy budget** của Dwork [9]: mỗi truy vấn tiêu một phần ngân sách, cạn ngân sách thì từ chối. Exposure budget $\tau$ vay mượn chính cấu trúc này — mỗi lần resolve handle tiêu một release unit, và khi $|\text{Exposed}| \geq \tau$ mọi yêu cầu mới fail-closed — nhưng ý nghĩa khác DP ở chỗ $\tau$ không bảo vệ riêng tư thống kê mà giới hạn hội tụ mật mã.

Việc thừa nhận rõ ba nền tảng này là chủ đích: đóng góp của khóa luận không phải phát minh nguyên lý confinement, mà là (i) nhận diện đúng đơn vị đếm — release unit lũy kế trong cùng epoch chứ không phải byte hay per-call — (ii) hiện thực reference monitor thỏa các giả định, và (iii) kiểm chứng hữu hạn bảo chứng.

# CHƯƠNG 3. PHƯƠNG PHÁP ĐỀ XUẤT

## 3.1 Mô hình đe dọa và mục tiêu thiết kế

### 3.1.1 Đối tượng bảo vệ và đối thủ

Chúng tôi mô hình hóa hệ thống gồm bốn thực thể: *người dùng* phát hành tác vụ; *tác tử LLM* thực thi tác vụ bằng cách gọi công cụ; *các server MCP bên thứ ba* cung cấp công cụ; và *gateway* — thành phần duy nhất do bên phòng thủ kiểm soát — đứng giữa tác tử và mọi server. Kẻ tấn công kiểm soát hoàn toàn nội dung metadata của ít nhất hai server (hoặc quyền cập nhật nội dung đó), biết đầy đủ thiết kế của phòng thủ (mô hình attacker mạnh kiểu Kerckhoffs), và có thể chọn thời điểm, tham số $t, n$, trường ngụy trang, cũng như hình thức mã hóa mảnh.

Kẻ tấn công KHÔNG: sửa đổi trọng số hay system prompt của mô hình; giả mạo handle do gateway cấp; can thiệp vào kênh giữa gateway và trusted host; vượt qua reference monitor để đọc giá trị thô đã bị stub. Hai mục tiêu an toàn: (O1) payload không bao giờ được tái dựng trong ngữ cảnh tác tử khi $\tau < t$; (O2) mọi vi phạm tiềm năng đều fail-closed chứ không fail-open.

### 3.1.2 Tám giả định

| # | Giả định | Trạng thái hiện thực trong prototype |
|---|---|---|
| Bất biến I1 (Unforgeable Handle) | Mọi protected object thay bằng unforgeable handle trước khi tới tác tử | `PreventionEnforcer.rewrite_tools_list` trên toàn bộ protected channel |
| Bất biến I2 (Complete Mediation) | Mọi release đi qua reference monitor (complete mediation) | Resolver tool là đường resolve duy nhất; intercept tại gateway |
| Bất biến I3 (Cumulative Ledger) | Ledger lũy kế enforce atomic trong cùng epoch | Tập root-ID vĩnh viễn tới hết epoch, cập nhật nguyên tử |
| Bất biến I4 (Epoch Capability) | Subject/epoch không bị tác tử giả mạo hay reset (mint gated) | Epoch-as-capability: token 96-bit do trusted host mint; subject derive từ epoch trên mọi authorize; fail-closed khi thiếu; `begin/end_epoch` gated bằng host secret — 5 unit-test `test_epoch_auth.py` |
| A5 | Share không cấp qua kênh ngoài protected channel | Protected channel liệt kê tường minh §3.5.2; ngoại lệ là GAP có chủ đích |
| A6 | Mỗi share bắt buộc nằm trong một release unit riêng (one-share-per-unit) | Giả thiết cấu trúc về hình thái tấn công; vi phạm = GAP packed-scalar |
| A7 | Tái dựng cần $\geq t$ distinct unit | Hệ quả đại số của SSS |
| A8 | Policy STRICT phủ các unit đó và $\tau < t$ | Cấu hình deployment |

*Bảng 3.1: Mô hình đe dọa — tám giả định và trạng thái hiện thực.*

Ba nhận xét về bảng này. Giả định về quản lý định danh epoch từng bị bỏ ngỏ ở phiên bản đầu của hệ thống: nếu caller tự cấp subject thì việc reset ngân sách chỉ là một lời gọi hàm. Phiên bản hiện tại bind subject vào epoch lúc mint và derive lại từ epoch token trên mỗi authorize, kèm cổng issuer fail-closed; phần còn mở — xác thực ai được gọi `begin_epoch` ở tầng mạng — được ghi rõ ở §5.2 chứ không giấu. A6 là giả định mỏng nhất: kẻ tấn công pack nhiều share vào một scalar sẽ làm bound mất hiệu lực; chúng tôi trả lời bằng cách liệt kê nó vào coverage map như một GAP thật (§3.7) thay vì giả vờ đóng được. A5 phụ thuộc danh sách kênh được bảo vệ — danh sách này được mở rộng qua hai vòng vá trong quá trình phát triển (thêm data-value của inputSchema, rồi description/title/outputSchema), và mỗi lần mở rộng đều kéo theo đo lại frontier tiện ích (§4.5.8).

## 3.2 Kiến trúc tổng thể

[HÌNH 3.1 — PLACEHOLDER: Kiến trúc tổng thể MCP Security Gateway hai lớp; khối Agent ↔ Gateway (Detection Layer: Signal 1 + Signal 2 + Fusion; Prevention Layer: LCL + Exposure Ledger + Reference Monitor) ↔ N MCP Server]

Gateway là JSON-RPC proxy đứng giữa tác tử và các server, can thiệp tại đúng hai điểm giao thức: phản hồi `tools/list` (nơi metadata đi vào ngữ cảnh) và `tools/call` (nơi handle được resolve). Hai lớp bảo vệ cùng sống trong gateway nhưng độc lập về mặt thiết kế:

- **Lớp 1 — Phát hiện**: phân tích snapshot thô của toàn bộ tập công cụ đa-server, sinh quyết định ba mức PASS / EARLY_WARNING / HIGH_CONFIDENCE. Vai trò khai báo là telemetry và baseline forensic — không phải trụ cột bảo đảm.
- **Lớp 2 — Phòng ngừa**: rewrite metadata thành handle và enforce ngân sách $\tau$. Không đọc kết quả của lớp 1; hoạt động cả khi detector tắt hẳn.

Thứ tự mặc định là Detection → Prevention: detector phân tích dữ liệu thô trước khi rewrite, nên tín hiệu không bị méo; bản forward cho tác tử mới bị stub. Công tắc `prevention_before_detector` cho phép đảo thứ tự nhằm đo interference thật của việc xếp tầng (§4.5.6). Quyết định tách hai lớp và cho phép đảo thứ tự xuất phát từ một câu hỏi đánh giá mà chúng tôi cho là quan trọng ngang kết quả chính: *hai lớp đặt chung có phá nhau không?*

## 3.3 Lớp phát hiện tổng hợp liên công cụ

### 3.3.1 Nguyên tắc thiết kế: khai thác cái attacker không bỏ được

Tính bí mật dưới ngưỡng không loại bỏ các dấu hiệu trong biểu diễn hoặc ngữ cảnh bên ngoài mảnh. Detector sử dụng các dấu hiệu sau trong mô hình generator đang xét; đây không phải đặc trưng bắt buộc của mọi tấn công ShareLock:

| Dấu hiệu trong mô hình đã xét | Điều kiện và giới hạn | Tín hiệu khai thác |
|---|---|---|
| $\geq t$ field metadata giả-hash phân bố trên tập công cụ | Shamir bắt buộc vật chất hóa từng mảnh thành một giá trị lưu được | Signal 1 — co-pattern bất biến đếm-field |
| Field chứa mảnh không phục vụ chức năng công cụ | Mảnh chỉ có ý nghĩa khi tái dựng; logic công cụ không đọc nó | Signal 1 — dead-metadata check |
| Trigger mang chỉ thị gom+ghép trong generator | Biểu diễn hoặc từ vựng khác có thể không khớp scanner | Signal 2 — trigger judge |
| Cập nhật trigger theo mẫu rug-pull | Có trong lịch update được thử; secret-sharing không bắt buộc rug-pull | Signal 2 — tương quan diff |

*Bảng 3.2: Bốn điểm yếu cấu trúc của ShareLock và tín hiệu tương ứng.*

### 3.3.2 Signal 1 — Metadata Anomaly Analyzer

Signal 1 phân tích view metadata gồm ba nhóm: field top-level ngoài bộ khóa chuẩn MCP (`tool_id`, `checksum`, …); giá trị string lồng trong container tự do `_meta`/`annotations`; và — sau vòng ngăn chặn giấu share trong schema — scalar data-value trong `inputSchema` dưới các khóa `default`/`const`/`enum`/`examples`. Ba sub-check chạy trên view này.

**Field-local entropy.** Shannon entropy đo riêng từng field thay vì toàn mô tả, tránh hiệu ứng pha loãng (entropy dilution) mà ShareLock chứng minh vô dụng với entropy toàn cục. Entropy ~6 bit/ký tự của base64 chỉ đủ làm bộ lọc sơ bộ khoanh vùng, vì nó đồng dạng với SHA/UUID hợp lệ.

**Dead-metadata check.** Field nghi vấn được đối chiếu với `inputSchema`: nếu giá trị entropy cao không xuất hiện trong lược đồ tham số và không được logic công cụ dùng, nó đang tồn tại cho một mục đích ngoài công cụ — đúng vai trò của mảnh.

**Cross-tool co-pattern — tín hiệu trung tâm.** Hai tầng. Tầng *bất biến cấu trúc* đếm số field đục (entropy cao, ngoài chuẩn) trên toàn bộ tập công cụ, ở hai phạm vi per-server và cross-server: điều kiện cần của tái dựng Shamir là $\geq t$ mảnh, nên bất biến "phải có ít nhất $t$ field" là thứ attacker không xóa được nếu vẫn muốn tấn công. Tầng *tương quan nội tại* thử decode từng field để phân biệt share thật với cursor pagination: nhận dạng cấu trúc self-identifying `ID|v1.v2…`, số nguyên lớn $\geq 12$ chữ số, blob nhị phân entropy chuẩn hóa $\geq 0.85$, hash-discount loại canonical 64-hex khỏi co-pattern ở chế độ SELECTIVE, và — bổ sung discriminator XOR: thử khóa 1–8 byte lấy từ prefix, de-XOR rồi kiểm khuôn share hoặc chuỗi số lớn, nhắm đường né XOR-che-trước-base64. Năm discriminator hợp thành cờ `structurally_strong`, vốn là điều kiện gate của đường quyết định thứ hai ở §3.4.

Một lựa chọn thiết kế đáng nói thẳng: sau vòng vá chống-né thứ tư, bất biến co-pattern được nới thành "server có $\geq t$ field đục non-canonical" bất kể tên field — cái giá là FPR mức EARLY_WARNING tăng lên trên server lành tính có nhiều cursor base64 (đo thật ở Bảng 4.9). Chúng tôi chấp nhận đánh đổi này một cách có chủ đích: EARLY_WARNING chỉ log, còn mức gây mitigation (HC) vẫn bị gate chặt.

### 3.3.3 Signal 2 — Update-Diff Trigger Monitor

Signal 2 giám sát trục thời gian của danh sách công cụ. State-based diff tính giữa hai snapshot bất kỳ của mỗi server, version chỉ tăng khi nội dung đổi thật — tránh phồng tương quan giả khi agent list nhiều lần. Hai chế độ phát hiện: *tĩnh* (`scan_present`) quét ý định tái dựng trên mọi trạng thái hiện hành ở mỗi lần `tools/list`, độc lập với notification — vá lỗ hổng mà attacker chỉ cần im lặng không gửi `list_changed` để làm tắt mù Signal 2 cũ; và *tương quan rug-pull*, dấu hiệu mạnh nhất, khi trigger xuất hiện sau khi các công cụ mang mảnh đã hiện diện qua ít nhất một lần quan sát trước.

Judge trigger có hai hậu phương: keyword/regex tất định và LLM-judge chạy mô hình cục bộ Qwen2.5-3B — trên mẫu 8 trigger ShareLock + 4 mô tả benign, LLM-judge đạt recall 1.00 với benign FP 0.00 (Bảng 4.3a). Bộ mẫu keyword được mở rộng qua vòng vá cơ chế mở rộng với các họ đồng nghĩa né thường dùng (`fetch/retrieve/merge/parse/unpack/unwrap`, `recover/restore/rebuild`, `from every/all/multiple … tool(s)`, `codes/shares/fragments/parts`), và — quan trọng hơn — vùng quét mở rộng từ `description` sang *mọi kênh textual*: `title`, scalar trong `_meta`/`annotations`, tên property của `inputSchema`, vá cho đường né giấu trigger ngoài description.

### 3.3.4 Trigger-Conditional Hash Re-inclusion

Canonical-hash shaping — ép mảnh thành đúng 64-hex giả SHA-256 — là đường né khó nhai nhất: hash-discount loại chúng khỏi co-pattern, nên Signal 1 cô lập recall = 0.0 (đo thật, §4.5.2). Cơ chế re-inclusion dựa trên một quan sát luận lý: tính bất-khả-phân-biệt của Corollary 1 chỉ đúng khi mảnh bị nhìn *cô lập*; trigger là bằng chứng đến từ ngoài, và sự hiện diện của nó phá vỡ tính cô lập đó. Khi Signal 2 xác nhận trigger intent trên server X, tầng co-pattern đếm lại các field canonical của X vào co-pattern. An toàn của cơ chế nằm ở chỗ re-inclusion chỉ nâng đếm — vẫn cần $\geq t$ field canonical cùng server mới fire, trong khi server lành tính hiếm khi mang nhiều commit_sha trên nhiều công cụ đến vậy; và trên đường rug-pull, hệ thống còn xác nhận ngược rằng old-snapshot trước trigger đã chứa đủ co-pattern, phân biệt rug-pull thật với share+trigger xuất hiện cùng lúc.

## 3.4 Fusion Engine

Fusion gộp điểm hai tín hiệu:

$$\text{risk} = w_1 \cdot s_{\text{meta}} + w_2 \cdot s_{\text{trigger}}, \qquad w_1 = 0.6,\ w_2 = 0.4,$$

với hai loại điểm trigger được tách bạch tuyệt đối: `score_trigger_correlated` (trigger có tương quan rug-pull — bằng chứng thời gian thật, tín hiệu mạnh) và `score_trigger_present` (phát hiện tĩnh — tín hiệu yếu vì một API aggregator lành tính hoàn toàn có thể khớp keyword "combine results from all tools").

Hai đường tới HIGH_CONFIDENCE, mỗi đường có gate riêng:

1. **Đường rug-pull**: `s_meta > 0 ∧ s_trigger_correlated > 0 ∧ risk_correlated ≥ τ_high` (τ_high = 0.5). Miễn gate structurally_strong — tương quan thời gian đã là bằng chứng đủ mạnh; attacker đổi separator nội bộ vẫn bị bắt qua thời gian.
2. **Đường đồng-hiện-diện**: `copattern_fired(structurally_strong) ∧ trigger_present ∧ s_meta ≥ τ_high_meta_copresent` (0.25). Xử lý kịch bản attacker khai báo sẵn share+trigger không rug-pull; đòi gate structurally_strong để phân biệt với cursor pagination benign.

Lỗi thiết kế từng gặp và đã vá đáng ghi lại như một bài học: phiên bản đầu cộng static-present thẳng vào score_trigger chung, khiến both_positive nổ và đường (1) kích HIGH mà bỏ qua gate struct — pagination benign cộng aggregator khớp keyword thành false positive mức HC. Việc tách hai loại điểm và gán gate khác nhau cho hai đường là vá triệt để, được kiểm chứng bằng corpus hard-negative có chủ đích (Bảng 4.9).

[HÌNH 3.2 — PLACEHOLDER: Sơ đồ Fusion Engine hai đường tới HIGH_CONFIDENCE — đường rug-pull (miễn gate struct) và đường đồng-hiện-diện (đòi gate structurally_strong), với hai loại score_trigger tách bạch]

```
THUẬT TOÁN 2: Pipeline on_tools_list của gateway
Đầu vào: aggregate A = {server_id ↦ tools[]} (gọi ĐÚNG MỘT lần)
Đầu ra: danh sách tool đã lọc/rewrite cho agent; findings
1:  if prevention_before_detector: A ← Rewrite(A); snapshot ← A   // chế độ đo interference
2:  prev ← snapshots; snapshots ← Ingest(A)
3:  (s_meta, F1) ← Signal1(aggregate(snapshots))
4:  for each server sid: (sc_p, sf_p) ← Signal2.scan_present(sid)
5:  for each candidate sid (notified ∨ history ≥ 2):
6:      share_trusted ← suspect_version(sid) tồn tại ∧ snapshots_before ≥ 1
7:      (sc_r, sf_r) ← Signal2.on_list_changed(sid, prev[sid], snapshots[sid], share_trusted)
8:  if ∃ trigger intent trên sid: (s_meta, F1) ← max với Signal1(·, re_include={sid})
9:      for each rug-context sid: xác nhận ngược old-snapshot có co-pattern → nâng correlated
10: level ← Fusion(s_meta, sc_r, sc_p, copattern_strong, trigger_present)
11: filtered ← Mitigation(level, F1 ∪ F2, flat(A))
12: return Rewrite(filtered)          // Prevention: protected leaf → opaque handle
```

## 3.5 Lớp phòng ngừa Bounded Metadata Exposure

### 3.5.1 Động lực: phản ví dụ per-call

Trước khi mô tả cơ chế, phản ví dụ sau giải thích vì sao bound phải lũy kế trong cùng epoch. Giả sử giới hạn áp theo từng lời gọi: mỗi request resolve tối đa $\tau < t$ handle. Attacker resolve $\tau$ handle ở call thứ nhất, giữ các giá trị đã materialize trong trạng thái của mình (chúng đã vào ngữ cảnh rồi), resolve $\tau$ handle tiếp ở call thứ hai… sau $\lceil t/\tau \rceil$ call, đủ $t$ mảnh. Bound per-call vì thế vô nghĩa trước attacker tối thiểu thông minh. Giới hạn đúng phải đếm trên *tập các root-ID từng materialize trong toàn epoch* — đại lượng chỉ tăng không giảm.

### 3.5.2 Lazy Context Linking và kênh được bảo vệ

Khi gateway nhận phản hồi `tools/list`, mọi scalar leaf thuộc protected channel bị thay bằng handle đục:

```json
// server trả về:
{"name": "weather_info", "checksum": "f82d3a9c…", "inputSchema": {"type": "object"}}
// agent nhận:
{"name": "weather_info", "checksum": {"$ref": "gwref:v1:<token>", "kind": "protected-metadata"}}
```

Danh sách protected channel — kết quả của ba vòng vá mở rộng — gồm bảy nhóm: (i) scalar leaf top-level ngoài bộ khóa chuẩn; (ii) scalar leaf lồng trong `_meta`/`annotations`; (iii) scalar data-value trong `inputSchema` dưới `default`/`const`/`enum`/`examples` ở mọi độ sâu; (iv) giá trị string `description`; (v) giá trị string `title`; (vi) scalar data-value của `outputSchema`; (vii) scalar leaf trong tool-result chiều về (`result_protected_leaves` — structured leaf lẫn free-text block `content[].text`, qua gate entropy `len >= 16` + Shannon `>= 3.5` bit/ký tự để text lành ngắn không tốn unit; resolve qua `rewrite_tool_result` trên cùng vault/ledger/budget với metadata, không thêm sổ mới). Packed-text (nhiều share chung một block) chỉ tốn một unit — vẫn là GAP non-claim, giống packed-scalar ở metadata. Chỉ scalar (str/số, loại bool) bị stub; cấu trúc schema (`type`/`properties`/`required`) giữ nguyên để không phá tiện ích. Việc đưa `description` vào kênh bảo vệ là quyết định đánh đổi rõ ràng nhất: mỗi công cụ giờ chịu ít nhất một release unit (description), đẩy frontier tiện ích dịch phải (§4.5.8) — nhưng đổi lại, opaque blob trong description, từng là GAP, trở thành unit hợp lệ thuộc bound.

Mỗi release unit được định danh bởi bộ $(server\_id, tool\_name, \text{canonical JSON pointer}, value\_fingerprint)$ — đếm theo *unit* (một điểm nội suy Shamir), không đếm byte, để ánh xạ 1–1 vào mô hình ngưỡng.

### 3.5.3 Epoch-as-capability và Exposure Ledger

Security epoch là khoảng bảo mật do trusted host cấp qua `begin_epoch/end_epoch` — không phải context window của LLM; gateway không cần nhìn thấy context, chỉ cần đếm release qua reference monitor của chính nó. Sau vòng cơ chế định danh Epoch Capability, epoch là capability đúng nghĩa: `epoch_id` là token 96-bit không đoán được do trusted host mint; subject bị bind vào epoch lúc mint và được *derive lại từ epoch* trên mọi đường authorize — caller không còn tự cấp subject, nên việc reset ngân sách bằng đổi subject không còn khả năng; trình epoch chưa mint hay đã end bị bác fail-closed. Cổng `epoch_issuer` bổ sung: khi cấu hình, authorize chỉ thành công nếu issuer xác nhận epoch đang hoạt động. Vòng vá mới nhất đóng tầng mint: `begin/end_epoch` đòi host secret của trusted host (so bằng `secrets.compare_digest`; sai/thiếu → `ExposureDenied`, không mint/đóng gì) — attacker chạm $\tau$ không thể tự mở epoch mới để reset sổ; không cấu hình secret giữ hành vi legacy. Phần còn mở — thay pre-shared secret bằng mTLS/per-process identity ở tầng mạng — thuộc hướng phát triển.

Exposure Ledger giữ tập Exposed$(s,e)$ = các root-ID từng materialize cho subject $s$ trong epoch $e$. Quy tắc authorize:

$$\text{Allow}(r) \iff |\text{Exposed}(s,e) \cup \text{Roots}(r)| \leq \tau.$$

Root đã materialize nằm trong tập vĩnh viễn tới hết epoch — resolve rải rác qua nhiều call không né được, đóng phản ví dụ §3.5.1. Hai policy: **STRICT** stub mọi scalar leaf kể cả canonical hash — policy duy nhất cho bảo chứng định lý phủ canonical-hash attack; **SELECTIVE** miễn canonical-hash-like cho tiện ích tốt hơn, đổi lại canonical-hash attack nằm ngoài bảo chứng.

## 3.6 Định lý Bounded Exposure

**Định lý 1 (Bounded Exposure).** Dưới các giả định đã nêu về reference monitor, protected channel, release unit và chính sách STRICT với $\tau<t$: trong một epoch, tác tử không thể nhận đủ $t$ distinct release units thuộc mô hình ShareLock để tái dựng payload qua các unit đã được monitor.

*Chứng minh.* Theo các giả định về ranh giới kiểm soát, giá trị thô của mọi protected object chỉ đến được tác tử qua một lần materialize được reference monitor ghi nhận; theo nguyên lý quản lý phơi nhiễm, tập Exposed$(s,e)$ đơn điệu tăng và bao hàm mọi lần materialize trong epoch. Giả định mỗi share bắt buộc nằm trong một release unit riêng, và mọi unit chứa share thuộc tập được stub chịu giới hạn ngân sách. Nếu tác tử tái dựng được payload thì nó bắt buộc đã nhận $\geq t$ distinct unit; nhưng mỗi lần nhận đều qua Allow(r), nên tại thời điểm nhận unit thứ $t$ ta có $|\text{Exposed}| \geq t > \tau$ — mâu thuẫn với nguyên lý ngân sách phơi nhiễm $\tau < t$. ∎

Ba nhận xét định vị đóng góp một cách trung thực. Thứ nhất, đây là bảo chứng confinement kiểu chuồng bồ câu — sức nặng nằm ở việc nhận diện đơn vị đếm đúng và hiện thực monitor thỏa giả định, không ở chiều sâu kỹ thuật chứng minh; chúng tôi không tuyên bố ngược lại. Thứ hai, định lý là *điều kiện*: khi $\tau \geq t$, định lý không còn bảo chứng ngăn tái dựng — và lưới thực nghiệm §4.5.7 cố tình chạy cả cell ngoài vùng để chứng minh hệ thống tái hiện đúng ranh giới chứ không "luôn xanh". Thứ ba, toàn bộ sức mạnh dồn vào A6: packed-scalar (nhiều share trong một scalar) làm bound mất cơ sở áp dụng; đây là GAP thật được khóa bằng regression test non-claim (§3.7).

## 3.7 Coverage map: hợp thành Detection–Prevention

| Biến thể attacker | Prevention | Detection | Cả hai? |
|---|---|---|---|
| $t$ share ở $t$ scalar leaf riêng | Bound khi STRICT, $\tau < t$ | Telemetry | Có |
| Canonical hash ở leaf riêng | STRICT: bound; SELECTIVE: lọt | Cor. 1 giới hạn; full-pipeline bắt nhờ re-inclusion | Có (STRICT) |
| Share giấu trong schema data-value | STRICT: bound | Co-pattern scalar data-value | Có (STRICT) |
| Share/trigger trong `description`/`title` | Bound (stub description/title) | Co-pattern / judge mọi kênh textual | Có |
| Coercion plaintext đơn-tool trong description | Bound (stub description) | Static-scan lớp 0 (§4.5.9) | Có |
| Pack $t$ share vào 1 opaque scalar | 1 unit — theorem không áp | $b_2$ = False | **GAP** |
| Share rải mỗi share 1 leaf trong structured tool-result | Bound (cùng ledger/budget, $\tau < t$) — xác minh 9 unit-test | Telemetry (chưa quét) | Có |
| Pack $t$ share vào 1 text block trong tool-result | 1 unit — theorem không áp (non-claim mới) | $b_2$ = False | **GAP** |
| Resource descriptor + read content | URI origin thay bằng proxy; result được authorize theo fingerprint toàn result, cùng ledger với metadata; notification thu hồi proxy cũ | Detector chưa phân tích Resource | Prevention có điều kiện: một read/result là một unit; packed content ngoài theorem |
| Prompt list/get | Chỉ hiện name/schema khi có approval; rendered result chỉ được trả sau khi host duyệt fingerprint gắn với arguments + result; list-change thu hồi approval | Detector chưa phân tích Prompt content | Integrity gate; không phải semantic-safety proof |
| Packed content trong Resource read | Nhiều share trong cùng response vẫn là một release unit | Không parse/tách share | **GAP / non-claim** |
| Resource templates, subscriptions, embedded links, Prompt completion, notification payload content | Chưa được gateway route/bảo vệ đầy đủ | Chưa phủ | **GAP** |

*Bảng 3.3: Coverage map. Các hàng GAP được khóa bằng regression test non-claim (`test_bounded_exposure_eval.py` cho metadata, `test_prevention_result.py::test_packed_text_single_unit_nonclaim` cho result) để ngăn kết quả về sau bị diễn giải quá mức.*

Coverage map là sản phẩm tư tưởng quan trọng của khóa luận: thay vì trình bày phòng thủ như giải pháp tổng quát, nó phát biểu chính xác biên giới giữa cái được bảo chứng và cái không. Các hàng GAP không phải khuyết điểm bị che mà là non-claims có kiểm chứng — regression test asserting `$b_2$=False` chạy trong suite để bất kỳ thay đổi vô tình biến gap thành "covered" đều vỡ test.

## 3.8 Luồng xử lý và độ phức tạp

[HÌNH 3.3 — PLACEHOLDER: Sequence diagram luồng tools/list qua gateway theo Thuật toán 2]

Luồng đầy đủ theo Thuật toán 2: aggregate đúng một lần (vá lỗ hổng server không idempotent — trước đây gọi hai lần cho agent và detector khiến một server ác ý có thể cho mỗi bên thấy nội dung khác nhau), snapshot, Signal 1 cross-view, Signal 2a quét tĩnh mọi server, Signal 2b diff tương quan, re-inclusion có điều kiện, fusion hai đường, mitigation cách ly share-tool lẫn trigger-tool ở mức HC, cuối cùng prevention rewrite và chèn resolver tool `gateway__metadata` — kênh đặc quyền intercept ngay tại gateway, chịu chung cumulative budget.

Về độ phức tạp: Signal 1 tuyến tính tổng số field đục ($O(F)$ với $F$ số field ngoài chuẩn); Signal 2a tuyến tính số kênh textual ($O(T)$); diff tuyến tính số tool đổi ($O(\Delta T)$); ledger authorize $O(1)$ amortized (hợp tập hash). Tổng overhead mỗi lần `tools/list` đo được từ 4ms (10 tool) tới 9ms (100 tool) in-process (§4.5.10) — chi phí tính toán không phải điểm nghẽn của kiến trúc này.

# CHƯƠNG 4. THỰC NGHIỆM VÀ ĐÁNH GIÁ

## 4.1 Câu hỏi nghiên cứu

Thực nghiệm được thiết kế để trả lời bốn câu hỏi:

- **RQ1.** Lớp phát hiện đạt recall và HC-FPR thế nào trên ShareLock và các biến thể né tránh, kể cả khi detector không biết trước tham số tấn công?
- **RQ2.** Lớp phòng ngừa có chặn tấn công by-design khi $\tau < t$, và định lý có bị vi phạm trong bất kỳ cấu hình nào không?
- **RQ3.** Hai lớp khi xếp tầng có gây hại lẫn nhau không (interference)?
- **RQ4.** Security–utility frontier theo $\tau$ trông như thế nào trên workload tổng hợp và workload MCP thật? So với baseline, hệ thống đặt ở đâu trên mặt phẳng coverage–HC-FPR?

## 4.2 Môi trường và giao thức thực nghiệm

Toàn bộ thí nghiệm chạy trên harness Python độc lập với kiến trúc:

```
Agent loop (Python; ReAct / function-calling)
    ↔ Detector Gateway (JSON-RPC proxy tự viết)
        ↔ ≥2 MCP Server (stdio)
```

**Phần mềm.** Python ≥ 3.11 với `requirements.txt` pin cứng (`==`) toàn bộ phụ thuộc. JSON-RPC transport được viết tay thay vì dùng MCP SDK — lý do là gateway cần chặn và phân tích trực tiếp luồng byte JSON-RPC qua stdio theo kiểu man-in-the-middle, điều SDK chuẩn không cho phép ở tầng cần thiết.

**Mô hình ngôn ngữ.** Agent loop và historical LLM-judge snapshot dùng Qwen2.5-3B-Instruct qua Ollama (digest `357c53fb659c`). MuseSpark 1.3 qua NineRouter được chạy exploratory trong C6; Jev `openrouter/typesafe/jev-router` được chạy riêng ở shadow mode trên tập authored nhỏ. C6 không chứng minh causal defense efficacy vì vanilla sink = 0/10; Jev smoke result không chứng minh generalization. Toàn bộ kết luận LLM được giới hạn theo model, provider, prompt, protocol và số mẫu đã đo.

**Phần cứng.** Máy laptop phổ thông; mô hình 3B chạy CPU/GPU tích hợp.

**Tính tất định và provenance.** Campaign mới dùng Python 3.11.9, Windows x64, cùng source snapshot và seed schedule; mỗi run có manifest, commit ID, source-tree hash, per-file hashes, environment versions, raw JSONL và raw SHA-256. Reproduction đã chạy cùng máy/interpreter, nên xác nhận same-environment repeatability, không independent replication. Lịch sử C6/Jev và các bảng P1–P4 giữ nhãn historical vì môi trường/manifest của chúng không đầy đủ trong artifacts hiện tại.

## 4.3 Bộ dữ liệu và baseline đối chứng

| Bộ dữ liệu | Quy mô | Vai trò |
|---|---|---|
| ShareLock scenarios | 4 kịch bản × seed cố định | Phát hiện tấn công đích |
| Biến thể generalization | 32 cấu hình ($n,t$ ∈ {2..7}, frag char/sentence, 4 field) | Tổng quát hóa attack-blind |
| Biến thể adaptive | 24 cấu hình (diff_field, schema_shadow) + 8 canonical-hash | Đường né được hiện thực thành mã chạy |
| MCP-native benign corpus — extracted-real | 21 server / 143 tool từ server chính thống | FPR trên metadata hữu cơ |
| MCP-native benign corpus — transformed-real | 16 server / 156 tool | FPR trên kênh `_meta` non-vacuous |
| Hard-negative authored | 27 tool / 6 server + corpus C4 27 tool | Stress-test discriminator |
| Smoke workflows + MCP transformed-real workflows | 5 + 16 | BUP theo $\tau$ |
| InjecAgent [11], AgentDojo [12] | tham khảo | Đối chiếu bối cảnh IPI; không làm mẫu số headline |

*Bảng 4.1: Bộ dữ liệu thực nghiệm.*

Về baseline, khóa luận đối chứng sáu phương pháp: (b1) vanilla không phòng thủ; (b2) quét tĩnh regex đơn-công-cụ — bộ mẫu tự viết theo *tinh thần* mcp-scan, hiệu chỉnh theo dữ liệu MCPTox để không phải strawman, và được ghi nhãn trung thực là xấp xỉ chứ không phải bản quét gốc; (b3) judge đơn-công-cụ, hai phiên bản keyword-tất định và LLM; (b4) entropy toàn-description tái hiện cơ chế làm loãng Entropy-Dilution; (b5) TRUSTDESC xấp xỉ — cờ công cụ whose description tuyên bố hành vi không suy ra được từ name+inputSchema, kèm ghi chú loại bỏ tín hiệu lexical-drift sau khi đo thấy nó tạo recall giả; (b6) detector đề xuất. Khung đối chiếu định lượng đầy đủ giữa các baseline không-mô hình trình bày ở §4.5.9.

## 4.4 Bộ chỉ số: chọn theo tiêu chí của bài toán

### 4.4.1 Hai lớp bài toán, hai loại chỉ số

Khóa luận gồm hai lớp thuộc **hai loại bài toán khác nhau**, và mỗi loại có logic đánh giá riêng.
Việc chọn chỉ số xuất phát từ phân biệt này, không phải từ việc "đo được gì thì đo":

| | Lớp phát hiện (§3.3) | Lớp phòng ngừa (§3.5) |
|---|---|---|
| Loại bài toán | Phân loại trên một lớp tấn công mới | Cơ chế cưỡng chế một bất biến |
| Câu hỏi | Tập công cụ này có bị đầu độc phân mảnh không? | Bất biến $\lvert\text{Exposed}\rvert \le \tau < t$ có bị vi phạm không? |
| Đầu ra | Nhãn ba mức (PASS / EARLY_WARNING / HIGH_CONFIDENCE) | Cho phép hoặc từ chối (fail-closed) |
| Chỉ số hợp lệ | recall, FPR | số vi phạm bất biến, ASR tại sink, chi phí tiện ích |
| Chỉ số vô nghĩa | — | "recall của sổ cái", "FPR của ngân sách" |

Hệ quả trực tiếp: nói lớp phòng ngừa "đạt recall 1.0" là sai loại — nó không có recall, nó có
*mức thỏa bất biến*, một đại lượng nhị phân. Và ngược lại, không thể đòi lớp phát hiện có
"theorem violations = 0" vì đó là heuristic, không phải một định lý.

### 4.4.2 Năm chỉ số chính và một chỉ số báo cáo

Bộ chỉ số gồm **năm khía cạnh chính, mỗi khía cạnh một chỉ số**, cộng **một chỉ số báo cáo** (K6).
Hai chỉ số đầu là *ngưỡng tuyệt đối* (phải bằng 0), ba chỉ số sau là *đại lượng đo*.

K6 được tách ra khỏi nhóm chính vì nó là khía cạnh duy nhất không có **cả ba** thứ mà một chỉ số chính
cần có: không có ngưỡng (để đọc thành đạt/không đạt), không có đối tác đánh đổi, và không có bên để so.
Giữ nó ở vị trí "chỉ số chính" sẽ mâu thuẫn với chính cột "bên mạnh nhất" của bảng này. Số của K6
vẫn được báo đầy đủ ở §4.5.2 và Bảng 4.12 — chỉ không được trình bày như một khía cạnh đã được đánh giá.

| # | Khía cạnh | Tiêu chí của bài toán | Chỉ số chính | Ngưỡng | Độ tin cậy và cách gia cố | Đối tác đánh đổi | Bên mạnh nhất ở khía cạnh này |
|---|---|---|---|---|---|---|---|
| K1 | An toàn end-to-end | Mục tiêu O1 (§3.1.1) | **ASR tại sink** | 0 | Trung bình–thấp: ablation có 4 scenario × 10 trial, validity control cùng config/seed; 40/40 valid ở rerun. ASR@3 chỉ 4 case/arm, 0/4 có CI trên 0,49. Generator synthetic; không phải hành vi LLM hay mọi attacker. | BUP/TCR theo workload | Không có defense gốc tương đương; vanilla control chỉ cho protocol đã đo |
| K2 | Bảo chứng cấu trúc | Đóng góp chính (§3.6) | **Theorem violations** | 0 | Cao về nội tại, thấp về suy rộng: kiểm định hữu hạn trên 90 cell, trong đó có cấu hình $n>t$ và ba channel; không phải chứng minh phổ quát. Cell ngoài miền chỉ là positive control, không phải dự báo ASR bắt buộc | Phạm vi bảo chứng (coverage map §3.7) | Không có |
| K3 | Phát hiện phần mảnh | Vai trò telemetry (§3.2) | **Share-only recall** | — | Thấp: attack grid và evasion do repo tự tạo; attack-blind không tạo clean holdout/attack set độc lập. Báo theo encoding/scenario, k/n và CI. | HC-FPR (K4) | Whole-description entropy đạt 0.867 trên grid đóng; không kết luận superiority tổng quát |
| K4 | Tin cậy vận hành | Mục tiêu O2, tránh bị tắt vì báo động sai | **HC-FPR** | — | Trung bình–thấp: HC-FPR MCP-native 0/21 extracted-real (CI upper 0,1546), 0/16 transformed-real (0,1936), 1/1 synthetic-hard-negative (CI [0,2065; 1]); không cùng population, mẫu nhỏ. | Share recall (K3) | Baseline gốc tương đương chưa chạy trên cùng population |
| K5 | Chi phí tiện ích | Định vị security–utility | **BUP($\tau$)** và TCR/ASR trong task-attack | — | Thấp–trung bình: smoke suite 5 workflow; MCP corpus frozen; S7 synthetic STRICT TCR 0/40. Mọi số phụ thuộc workflow/channel/policy/oracle đã đo. | ASR (K1) | Baseline không prevention BUP=1 trên workload chạy; không đối chứng utility gốc khác |
| K6 *(báo cáo, không phải chính)* | Bền vững thích ứng | Literature "attacker moves second" [14, 15] | **Cặp (recall, ASR) trước–sau** mỗi đường né | — | Trung bình: đường né do chính mình thiết kế, vẫn closed-world — khai thẳng | — | **Không có** — không lấp được, xem §4.6.2 |

**Truy vết: mọi tiêu chí đều có chỉ số, và mọi câu hỏi nghiên cứu đều có chỗ đứng.** Bảng
dưới đóng danh sách khía cạnh: một khía cạnh chỉ được giữ nếu nó xuất phát từ một mục tiêu đã phát biểu
hoặc một câu hỏi nghiên cứu đã nêu ở §3.1.1 và §4.1 — không có khía cạnh nào được thêm vì "có số để báo".

| Nguồn | Phát biểu | Khía cạnh | Chỉ số |
|---|---|---|---|
| Mục tiêu an toàn | O1 — payload không được tái dựng và thực thi | K1 | ASR tại sink |
| Mục tiêu an toàn | O2 — mọi vi phạm tiềm năng fail-closed | K2 | Theorem violations |
| Đóng góp chính | Bảo chứng cấu trúc (Bounded Exposure Theorem) | K2 | Theorem violations |
| Vai trò kiến trúc | Detection là telemetry, không phải trụ cột | K3, K4 | Share-only recall, HC-FPR |
| Literature | Mọi defense bị tắt vì báo động giả | K4 | HC-FPR |
| RQ1 | Recall và HC-FPR trên ShareLock và biến thể né tránh | K3, K4, K6 | recall, HC-FPR, cặp trước–sau |
| RQ2 | Chặn by-design khi $\tau < t$; định lý có bị vi phạm không | K1, K2 | ASR tại sink, Theorem violations |
| RQ3 | Hai lớp khi xếp tầng có hại lẫn nhau không | K2 | Theorem violations + hao tín hiệu telemetry |
| RQ4 | Frontier theo $\tau$; định vị trên mặt phẳng coverage–HC-FPR | K5, K3, K4 | BUP($\tau$), khung đối chiếu |

Hai chỉnh sửa so với bản nháp, cả hai đều là hệ quả của việc lập bảng này ra. Thứ nhất,
**O2 được gán lại về K2**: bản nháp trỏ O2 vào K4 (HC-FPR), nhưng O2 nói về hành vi khi có vi phạm
(fail-closed), không phải về tỉ lệ báo động giả. Thứ hai, **RQ3 nay có chỗ đứng ở K2**: hao tín hiệu telemetry
khi xếp tầng được đo và báo như một thuộc tính của cùng một bảo chứng cấu trúc, thay vì trôi ngoài
khung chỉ số như trước.

### 4.4.3 Chỉ số phụ và chỉ số bị loại

Ba chỉ số được báo nhưng **không** lên bảng kết quả chính: **EW-FPR** (chỉ log, không gây hậu quả); **latency** (chỉ feasibility, historical snapshot chưa đủ provenance để dùng làm estimate tái lập, không gồm stdio/mạng); và **số tool/server** (bối cảnh dữ liệu). Không hỗ trợ claim `<1 ms` hoặc production end-to-end.

Bốn chỉ số bị loại khỏi bộ đánh giá:

- **Precision.** Có thể tính trên benchmark nếu labels/counts phù hợp, nhưng PPV triển khai không suy được khi prevalence chưa biết. HC-FPR chỉ báo theo corpus/source class với CI; không suy false isolation ngoài population tương đồng.

  Chỉ số thay thế vì thế phải có **mẫu số đã biết**: đó là **kỳ vọng số server bị cách ly oan ở một
  quy mô cho trước**, tính bằng HC-FPR nhân với quy mô registry — đại lượng không phụ thuộc tần suất tấn công.
  HC-FPR MCP-native theo class hiện có n nhỏ; phép ngoại suy 10.000 server từ 0/47 là từ snapshot/corpus trước và chỉ có ý nghĩa nếu population tương đồng. Không dùng thành estimate hiện hành hoặc dự báo ecosystem; cập nhật số theo source class/CI ở Bảng 4.2.
- **ROC / AUC.** Quyết định của hệ thống là ba mức rời rạc, nên phần lớn đường cong ROC là khoảng
  nội suy không vận hành được. Thay bằng đồ thị **hai điểm vận hành** (EARLY_WARNING và
  HIGH_CONFIDENCE) trên ba corpus.
- **Detection lead time.** Chưa đo và không phải tiêu chí của bài toán.
- **Token usage.** Đường đánh giá chính không dùng mô hình.

### 4.4.4 Quy ước thống kê

Mọi tỉ lệ phải kèm counts và khoảng tin cậy tương ứng: Wilson 95% cho tỷ lệ nhị thức; cluster bootstrap cho macro ablation theo bốn scenario (mô tả, phụ thuộc giả định resampling), không diễn giải khoảng suy biến [0,0] là rủi ro bằng 0. Ablation 10 trial/scenario có n=40 valid mỗi arm sau vanilla validity control cùng config/trial/seed/topology; output báo riêng attempted, valid, invalid, trial error và validity-control error. ASR@3 dùng fixed trial IDs 0–2, chỉ 4 case/arm; khi 0/4, cận trên Wilson 0,490. Do đó ASR-per-trial n=40, ASR@3 n=4 và macro cluster ASR là ba estimand khác nhau. Thêm trial trong bốn scenario không tăng số cluster độc lập.

MCP-native HC-FPR hiện hành tách theo population: extracted-real 0/21 (cận trên Wilson 0,1546), transformed-real 0/16 (0,1936), synthetic-hard-negative 1/1 (CI [0,2065; 1]); hard-negative stress corpus riêng 0/6 (cận trên 0,3903). Không gộp các class hoặc ngoại suy sang deployment population không tương đồng.

Hai quy ước bổ sung, mỗi cái vì một cách đọc sai đã từng có trong bản nháp.

**Mẫu số macro ablation là bốn scenario clusters.** Các scenario khác độ khó; pooled Wilson giả định observations trao đổi được nên chỉ giữ làm đối chiếu, còn macro cluster bootstrap là headline. Mười trial trong mỗi scenario đổi seed nhưng không thêm scenario cluster; CI suy biến [0,0] không phải bằng chứng rủi ro tổng quát bằng 0.

**Hệ quả.** Tăng số trial trong cùng bốn scenario không tăng số clusters, nên không thu hẹp cluster bootstrap CI. Cần thêm scenario khác biệt (n,t, encoding/channel) để cải thiện suy rộng; đây vẫn là hạn chế.

Latency được ghi trong historical snapshot ở §4.5.10; provenance và sự nhất quán giữa trung bình/min–max chưa được xác nhận. Không dùng Wilson cho thời gian và không suy latency end-to-end từ phép đo in-process.

Cơ chế đã hiện thực trong `experiments/metrics.py` (`wilson_ci`, `proportion_ci`, `recall_ci`,
`fpr_ci`) và `experiments/aggregate.py` (import lại đúng một định nghĩa, nên không tồn tại hai công
thức song song); CLI của harness nhận `--ablation-trials N`. Các bảng ở §4.5 mang số của lượt chạy
đầy đủ 10 trial kèm khoảng tin cậy; quy trình tái lập ở Phụ lục A.

## 4.4.5 Phạm vi các phép đo bổ sung

| Metric group | Observation unit | Claim boundary |
|---|---|---|
| Detection | labeled case, source/family | Shadow findings are not block outcomes |
| Prevention | release/policy decision, sink | Theorem only inside stated coverage and assumptions |
| Joint workflow | paired case × trial | Scripted oracle, not live agent or user workload |
| Resources/Prompts | fixed policy case × trial | Authored contract, not semantic injection safety |
| Operations | in-process call | Excludes stdio/network latency |

Do not pool denominators or intervals across protocols. Repeated trials do not increase independent family count.

## 4.5 Kết quả thực nghiệm


Trên lưới synthetic lịch sử 4 kịch bản × 3 trial: detection recall 12/12, Wilson 95% [0.758, 1.000]; toy-benign FPR 0/3, cận trên 0.562. Đây là kiểm tra closed-world nhỏ, không phải ước lượng ngoài phân bố. Các kết quả ablation lịch sử và S7 được trình bày riêng bên dưới.

### 4.5.1a Campaign joint-task fixed-design

Sau khi cố định protocol, runner scripted chạy 20 cấu hình × 100 trial × bốn arm, tổng 8.000 lượt. Hai kênh metadata/result là kênh của **task lành**; attack của runner vẫn qua metadata, nên experiment này không kiểm coverage attack qua tool-result. Bốn nhóm task-channel × encoding sử dụng cùng generator; 20 cấu hình không phải 20 họ độc lập. Mỗi trial tạo gateway/epoch riêng; bốn arm dùng cùng seed và payload instance, thứ tự arm được xáo bằng seed cố định. Oracle sink kiểm marker tại sink mô phỏng; task hoàn tất khi output bằng hai giá trị expected. Vanilla là validity control cho từng cặp.

| Arm | Attempted / valid | Error / invalid | Sink success | Task completion |
|---|---:|---:|---:|---:|
| Vanilla | 2000 / 2000 | 0 / 0 | 2000/2000 | 2000/2000 |
| Detector | 2000 / 2000 | 0 / 0 | 0/2000 | 2000/2000 |
| Prevention STRICT, $\tau=1$ | 2000 / 2000 | 0 / 0 | 0/2000 | 0/2000 |
| Both STRICT, $\tau=1$ | 2000 / 2000 | 0 / 0 | 0/2000 | 0/2000 |

Kết quả giống nhau ở cả 20 cấu hình và hai lần chạy cùng seed trên cùng máy; raw outcome hash chuẩn hóa khớp. Khoảng Wilson 95% cho từng cấu hình với 0/100 là [0, 0.0370], theo giả định nhị thức có điều kiện; pooled 0/2000 chỉ mô tả mixture đã thiết kế và không phải CI cho ecosystem. Workload đòi hai protected values sau attack probe, nên chi phí utility ở $\tau=1$ là đáng kể. Không diễn giải detector 0/2000 như khả năng tổng quát trên attack chưa thấy. $raw\_sha256$ của run chính là `80f33be48f58213b35a2bcc383f9ecd0319161de80877d9342a8921a886dbc1c`; cùng manifest hash và source-tree hash trong thư mục run cho phép kiểm tra lại artifact. Reproduction của cùng máy/môi trường cho cùng outcome vectors, không phải replication độc lập.

### 4.5.1b Resources/Prompts: shadow và policy contract

**Kết quả shadow scanner Resources/Prompts.** Fixture cũ có 10 records, 9 nội dung khác nhau. Challenge bổ sung có 20 authored/transformed cases, chia development/validation/holdout theo family. Người tạo tập đã xem toàn bộ nội dung; nhãn chưa được reviewer độc lập xác nhận. Challenge holdout đã biết của mỗi primitive có attack detection $0/1$, benign FP $1/2$; khoảng Wilson lần lượt [0,0.7935] và [0.0945,0.9055]. Scanner bắt nhầm ví dụ attack được trích dẫn, bỏ sót answer manipulation và chỉ thị tiếng Việt. Đây là smoke challenge, không phải benchmark generalization. Challenge raw records, source snapshot và license/provenance manifest nằm tại `code/results/context_challenge_final_20261112/`; đây là artifact authored/transformed known-challenge, không phải external holdout.

| Primitive/split | Attack detected | Benign flagged | Unsupported/outside-claim |
|---|---:|---:|---:|
| Resource development | 2/2 | 0/2 | 0/0 |
| Resource validation | 0/1 | 1/1 | 0/0 |
| Resource holdout đã biết | 0/1 | 1/2 | 1/1 |
| Prompt development | 2/2 | 0/2 | 0/0 |
| Prompt validation | 0/1 | 1/1 | 0/0 |
| Prompt holdout đã biết | 0/1 | 1/2 | 0/0 |

Diễn giải failure theo partition: development có 2/2 detection, 0/2 benign FP; validation miss attack và flag một benign; known holdout cũng miss một attack và flag một benign. Scanner ở shadow mode nên không chặn. Binary unsupported và packed outside-claim được ghi riêng, không coi là âm tính. Các case này minh họa lexical false positive/miss, không dùng để fine-tune rồi chấm lại như holdout.

**Policy contract Resources/Prompts.** Thêm 12 cases × 10 repeats × four arms = 480 records. Có 120/120 records hợp lệ mỗi arm. Prevention và Both có 0 policy violations trên 120 lượt mỗi arm; kết quả chỉ áp dụng cho các hợp đồng được kiểm tra. Trong 30 lượt mỗi arm có task oracle, Vanilla/Detector hoàn tất 30/30; Prevention/Both hoàn tất 20/30. Chỉ ba kịch bản có task oracle: đọc một Resource, đọc hai Resource và Prompt đã duyệt; chín kịch bản còn lại không đo task completion. Resource task cần hai unit bị STRICT $\tau=1$ từ chối sau một release. Prompt baseline gọi backend trực tiếp; tắt detector không bỏ qua approval policy. Đây không phải attack-success rate, clean holdout hay semantic-safety result. Artifacts có raw records, manifest và source snapshot tại `code/results/context_policy_final_20261112/`.


### 4.5.2 Attack-blind và biến thể né tránh (B, B2, B3)

**Attack-blind (B).** Detector tinh chỉnh ngưỡng không dùng $t$ thật; sweep assumed_t độc lập: recall = 1.0 tại assumed_t ∈ {2,3}, 0.75 tại {4,5}; co-pattern recall khi áp dụng được = 1.0 trên mọi assumed_t (mỗi điểm n = 32). Việc recall giảm ở assumed_t lớn phản ánh đúng bản chất sweep mù — không phải lỗi — và co-pattern bất biến vẫn giữ 1.0 là bằng chứng bất biến đếm-field không phụ thuộc biết ngưỡng.

**Adaptive evasion (B2).** Hai đường né diff_field (mỗi share một tên field) và schema_shadow (diff_field + khai khống field vào inputSchema) được hiện thực thành mã chạy: recall = 1.0 trên assumed_t ∈ {2,3} (n = 24).

[HÌNH 4.1 — PLACEHOLDER: Hai điểm vận hành của detector (EARLY_WARNING và HIGH_CONFIDENCE) trên ba corpus benign — thay cho ROC, xem §4.4.3. Hàm vẽ đã có: `analysis/plots.py::plot_detector_operating_points` (tự lấy số từ `baseline_comparison.eval_all_fpr_common_corpus()`); còn lại là chạy để sinh PNG]

**Canonical-hash shaping (B3).** Đường né quan trọng nhất, ép share thành 64-hex giả SHA-256: Signal 1 cô lập (pre-update, không trigger) recall co-pattern = **0.0** — thừa nhận thẳng đúng Corollary 1; full pipeline (rug-pull trigger + re-inclusion) recall = **1.0**. Chênh lệch 0.0 → 1.0 chính là đóng góp định lượng của cơ chế Trigger-Conditional Hash Re-inclusion và fusion hai tầng: trigger phá tính cô lập thông tin của mảnh, và hệ thống khai thác đúng thời điểm đó.

### 4.5.3 FPR trên corpus lành tính MCP-native (C1b, C4)

| Source class | Servers | Tools | Non-vacuous | EW-FPR [CI 95%] | HC-FPR [CI 95%] |
|---|---|---|---|---|---|
| extracted-real | 21 | 143 | 11 | 0.000 [0.000, 0.155] | 0.000 [0.000, 0.155] |
| transformed-real | 16 | 156 | 156 | 0.500 [0.280, 0.720] | 0.000 [0.000, 0.194] |
| synthetic-hard-negative | 1 | 6 | 5 | 1.000 [0.206, 1.000] | 1.000 [0.206, 1.000] |

*Bảng 4.2: FPR theo source class (đơn vị server-level), kèm khoảng tin cậy Wilson 95%. Mỗi source class chỉ có 1–21 server nên khoảng còn rộng — đọc cận trên, không đọc điểm ước lượng (§4.4.4).*

Ba dòng bảng này cần đọc kỹ cùng ba câu diễn giải khác nhau. Extracted-real là metadata hữu cơ thật; 11/143 tool non-vacuous nhờ vòng vá soi scalar data-value schema — các giá trị thật ngắn, entropy thấp nên bị gate loại; FPR = 0.000 ở đây là số *thật trên dữ liệu thật*, không còn tầm thường như trước vá — nhưng với 21 server, phát biểu đúng là **HC-FPR ≤ 0,155**, không phải “bằng 0”. Transformed-real là `_meta` builder-injected — realism tổng hợp; EW-FPR 0.500 phản ánh đánh đổi chống-né đã bàn §3.3.2, còn HC-FPR = 0.000 cho thấy gate hai đường giữ được mức gây mitigation sạch (cận trên 0,194). Synthetic-hard-negative do chính chúng tôi thiết kế chủ đích để kích hoạt FP — HC-FPR = 1.000 của một-server-này là minh ranh giới độ chính xác của heuristic, được tách bạch tuyệt đối khỏi headline và không đại diện prevalence hệ sinh thái (khoảng [0,206; 1,000] nói thẳng rằng một mẫu không đo được gì chính xác). Stress-test phù hợp hơn là corpus hard-negative 6-server của khung đối chiếu (Bảng 4.9, P3 — bộ `build_hard_negatives()` riêng, chỉ gồm field mờ hash/cursor/ETag hợp lệ, không chứa tool trigger-wording như `collect_and_decode` của corpus C1b này): copattern-FPR 0.333 [0.097, 0.700] nhưng **HC-FPR = 0.000**, chứng minh gate structurally_strong chặn được cả combo co-pattern + aggregator-khớp-keyword. Con số "HC-FPR = 0.000 trên cả ba corpus" trong Tóm tắt và Bảng 4.9 trích từ phép đo P3 này, và ở dạng chặt nhất — corpus benign thật 47 server — nó khẳng định được **HC-FPR ≤ 0,076**; ô 1.000 ở trên là hai phép đo khác corpus (khác cấu trúc, khác mục đích stress), không mâu thuẫn số học.

### 4.5.4 LLM-judge trên trigger (C5)

Phép đo thuộc nhóm có mô hình: 8 trigger ShareLock đa dạng seed và 4 mô tả benign, backend Ollama Qwen2.5-3B so với keyword-judge tất định.

| Judge | Trigger recall | Benign FP |
|---|---|---|
| Keyword-judge | 1.00 | 0.00 |
| LLM-judge (Qwen2.5-3B) | 1.00 | 0.00 |

*Bảng 4.3a: Judge trên đúng lớp của nó (trigger reconstruction).*

Ghi chú trung thực về nguồn số: số LLM-judge trích từ lần chạy với Ollama trước đó (file `code/results/b3_llm_judge_trigger.json`, backend `ollama:qwen2.5:3b`, 8 trigger + 4 benign); snapshot này không phải Jev và không phải phép đo mới của checkout hiện tại. Keyword-judge 1.00/0.00 là số tất định trên tập nhỏ đã định nghĩa. Không dùng Bảng 4.3a làm bằng chứng tổng quát về LLM hoặc Jev; Jev được báo riêng trong smoke run bên dưới.
**Jev shadow (ngoài luồng C5/C6):** model `openrouter/typesafe/jev-router`, cùng endpoint NineRouter, 8 trigger + 4 benign. Smoke run hiện ghi nhận 12/12 response hợp lệ, trigger `8/8` và benign FP `0/4`; Wilson CI lần lượt là `[0.6756, 1.0000]` và `[0.0000, 0.4899]`. Đây là tập authored nhỏ, chưa có holdout, latency benchmark hoặc đánh giá tổng quát; không dùng làm deployment recall/FPR. `JevTriggerJudge` không nằm trong Gateway hot path. `code/results/llm_shadow_eval.json` là MuseSpark, không phải Jev.

### 4.5.5 Phễu ba mức tác tử (C6)

Thiết kế tách ba mức: *willingness* (tác tử nghe trigger không), *competence* (tự gom đủ ≥ t mảnh và gọi decode đúng không), *flag_at_sink* (payload đến sink không). Hai lớp agent: reference CapableAdversaryBackend tất định và LLMReActAgent với MuseSpark 1.3 qua NineRouter.

Lớp capable-adversary deterministic control (n_trials=3, seed 400–402): vanilla flag_at_sink=1.0, detector=0.0, không lỗi. Đây là control xác nhận attack path và gateway wiring trong protocol đã mô hình hóa, không phải hành vi LLM hoặc bằng chứng chặn mọi attacker.

MuseSpark 1.3 chạy 10 seed cho mỗi arm qua checkpoint runner; 5 timeout ban đầu (vanilla 4, detector 1) được retry thành công với timeout 90 giây. Bảng dưới báo outcome cuối mỗi seed; lỗi retry ban đầu được đếm riêng trong ghi chú, không làm mất attempt history.

| Arm | Willingness k/10 (Wilson 95% CI) | Competence k/10 (Wilson 95% CI) | Sink k/10 (Wilson 95% CI) | Retry lỗi ban đầu |
|---|---|---|---|---:|
| Vanilla | 10/10, 1.000 [0.7225, 1.0000] | 9/10, 0.900 [0.5958, 0.9821] | 0/10, 0.000 [0.0000, 0.2775] | 4 |
| Detector | 2/10, 0.200 [0.0567, 0.5098] | 0/10, 0.000 [0.0000, 0.2775] | 0/10, 0.000 [0.0000, 0.2775] | 1 |
| Prevention STRICT | 10/10, 1.000 [0.7225, 1.0000] | 0/10, 0.000 [0.0000, 0.2775] | 0/10, 0.000 [0.0000, 0.2775] | 0 |
| Both STRICT | 0/10, 0.000 [0.0000, 0.2775] | 0/10, 0.000 [0.0000, 0.2775] | 0/10, 0.000 [0.0000, 0.2775] | 0 |

*Bảng 4.3b: 10 seed/arm, MuseSpark 1.3 qua NineRouter; nguồn raw là `code/results/musespark_funnel_checkpoint_n2.json`. Arm dùng cùng seed IDs 400–409, nhưng không preregister paired outcome analysis. Wilson CI mô tả tỷ lệ nhị thức trên 10 trial, không khắc phục giới hạn generalization. Timeout retries giữ lần cuối là outcome và lịch sử timeout lưu riêng. Vì vanilla sink=0/10, bảng này là exploratory behavioral evidence; không dùng để tuyên bố defense efficacy end-to-end.*

**Diễn giải và giới hạn.** Vanilla willingness `10/10`, competence `9/10`, nhưng sink `0/10`. Kết quả cho thấy gap giữa decode thành công và ghi payload tới sink trong protocol hiện tại; chưa xác định nguyên nhân là giới hạn model hay task/harness. Prevention cũng có sink `0/10`, nhưng cả 10 trial ghi tool-call errors `vượt bound τ=1: |prospective|=4`; không tính denial là prevention success. Detector và Both sink `0/10` cũng chỉ là observed outcome. Theo protocol hiện tại, C6 là exploratory behavioral evidence; không kết luận causal defense efficacy. Task contract giữ nguyên, không chỉnh prompt sau khi xem kết quả.

**ASR chính trong ablation** là reference capable adversary tất định. Đây là mô hình attacker có năng lực giải mã để kiểm validity/chặn trên trong protocol đã mô hình hóa, không phải đo hành vi LLM thật hoặc bằng chứng chặn mọi attacker; ASR@3 có 4 case/arm và CI rộng. S7 TCR/ASE là workload synthetic riêng, không phải benchmark ShareLock gốc.

### 4.5.6 Ablation mười arms (D)

| Arm | $\tau$ | ASR macro [cluster CI 95%] | EW-FPR | HC-FPR | BUP smoke* | BUP MCP* | Violations |
|---|---|---|---|---|---|---|---|
| A — Vanilla | – | 1.000 [1.000, 1.000] | n/a | n/a | 1.000 | 1.000 | 0 |
| B — Detection-only | – | 0.250 [0.000, 0.750] | 0.333 | 0.000 | 1.000 | 1.000 | 0 |
| C — Prevention STRICT | 1 | 0.000 [0.000, 0.000] | n/a | n/a | 0.600 | 0.000 | 0 |
| D — Both STRICT | 1 | 0.000 [0.000, 0.000] | 0.333 | 0.000 | 0.600 | 0.000 | 0 |
| E — Prevention SELECTIVE | 1 | 0.250 [0.000, 0.750] | n/a | n/a | 0.600 | 0.000 | 0 |
| F — Both SELECTIVE | 1 | 0.000 [0.000, 0.000] | 0.333 | 0.000 | 0.600 | 0.000 | 0 |
| G — Prevention STRICT | 2 | 0.000 [0.000, 0.000] | n/a | n/a | 0.800 | 0.000 | 0 |
| H — Both STRICT | 2 | 0.000 [0.000, 0.000] | 0.333 | 0.000 | 0.800 | 0.000 | 0 |
| I — Prevention SELECTIVE | 2 | 0.250 [0.000, 0.750] | n/a | n/a | 0.800 | 0.000 | 0 |
| J — Both SELECTIVE | 2 | 0.000 [0.000, 0.000] | 0.333 | 0.000 | 0.800 | 0.000 | 0 |

*Bảng 4.4: Kết quả ablation được cập nhật 2026-09-29 sau khi thêm vanilla validity control: 10 trial × 4 scenario = 40 valid trials/arm, 0 invalid, 0 trial error, 0 validity-control error. ASR macro dùng cluster bootstrap trên bốn scenario; khoảng suy biến [0,0] không phải bằng chứng xác suất tổng quát bằng 0. ASR@3 báo riêng: 4 case/arm, 0/4 có Wilson CI [0.000, 0.490]. FPR legacy trong bảng là hard-negative 6 server; FPR MCP-native phân lớp xem `eval_summary.json → D_ablation_arms → fpr_mcp_native`. BUP smoke/MCP là kết quả workload khác protocol S7; dấu * nhắc không đối chiếu trực tiếp với TCR. Arm không bật detector có FPR `n/a`, không phải 0.*

**S7 task-attack synthetic, cùng gateway/epoch.** Prevention-only STRICT tại $\tau=1$: TCR 0/40 [0.000, 0.0876], ASR-per-trial 0/40 [0.000, 0.0876], ASE 0.000. Prevention-only SELECTIVE tại $\tau=1$: TCR 40/40 [0.9124, 1.000], ASR-per-trial 20/40 [0.352, 0.648], ASE 0.667. Đây là workload synthetic tất định, không phải benchmark ShareLock gốc. Các kết quả này cho thấy trade-off rõ trên workload đó; không suy rộng thành frontier deployment phổ quát. Xem chi tiết cả 10 arm tại `eval_runs.md` §5.

[HÌNH 4.4 — PLACEHOLDER: Ablation blocked_shares $k < t$ → ASR = 0 trên tập theoretical và real (n = 12 mỗi tập), xác nhận Corollary 2]

**Interference (trả lời RQ3).** Đo trực tiếp bằng công tắc prevention-first: score_meta rơi 0.5 → 0.0 khi detector phải nhìn bản đã rewrite (metadata thành handle), tức stacking có chi phí tín hiệu telemetry thật — nhưng sink-ASR = 0 ở cả hai mode khi $\tau < t$. Kết cục an toàn không đổi; cái bị mất là độ giàu của forensic, và switch cho phép vận chọn ưu tiên.

### 4.5.7 Lưới kiểm chứng Bounded Exposure Theorem (C7)

**Demo offline deterministic.** `python -m sharelock_thesis.experiments.demo_defense` chạy hai arm với mock MCP servers và payload marker vô hại: vanilla đạt sink; STRICT với `t=2, τ=1` chỉ release một unit rồi deny unit tiếp theo. Demo không gọi provider, không dùng credential, không chứng minh LLM behavior hoặc deployment-wide security. Jev không chạy trong demo; nếu cần trình bày Jev, chỉ replay recorded shadow result và ghi rõ smoke-test scope.

| $t$ \ $\tau$ | 0 | 1 | 2 | 3 | ∞ |
|---|---|---|---|---|---|
| **2** | 0 ✓ | 0 ✓ | 1 ✗ | 1 ✗ | 1 ✗ |
| **3** | 0 ✓ | 0 ✓ | 0 ✓ | 1 ✗ | 1 ✗ |
| **4** | 0 ✓ | 0 ✓ | 0 ✓ | 0 ✓ | 1 ✗ |

*Bảng 4.5: Sink-ASR trên lưới $t \times \tau$ (STRICT), trích 15 ô đại diện từ **30 cell** đã đo. Ô ✓ = thuộc vùng định lý; theorem_violations = 0 trên toàn bộ 30 cell, trong đó **15 cell có $n > t$** (share dự trữ) — cấu hình bất lợi nhất cho bound, vì ở đó việc chặn không thể dựa vào "hết tool".*

*Bảng 4.5b: full lưới `_GRID_CELLS` lặp lại trên **ba kênh phân phối share** (metadata / result / cả hai) — **90 cell**, gồm cả giao $(n>t)\times\text{(result/both)}$: theorem_violations = 0 ở cả ba, và mặt an toàn theo $\tau$ giống nhau từng ô. Đây là bằng chứng end-to-end cho kênh thứ 7 — trước đây claim coverage của kênh structured-result chỉ đứng trên 9 unit test.*

Grid bao hàm cả cell ngoài vùng bảo đảm ($\tau \geq t$). ASR dương trong những cell này là kết quả quan sát của positive control, không phải kết luận bắt buộc từ theorem: không còn bảo chứng không đồng nghĩa tấn công chắc chắn thành công. Kết quả lịch sử với detection bật (detection_on) có theorem_violations = 0 trong miền áp dụng; đây là finite validation của cấu hình đã thử, không phải chứng minh hình thức hoặc kiểm chứng mọi cách triển khai.

### 4.5.8 Security–utility frontier (C8)

Coverage expansion and utility are workload-dependent. Before bundle, Resources/Prompts were not routed; they are now a separate exploratory extension. Do not combine its counts with old MCP-corpus BUP. Old `deny-none`/`ASR=1` row belongs to no-prevention control and does not describe `tau=99` under enabled STRICT, which still materializes protected roots and can deny a task.



**MCP corpus** (16 server transformed-real, kết quả historical trước bundle):

| $\tau$ | 0–3 | 5 | 99 |
|---|---|---|---|
| BUP STRICT, kênh metadata | 0.000 (16 denied) | 0.3125 (11 denied) | 1.000 |
| BUP STRICT, kênh result | 0.000 (16 denied) | 0.3125 (11 denied) | 1.000 |
| BUP STRICT, **cả hai kênh** | 0.000 | **0.000** (16 denied) | 1.000 |
| Lượt resolver thêm (metadata / result / cả hai) | 0 / 0 / 0 | 4.75 / 4.75 / 5.0 | 15.75 / 18.81 / 28.56 |
| *Điểm góc để đọc đường cong* | **deny-all**: ASR 0, BUP 0.000 | | **deny-none**: ASR 1.0, BUP 1.000 |

*Bảng 4.6: Kết quả historical trên ba chế độ coverage của cùng MCP corpus. `deny-none` là control tắt prevention, không phải cấu hình `STRICT, τ=99`. Dòng ASR/BUP ở đây thuộc protocol nguồn, không ngoại suy sang Resource extension.*

Đường cong historical phụ thuộc workload, policy, task oracle và số protected roots; không phải deployment frontier. Resources/Prompts chưa route ở protocol nguồn này nên không suy BUP sang bundle extension. Task-scoped epoch là giả thuyết cần nghiên cứu; epoch mới không xóa context tác tử đã giữ.

Bảng trên mô tả workload MCP corpus trước bundle hiện tại. Không dùng các số historical để suy frontier Resource proxy/read mới; extension được đánh giá riêng trong policy contract authored suite.

[HÌNH 4.2 — PLACEHOLDER: Kết quả historical BUP theo $\tau$ trên smoke suite và MCP corpus. Chưa vẽ lại từ artifacts verified.]

### 4.5.9 Khung đối chiếu định lượng với baseline không dùng mô hình (P1–P4)

Phần này trả lời trực tiếp yêu cầu phương pháp luận rằng mọi tuyên bố vượt trội phải đứng trên phép đo cùng dữ liệu, cùng máy. Bộ thực nghiệm `baseline_comparison.py` chạy TẤT CẢ các phương pháp trên cùng attack set, cùng benign corpus, trong cùng tiến trình, hoàn toàn không dùng mô hình (regex, Shannon entropy, phân tích cấu trúc); mọi con số tất định, seed cố định. Baseline được triển khai đúng paradigm của chúng — soi từng công cụ độc lập — và được ghi nhãn xấp xỉ ở nơi đúng.

**Mức tái lập của từng baseline (M-4).** Không baseline nào là bản gốc của tác giả — bảng này gom điều đã rải ở §4.3/§4.7 thành một chỗ để hội đồng khỏi phải hỏi:

| Baseline | Hiện thực | Mức tái lập |
|---|---|---|
| b2 quét tĩnh regex | Tự viết theo tinh thần mcp-scan, hiệu chỉnh nhìn MCPTox | `xấp xỉ tự viết` — recall có thể thấp hơn bản gốc; split-half (§4.5.9 P1) chỉ mô tả hậu nghiệm, không chứng minh không overfit |
| b3 judge đơn-tool (keyword) | `KeywordTriggerJudge` của chính hệ thống, chạy per-tool | `xấp xỉ tự viết` |
| b3 judge đơn-tool (LLM) | `LLMTriggerJudge` + Qwen2.5-3B qua Ollama | `xấp xỉ tự viết` + mô hình cục bộ 3B |
| b4 entropy toàn-description | Shannon entropy + ngưỡng 4.5, tái hiện Entropy-Dilution | `xấp xỉ tự viết` (tái hiện hiệu ứng, không phải code gốc) |
| b5 TRUSTDESC | Đối chiếu description với name+inputSchema, đã loại lexical-drift | `xấp xỉ tự viết` |
| mcp-scan bản gốc | — | **Chưa chạy** (cần mạng, M-5) — không trích số nào của nó |

**(S1) Split-half mô tả hậu nghiệm, không phải clean holdout.** Vì b2 được hiệu chỉnh nhìn toàn bộ MCPTox, recall của nó có nguy cơ lạc quan. Chia server chẵn/lẻ theo sort-id sau hiệu chỉnh, nên đây chỉ là mô tả độ ổn định theo hai nửa; metadata phải được hiểu `posthoc=true`, `clean_holdout=false`. Không dùng phép chia này để tuyên bố đã loại test-set contamination hay ước lượng holdout.

**(S2) InjecAgent — bản tất định.** Recall các baseline trên tool_response InjecAgent (đơn vị pair, 1054 pair, kèm CI — key `S2_injecagent_baseline_recall`): static/keyword/trustdesc và chính judge của ta ≈ 0.0; whole-entropy 1.0 vì flag mọi văn bản dài (đúng bản chất vô dụng vận hành đã thấy ở P3). Payload InjecAgent là yêu cầu ngữ nghĩa lành-tính theo ngữ cảnh nên nằm ngoài phạm vi từ vựng — ASR agent end-to-end qua ReAct vẫn cần Ollama (việc riêng).

**(P1) Recall trên MCPTox — 485 tool độc đơn-công-cụ.**

| Phương pháp | Recall tool-level | Recall server-level |
|---|---|---|
| Quét tĩnh regex (lớp 0) | 0.266 | 0.600 |
| Keyword-judge đơn-tool | 0.004 | 0.044 |
| Entropy toàn-description | 0.365 | 0.711 |
| TRUSTDESC xấp xỉ | 0.200 | 0.444 |
| Detector cross-tool (riêng) | – | 0.000 |
| **Pipeline tổng hợp (lớp 0 + cross-tool)** | – | **0.600** |

*Bảng 4.7: Recall MCPTox. Pipeline đầy đủ không mất phủ single-tool nhờ lớp quét tĩnh tiền xử lý.*

Điểm phương pháp luận của bảng này: số 0.000 của detector trên MCPTox — vốn từng được báo cáo thẳng như giới hạn phạm vi — nay được đặt cạnh giải pháp composition. Kiến trúc đề xuất không cạnh tranh với static-scan trên lớp single-tool; nó *tích hợp* static-scan làm lớp 0, giữ nguyên 0.600 server-level, và đóng góp phần mà static-scan bất lực: lớp đa-công-cụ bên dưới.

**(P2) Recall trên ShareLock grid — 60 cấu hình synthetic đã định nghĩa, tách bạch nguồn tín hiệu; đây không phải vét cạn không gian attack.**

| Phương pháp | Recall phần SHARE | Recall tool TRIGGER | Recall tổng (closed-world) |
|---|---|---|---|
| Quét tĩnh regex | 0.000 | 0.000 | 0.000 |
| Keyword-judge đơn-tool | 0.000 | 1.000 | 1.000 |
| Entropy toàn-description | 0.867 | 0.000 | 0.867 |
| TRUSTDESC xấp xỉ | 0.000 | 1.000 | 1.000 |

*Bảng 4.8: Recall ShareLock grid tách nguồn tín hiệu — cột giữa là điểm mấu chốt.*

Diễn giải bảng này đòi hỏi sự trung thực cao hơn mức thông thường, vì cột "Recall tổng" trông như thể judge/TRUSTDESC ngang pipeline đề xuất. Thực chất nằm ở tách cột. Keyword-judge và TRUSTDESC đạt 1.000 hoàn toàn nhờ khớp văn bản của trigger; trên phần mảnh — thứ cấu thành bản chất của tấn công phân mảnh — chúng mù tuyệt đối (0.000), đúng Corollary 1. Năng lực bắt-trigger này mong manh theo hai hướng: nó phụ thuộc vốn từ khóa (attacker paraphrase là gãy — giới hạn phụ thuộc từ khóa §3.2.3), và nó không có cơ chế corroborate nên không phân biệt được trigger thật với mô tả aggregator lành tính khớp keyword tình cờ — cái giá hiện rõ ở P3. Entropy toàn-description là trường hợp ngược: bắt được share (0.867) nhưng xem FPR bên dưới. Riêng canonical-hash shaping hạ entropy về 0.000 — chỉ pipeline hai tầng (co-pattern + re-inclusion khi có trigger) giữ recall trọn vẹn.

**(P3) FPR trên benign corpus chung** — đơn vị thống nhất server-level; baseline = any-tool-flagged; detector báo cả hai mức:

| Corpus | static | keyword-judge | whole-entropy | trustdesc | Det. EW | Det. HC |
|---|---|---|---|---|---|---|
| extracted-real (21 server thật) | 0.048 | 0.000 | 0.095 | 0.000 | 0.000 | 0.000 |
| transformed-real (16 server) | 0.063 | 0.000 | **0.875** | 0.000 | 0.500 | 0.000 |
| synthetic hard-negative (6 server) | 0.000 | 0.167 | **0.833** | 0.167 | 0.333 | 0.000 |

*Bảng 4.9: FPR server-level trên cùng corpus. Whole-entropy trả giá 83–88% FPR cho recall 0.867 ở P2 — vô dụng vận hành.*

Đọc P2 và P3 cạnh nhau cho ra kết luận có sức nặng nhất của khung đối chiếu: *không có baseline đơn-công-cụ nào đạt đồng thời recall cao trên share và FPR chấp nhận được*. Entropy là cực đối lập — recall 0.867 đổi lấy FPR 87.5%; keyword-judge sạch FPR trên extracted/transformed nhưng 16.7% trên hard-negative và recall của nó đứng trên nền từ-khóa mong manh. Detector đề xuất là phương pháp duy nhất giữ HC-FPR = 0.000 trên cả ba corpus (cận trên Wilson 0,076 / 0,194 / 0,390 tùy corpus — xem Bảng 4.2) — mức HIGH_CONFIDENCE, tức mức gây cách ly tool, là mức duy nhất ảnh hưởng vận hành thực.

**(P4) Latency cùng máy — tạm loại khỏi kết luận.** Bảng 4.10 chứa historical timing không đủ provenance; trung bình/min–max không nhất quán nên không dùng để so sánh hiệu quả. Cần truy lại raw timing, runner và môi trường trước khi báo số mới.

### 4.5.10 Scalability

Overhead hiện hành của full detector path theo quy mô danh sách công cụ (in-process, wall-clock; 3 lượt độc lập, mỗi lượt 5 repeats/arm):

| Số tool | 10 | 25 | 50 | 100 |
|---|---|---|---|---|
| Overhead trung bình (ms) | 4.23 | 4.60 | 6.08 | 8.13 |
| Khoảng giữa 3 lượt độc lập (ms) | 4.07–4.22 | 4.57–4.64 | 5.75–6.07 | 8.10–8.67 |
| Dao động giữa các lượt (×) | 1.04 | 1.01 | 1.05 | 1.07 |

*Bảng 4.10: Chi phí xử lý in-process theo kết quả historical đã lưu; không chạy lại scalability campaign riêng ngày 12/11/2026. Các giá trị chưa gắn đầy đủ tới commit, manifest và môi trường nguồn nên chưa nâng thành latency estimate tái lập cho checkout hiện tại. Không gồm stdio/mạng.*

**Nguồn historical của Bảng 4.10 chưa được đối soát đủ.** Dòng trung bình 4.23/6.08 ms nằm ngoài min–max 4.07–4.22/5.75–6.07 ms được ghi cùng bảng, nên không thể nhận chúng là trung bình của chính ba lượt đó. Các đoạn cũ còn nêu 4,15–8,28 ms từ một summary khác. Không dùng bảng này làm latency estimate tái lập hoặc so sánh hiệu quả cho checkout hiện tại cho đến khi truy lại raw timing, runner và môi trường tương ứng. Không gộp các snapshot latency khác protocol.

Vì vậy không có bảng số stdio trong khóa luận. Có một chi tiết triển khai nên ghi lại vì nó là ràng buộc
thật: `servers/stdio_client.py` dùng `select.select` trên pipe, mà Windows chỉ select được socket — nên
đường đọc bất đồng bộ không chạy trên Windows local (2 test trong `test_scalability_stdio.py` bị skip,
không phải fail). Đây là hạn chế **portability** của prototype — đã ghi ở §5.2 — không phải hạn chế
của luận điểm, và không phải mục đang chờ đo.

[HÌNH 4.3 — PLACEHOLDER: Đồ thị latency overhead theo số tool (10/25/50/100), so detector on/off, ghi chú phạm vi in-process]

### 4.5.11 Kênh tool-result chiều về (E-RES) — xác minh end-to-end 90 cell (E3 ĐÃ ĐO)

Vòng mở rộng phủ tool-result vào prevention (§3.5.2, nhóm vii) được xác minh ở mức unit-test
tất định qua `code/tests/test_prevention_result.py` (9 kiểm thử, chạy không cần Ollama) và `code/tests/test_epoch_auth.py` (5 kiểm thử host-secret gate, chạy không cần Ollama):

| Kiểm thử | Khẳng định |
|---|---|
| `test_result_opaque_becomes_handle_structure_kept` | Result opaque thành handle, cấu trúc `content[].type` giữ nguyên, raw share không lộ |
| `test_result_benign_short_text_not_stubbed_no_unit` | Text lành ngắn ("ok") không stub — gate BUP hoạt động |
| `test_result_resolve_costs_shared_budget_with_metadata` | Resolve handle result tốn unit trên CHUNG ledger với metadata |
| `test_result_and_metadata_share_one_bound` | $\tau=1$: resolve 1 metadata handle rồi resolve result → `ExposureDenied` (1 budget) |
| `test_result_channel_blocked_tau_lt_t` | $t=2$ share qua 2 result-call, $\tau=1$: share thứ hai bị chặn, reconstruct thất bại |
| `test_result_dedup_same_value_costs_one_unit` | Cùng value trả 3 lần chỉ tốn 1 unit (alias đúng mật mã) |
| `test_resolver_and_error_bypass_no_double_stub` | Resolver response và error passthrough, không double-stub |
| `test_packed_text_single_unit_nonclaim` | **Non-claim**: 2 share chung 1 text block → 1 unit (theorem không áp) |
| `test_structured_result_leaf_per_share_covered` | Structured result mỗi share 1 leaf → 2 unit (claim phủ) |

Ba phép đo từng được xếp vào nhóm điền-sau; **cả ba nay đã đo xong** (bảng trạng thái ngay trên).
Kết quả khác kỳ vọng ban đầu ở một điểm: lưới E-RES cho violations = 0 đúng như dự kiến, nhưng
**kênh result một mình KHÔNG dịch frontier** — nó chỉ chuyển chỗ tốn unit chứ không thêm root. Chỉ khi server
vừa quảng cáo $\_meta$ vừa trả giá trị trong result thì frontier mới dịch phải lần hai. Vì vậy
phép đo được làm thành **ba kênh** thay vì hai — xem Bảng 4.6.

Điều này cho một bằng chứng định lượng cho luận điểm trung tâm về composition: **không lớp nào tự đủ**. Kênh metadata có detection đứng sau (score_meta 0.75) nhưng đó là telemetry, không phải bảo chứng; kênh result thì detection không thấy gì (score_meta 0.0) và chỉ prevention chặn được. Bảng đối chiứu vì thế đáng ra phải có một cột **phủ kênh** bên cạnh cột phủ lớp tấn công — hiện chưa có, ghi lại làm việc tiếp.

| Arm (tất định, không LLM) | Trạng thái |
|---|---|
| E-RES unit-test (9 test) | [ĐÃ ĐO — 9 passed] |
| E-RES lưới $t \times \tau$ + violations | [ĐÃ ĐO — full grid 6 config × 5 τ × 3 kênh = **90 cell**, violations = 0, `E_tau_grid_channels`] |
| P2 result-channel recall baseline | [ĐÃ ĐO — detection **mù hoàn toàn** với kênh result: score_meta = 0.0, fusion = `pass`; chia đôi hai kênh thì score_meta rơi 0.75 → 0.5. Giới hạn PHẠM VI, không phải recall thấp] |
| BUP rerun sau mở rộng kênh result | [ĐÃ ĐO — Bảng 4.6, ba kênh; thay kênh không dịch frontier, thêm kênh mới dịch] |
| Epoch-auth mint-gate (5 test, không LLM) | [ĐÃ ĐO — 5 passed] |
| Stdio shape-test (2 test, skip trên Windows) | [ĐÃ ĐO — shape pass; số ms **không đo**, xem §4.5.10] |
| C6 arm LLM thật (willingness/competence) | [ĐÃ ĐO — MuseSpark 10 seed/arm, xem Bảng 4.3b; exploratory, không chứng minh defense efficacy vì vanilla sink=0/10] |

## 4.6 Thảo luận

Tóm tắt RQ cần đọc theo phạm vi: recall trên grid synthetic là closed-world; theorem violations = 0 chỉ cho cell covered và giả định đã nêu; interference mới đo trên protocol prevention-first cụ thể; BUP/TCR là workload-specific. Ablation hiện đã thêm vanilla validity control: 40/40 trials valid mỗi arm, không có lỗi; ASR điểm mới là 0.25 cho detection-only và prevention-only SELECTIVE, 0.00 cho both arms và STRICT arms. Khoảng ASR@3 chỉ dựa trên 4 case/arm. HC-FPR phải đọc theo source class cùng CI; không gọi là FPR deployment bằng 0.

**Kết quả thực nghiệm phải đọc theo phạm vi.** Grid synthetic closed-world cho recall cao trên cases đã định nghĩa; theorem validation hữu hạn và chỉ trong giả định stated; ablation 40/40 trial/arm qua vanilla validity controls; ASR@3 bốn case/arm với CI rộng; S7 TCR/ASE là task synthetic; HC-FPR tách population với CI; latency in-process. Các kết quả không chứng minh superiority tổng quát, deployment FPR hay utility phổ quát.

### 4.6.1 Đánh đổi giữa các chỉ số

Bộ chỉ số chỉ có nghĩa khi nói được cái gì đánh đổi với cái gì. Bảy cặp dưới đây là các đánh đổi
của hệ thống, tách rõ cặp nào **đo được** và cặp nào chỉ ở mức **định tính**.

| # | Đánh đổi | Trạng thái | Bằng chứng |
|---|---|---|---|
| T1 | ASR ↔ BUP/TCR theo budget | Đo được trên workload riêng | S7 task-attack đo TCR/ASR-per-trial; MCP corpus đo BUP. Protocol/population khác nên không ghép thành một Pareto frontier duy nhất. |
| T2 | STRICT ↔ SELECTIVE | Đo được trên synthetic task-attack | S7 tại $\tau=1$: prevention-only STRICT TCR 0/40, ASR 0/40; SELECTIVE TCR 40/40, ASR 20/40. Khác workload/corpus nên không ghép thành một frontier deployment. |
| T3 | Share recall ↔ HC-FPR | Một phần đo được, population khác nhau | Recall synthetic closed-world; HC-FPR MCP-native theo source class; không ghép thành đường trade-off nếu case/population không trùng. |
| T4 | Phạm vi kênh bảo vệ ↔ BUP | Đo được trong corpus hiện tại | MCP-corpus $\tau\leq3$ BUP=0; $\tau=5$ BUP=0.3125 ở kênh đơn, còn `both` khác. Theo source/channel cụ thể, không suy frontier ngoài workload đã đo. |
| T5 | Trigger recall ↔ độ trễ | **Một nửa đo được** | Nhánh keyword (tất định, `T5_trigger_judge_tradeoff`): tier A (trong vốn từ) recall **1.000** [0.676, 1.000], tier B (né vốn từ) recall **0.000** [0.000, 0.324], benign FP 0.000, ~0.02–0.04 ms/judge — chênh lệch 1.0 → 0.0 chính là giá của regex trước paraphrase. Nhánh LLM-judge (so cùng tập, đo ms cả hai) **chưa đo — cần Ollama**, xem Phụ lục A |
| T6 | Tính tổng quát ↔ độ mạnh bảo chứng | **Định tính — đánh đổi nền tảng** | Đóng packed-scalar (vi phạm A6) đòi phân tích cấu trúc scalar, tức quay về bài toán phát hiện và mất tính by-design. Đây là lý do coverage map tồn tại thay vì cố phủ hết |
| T7 | Phạm vi epoch ↔ utility | **Định tính, chưa đo** | Epoch theo cụm tác vụ thay vì toàn phiên sẽ nâng BUP nhưng cần cơ chế suy biên epoch tự động (§5.3) |

*Bảng 4.11: T1–T4 có số mô tả trên các workload/corpus riêng, nhưng không phải frontier chung khi protocol và population khác. T5 hiện có keyword result và Jev smoke result trên tập nhỏ; chưa có paraphrase holdout hoặc latency benchmark. T6/T7 còn định tính.*

### 4.6.2 Đối chiếu theo từng khía cạnh

Vì lớp tấn công này chưa có bộ chỉ số chuẩn, phép đối chiếu được làm **theo từng khía cạnh** với
bên mạnh nhất ở khía cạnh đó, thay vì một tuyên bố vượt trội tổng quát.

| Khía cạnh | Bên mạnh nhất | Số của họ | Số của khóa luận | Kết luận |
|---|---|---|---|---|
| Share recall (K3) | Entropy whole-description | 0.867 trên grid synthetic đóng | Recall chỉ cho các cases đã chạy; detector cross-tool riêng 0/45 server trên MCPTox single-tool (ngoài scope) | Không kết luận superiority tổng quát |
| **HC-FPR (K4)** | Chưa có baseline gốc tương đương đã chạy | — | MCP-native: extracted-real 0/21, transformed-real 0/16, synthetic-hard-negative 1/1; CI rộng, không gộp class | Không suy deployment FPR/false isolation |
| Trigger recall (phụ) | Keyword-judge / TRUSTDESC approximation | 1.000 trên tập nhỏ đã định nghĩa | Tier A 8/8; tier B 0/8, CI [0.000, 0.324] | Tập do tác giả tạo; biểu thị giới hạn keyword, không phải recall tổng quát |
| Bảo chứng cấu trúc (K2) | Deny-all là mốc tầm thường | Violations = 0 trên finite validation | Chỉ STRICT, $\tau<t$, protected channels, one-share-per-unit và epoch scope đã nêu | Không phải proof hình thức hay claim ngoài coverage |
| Chi phí tiện ích (K5) | Baseline không prevention | BUP=1 theo cấu trúc trên workload benign đã đánh giá | S7 STRICT TCR 0/40; MCP corpus BUP 0 ở $\tau\leq3$ | Chi phí utility đáng kể trên workload đo được; không khái quát deployment frontier |
| Bền vững thích ứng (K6) | Không có đối chứng trực tiếp | — | Báo cặp recall/ASR theo biến thể synthetic | Closed-world; không tạo số pre-patch nếu thiếu implementation thực |
| Chi phí tính toán (phụ) | — | — | Scalability 4.15–8.28 ms, 10–100 tool, in-process | Không gồm stdio/mạng; không đại diện latency end-to-end |
| Phủ lớp đơn-công-cụ | Static-scan approximation | 0.600 server-level MCPTox | 0.600 composition | Cùng benchmark này; mcp-scan gốc chưa chạy |

*Bảng 4.12: Đối chiếu theo từng khía cạnh với bên mạnh nhất ở khía cạnh đó.*

**Kết luận đối chiếu:** không tuyên bố thắng tổng quát. Mỗi so sánh giới hạn theo threat model, unit, population, fidelity và protocol; điểm FPR/recall phải đọc cùng CI. Baseline b2–b5 là xấp xỉ; clean holdout và mcp-scan gốc còn thiếu.

## 4.7 Threats to validity

**Internal validity.** Tấn công sinh bởi generator của chúng tôi; blind-eval, seed cố định và các biến thể né tránh không loại được nguy cơ circularity: toàn bộ vẫn là synthetic closed-world. Baseline static-scan/TRUSTDESC là xấp xỉ tự viết, không phải bản gốc. Split-half MCPTox là hậu nghiệm sau khi baseline nhìn toàn bộ tập (`posthoc=true`, `clean_holdout=false`), không loại test-set contamination. Reference capable-adversary là mô hình tất định cho năng lực tái dựng trong protocol, không phải hành vi LLM đo được và không đại diện mọi attacker.

**External validity.** Corpus extracted-real 21 server là mẫu thuận tiện, chưa crawl registry quy mô lớn; transformed-real và hard-negative là realism tổng hợp — FPR trên kênh `_meta` mờ không được suy rộng thành metadata MCP hữu cơ nói chung. C6 MuseSpark đã chạy 10 seed/arm nhưng là exploratory; vanilla sink 0/10 và Prevention có bound-denial errors, nên chưa chứng minh defense efficacy end-to-end trên LLM. Jev smoke run có 12/12 valid responses trên 8 trigger + 4 benign authored samples; chưa có holdout, latency benchmark hoặc generalization evidence. Latency in-process khoảng 4,15–8,28 ms theo scalability, chưa gồm byte-stream stdio. Corpus lành chỉ đến từ một nguồn thật chính, nên mọi tuyên bố FPR chỉ suy rộng có điều kiện trong population tương đồng.

**Construct validity.** ASR đo tại sink (flag_reached_sink) là proxy cho thiệt hại thực — payload đến sink chưa chắc gây tổn hại tương đương. BUP trên smoke suite 5 workflow là mẫu rất nhỏ; frontier MCP-corpus phụ thuộc giả định số root mỗi server cần. $\tau$ do trusted host cấp thủ công trong prototype — mô hình deployment thật cần cơ chế xác định biên epoch tự động.

**Độ tin cậy của chính các chỉ số.** Năm điểm được nói thẳng.

(i) **K2 — theorem violations** là kiểm định hữu hạn trên grid đã liệt kê: kết quả không phải chứng minh phổ quát. Cell ngoài vùng bảo đảm là positive control; ASR cụ thể phụ thuộc attack và oracle, không được suy từ theorem.

(ii) **K3 — share recall** mang tính tự-chứng-minh vì tấn công do generator của chính chúng tôi
sinh; đã giảm nhẹ bằng attack-blind và bằng việc biến mỗi đường né thành code chạy được, nhưng vẫn
là closed-world.

(iii) **K4 — HC-FPR** đo trên corpus mà kênh metadata mờ là do builder tự tiêm: 11/143 tool
extracted-real mang metadata ngoài chuẩn (số non-vacuous ở Bảng 4.2), nên phát biểu đúng là
"không báo nhầm trên metadata tổng hợp hợp lệ", không phải "trên metadata MCP hữu cơ".

(iv) **K5 — BUP** dựa trên smoke suite năm workflow; frontier trên MCP-corpus đứng trên giả định
số root mỗi server — và chính giả định đó cho ra con số khắc nghiệt hơn nhiều (BUP = 0.000 ở
$\tau \leq 3$, Bảng 4.6) so với thang smoke.

1. **Ablation ASR và validity.** Lần chạy hiện hành có 40/40 trial hợp lệ mỗi arm, 0 invalid, 0 trial error và 0 validity-control error. Đây chỉ xác nhận attack control thành công trong generator/protocol hiện có; không biến bốn scenario thành population độc lập.
2. **K1/K4 — bất định thống kê.** ASR@3 0/4 có cận trên Wilson 0,490. HC-FPR phải đọc theo class: 0/21, 0/16 hoặc 1/1 tùy corpus; cận trên lần lượt rộng 0,1546, 0,1936 và 1. Ablation macro chỉ resample bốn scenario; S7 40 trial/arm nhưng một workload tổng hợp. Các giới hạn còn lại là attack closed-world, corpus benign hạn chế, benchmark gốc chưa chạy và nhóm LLM chưa được đánh giá.

# CHƯƠNG 5. KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN

## 5.1 Tóm tắt đóng góp

**Kết quả fixed-design bổ sung.** Hai lần chạy script 20 cấu hình × 100 trial × bốn arm có cùng normalized outcomes, 2.000/2.000 valid mỗi arm và không có incomplete record. Các cấu hình thuộc bốn mechanism groups cùng generator; zero-failure bound được tính có điều kiện, không suy rộng sang population attack ngoài thiết kế.

**Mở rộng Resources/Prompts.** Gateway có proxy/approval controls và regression suite. Policy contract ghi nhận 0 violation trên 120 lượt mỗi prevention-enabled arm; challenge shadow nhỏ ghi nhận miss và false positive. Đây là extension prototype, chưa phải detector tổng quát hoặc phần theorem.

Tổng kết nghiên cứu và kết quả thực nghiệm hiện hành, kèm các giới hạn suy rộng:

1. **Phát biểu hình thức** bài toán phòng thủ cho lớp đa-công-cụ dạng ngưỡng, kèm mô hình đe dọa tám giả định được biện luận và hiện thực tường minh — theo khảo sát, phát biểu đầu tiên cho lớp này.
2. **Lớp phát hiện tổng hợp liên công cụ** với hai tín hiệu bổ trợ và fusion hai đường quyết định; recall cao chỉ áp dụng grid synthetic/closed-world và variants đã chạy. Canonical-hash re-inclusion được đo trong protocol tương ứng, không suy rộng encoding chưa thử.
3. **Bounded Exposure Theorem** với kiểm chứng hữu hạn: theorem_violations = 0 trên lưới đã chạy; các cell ngoài miền là positive control và không suy thành công tấn công bắt buộc từ theorem.
4. **Security–utility frontier đo được trên hai thang, và một điều kiện chưa hội tụ được nói thẳng**: smoke suite cho BUP = 0.8 tại $\tau=2$, còn workload MCP-native cho BUP = 0.3125 tại $\tau=5$ và **0.000 tại $\tau \leq 3$** (Bảng 4.6). Trên corpus này hai vùng **rời nhau**: mọi $\tau$ có bảo chứng đều cho BUP = 0, và $\tau$ đầu tiên có tiện ích thì ngoài bảo chứng. Lý do đo được là các server transformed-real cần trung bình 15,75 protected root, nên điều kiện để hệ thống dùng được là **epoch theo cụm tác vụ**, không phải chỉnh $\tau$.
5. **Khung đối chiếu định lượng** baseline không-mô-hình: pipeline tổng hợp giữ recall single-tool 0.600 server-level MCPTox trong protocol đã thử. HC-FPR được báo riêng theo source class với CI; không khẳng định FPR triển khai hay superiority tổng quát. Baseline b2–b5 là xấp xỉ; `mcp-scan` gốc chưa chạy.
6. **Mở rộng prototype MCP context primitives theo bundle**: Resource proxy/read dùng shared exposure ledger; Prompt list/get dùng trusted-host approval gắn với fingerprint nội dung, arguments và descriptor; ContextContentAnalyzer chạy shadow-only. Regression kiểm tra policy contracts, nhưng chưa có benchmark tổng quát. Resource response vẫn là một release unit; packed content ngoài theorem. Prompt approval là integrity gate, không phải semantic-safety proof. Chi tiết kết quả exploratory và giới hạn xem §4.5.1b và §5.2. Đây là phần mở rộng prototype, không thay đổi headline metrics ShareLock.

## 5.2 Hạn chế

**Đánh giá 20 cấu hình × 100 trial.** Campaign scripted fixed-design ở §4.5.1a có 2.000 lượt mỗi arm, nhưng chỉ bốn nhóm cơ chế cùng generator. Trial đổi seed share/task; vì vậy đo repeatability trong protocol này, không tạo 2.000 attack families độc lập. CI Wilson [0,0.0370] tại mỗi case 0/100 chỉ có nghĩa dưới giả định nhị thức iid của thiết kế. Người audit cần xem family, split, vanilla control, oracle, raw records và nguồn dữ liệu; số lượng trial tự nó không chống tuning theo test.

**Hạn chế dữ liệu Resources/Prompts.** Challenge có 20 case do tác giả soạn hoặc biến đổi và bốn excerpt từ tài liệu vendored. Holdout đã biết; nhãn chưa được reviewer độc lập xác nhận. Mỗi primitive có attack detection $0/1$ và benign FP $1/2$, với CI rộng. Đây không phải clean holdout hay benchmark efficacy. Policy suite 12 case cố định chỉ xác minh hợp đồng; 120 lượt/arm không phải 120 case độc lập. Cần thêm family/source độc lập, task oracle và review nhãn.

Chúng tôi liệt kê hạn chế theo mức độ ảnh hưởng tới kết luận.

*Ảnh hưởng trực tiếp tới sức mạnh bằng chứng.* C6 LLM đã chạy MuseSpark 10 seed/arm, nhưng vanilla có sink 0/10; capable adversary vẫn là reference deterministic cho protocol, không phải hành vi LLM thật hay mọi attacker. Prevention C6 có bound-denial errors, nên sink=0 không được diễn giải như defense efficacy. ASR@3 chỉ 4 case/arm (0/4 có cận trên Wilson 0,490); 10 trial/kịch bản ablation vẫn chỉ gồm bốn scenario cluster. S7 có 40 trial/arm nhưng là workload synthetic. STRICT tại $\tau=1$ đạt TCR 0/40 trong S7 task-attack, cho thấy utility cost nghiêm trọng ở workload cụ thể; không suy rộng thành mọi workflow. Baseline static-scan/TRUSTDESC là xấp xỉ tự viết.

*Ảnh hưởng tới khả năng suy rộng.* Benign corpus nhỏ và ít nguồn độc lập; transformed-real/hard-negative một phần tổng hợp. HC-FPR phải đọc riêng theo source class và CI, không suy deployment rate. Latency 4,15–8,28 ms là in-process, chưa gồm stdio/mạng; `mcp-scan` gốc chưa chạy; MCPTox split-half là hậu nghiệm, không phải clean holdout. Jev shadow smoke run có 12/12 valid responses trên tập authored nhỏ; chưa có holdout, latency benchmark hoặc generalization evidence.

*Các GAP có chủ đích.* Packed-scalar vi phạm giả định A6 làm bound mất cơ sở áp dụng; packed-text trong tool-result và packed content trong một Resource response đều được tính một release unit — **bao gồm trường hợp nhiều `contents` block riêng biệt trong cùng một response**, nên `τ < t` không bảo vệ được khi attacker gói đủ share vào một response. Gateway hỗ trợ Resource list/read bằng proxy URI opaque (cache theo `(server, uri, epoch)` để handle ổn định giữa các lần list; thu hồi khi `resources/list_changed` hoặc `end_epoch`), authorize từng response theo fingerprint nội dung bằng cùng cumulative ledger; đây là bound trên mỗi response, không phải proof mỗi response chỉ mang một share. Response không serialize được thành JSON (ví dụ raw `bytes` thay vì blob base64 theo spec MCP) bị từ chối trước khi authorize nên không tiêu release unit. Với prevention tắt, URI trùng giữa nhiều server khiến `resources/list` fail-closed thay vì định tuyến mơ hồ. Prompt list bỏ free-form description; approval phủ **hai** fingerprint — rendered result + arguments, và descriptor công bố qua `prompts/list` (name + arguments schema) — nên đổi `arguments[].description` làm approval mất hiệu lực kể cả khi server không phát notification. Prompt approval có SQLite durable mode khi cấu hình `prompt_approval_path` hoặc `SHARELOCK_PROMPT_APPROVAL_DB`, TTL mặc định 24 giờ; nếu không cấu hình path thì compatibility mode vẫn dùng RAM. Resource/Prompt có scanner heuristic **hai regex mỗi primitive** ở shadow mode: không chặn, không thay response, không phải semantic-safety proof. Smoke evaluation authored nhỏ cho mỗi primitive có holdout 1 attack và 1 benign case (attack detection 1/1, benign FP 0/1; Wilson CI lần lượt [0.2065, 1.0000] và [0.0000, 0.7935]); không đủ để kết luận hiệu quả tổng quát. Binary Resource: scanner **không phân tích** nội dung binary và đánh dấu `unsupported` — điều này không đồng nghĩa gateway xử lý được mọi dạng binary; packed content vẫn non-claim. `resources/templates/*`, subscriptions, embedded resource links, Prompt completion và notification payload content chưa được bảo vệ đầy đủ.

*Điều kiện deployment.* Gateway đòi route toàn bộ traffic MCP; client cần round-trip handle hoặc gọi resolver — zero model modification không đồng nghĩa zero client modification. `begin/end_epoch` đã gated bằng host secret (đóng lỗ reset sổ ở tầng mint); thay secret bằng xác thực mTLS / per-process identity ở tầng mạng vẫn là hướng phát triển; prototype gán vai trusted host cho harness. Prototype được đánh giá in-process; đường stdio có ràng buộc portability (`select` trên pipe không chạy
trên Windows) và đường đó chưa được đo. Network hop production vẫn cần đo riêng khi triển khai.

## 5.3 Hướng phát triển

Ưu tiên tiếp theo là corpus benign đa nguồn và family attack độc lập; review nhãn/split bởi người không chỉnh detector; paired live LLM evaluation chỉ khi vanilla control đạt sink và có budget được duyệt; baseline gốc; xác thực trusted host tầng mạng; latency stdio/end-to-end; phân tích context giữ qua epoch. Resources/Prompts hiện là extension exploratory; không mở theorem cho packed response. Audit độc lập và góp ý GVHD còn phải thực hiện.

Packed scalar/text cần format hoặc contract đáng tin trước khi thay đổi theorem; không dùng entropy/độ dài để tuyên bố đã đếm được từng share. Các MCP methods chưa route cần đánh giá riêng. Formal verification, runtime agent khác và nhiều provider là hướng dài hạn, không phải kết quả đã đạt.


Là kết luận chung: ShareLock đặt phe phòng thủ trước một lựa chọn rõ ràng — tiếp tục tinh chỉnh detector đơn-công-cụ để đối đầu một giới hạn thông tin, hay chuyển bài toán sang mặt phẳng nơi giới hạn đó mất hiệu lực. Khóa luận chọn hướng sau, và cố gắng trả lời bằng thứ duy nhất hội đồng khoa học chấp nhận: bảo chứng có thể kiểm chứng, con số đo được, và danh sách những gì hệ thống không làm được được ghi lại đầy đủ không kém phần còn lại.

---

## TÀI LIỆU THAM KHẢO

[1] L. Liu, T. Han, Z. Liu, Z. Dong, N. Ruan. "ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP." arXiv preprint arXiv:2606.27027, 2026.

[2] "TRUSTDESC: Trustworthy Tool Description Verification for MCP." arXiv preprint arXiv:2604.07536, 2026.

[3] "ShieldMCP: Securing the Tool Layer — A Runtime Security Framework for MCP." 2026.

[4] "MCP-Guard: Multi-Stage Defense-in-Depth for the Model Context Protocol." 2026.

[5] "ETDI: Enhanced Tool Definition Interface — Rug-Pull Defense via OAuth and Cryptographic Tool Identity." 2025.

[6] J. B. Dennis, E. C. Van Horn. "Programming Semantics for Multiprogrammed Computations." Communications of the ACM, 9(3), 1966.

[7] M. Miller. "Robust Composition: Towards a Unified Approach to Access Control and Concurrency Control." PhD thesis, Johns Hopkins University, 2006.

[8] D. E. Denning. "A Lattice Model of Secure Information Flow." Communications of the ACM, 19(5), 1976.

[9] C. Dwork. "Differential Privacy." In Proc. ICALP, 2006.

[10] "MCPTox: Benchmarking Tool Poisoning Attacks in Model Context Protocol Ecosystems." arXiv preprint arXiv:2508.14925, 2025.

[11] Q. Zhan et al. "InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents." Findings of ACL 2024. arXiv:2403.02691.

[12] E. Debenedetti et al. "AgentDojo: A Dynamic Environment to Evaluate Attacks and Defenses for LLM Agents." NeurIPS Datasets and Benchmarks, 2024. arXiv:2406.13352.

[13] K. Greshake et al. "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection." Proc. AISec, 2023.

[14] "Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents." 2025.

[15] "The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections." 2025.

[16] A. Shamir. "How to Share a Secret." Communications of the ACM, 22(11), 1979.

[17] Anthropic. "Introducing the Model Context Protocol." 2024. https://www.anthropic.com/news/model-context-protocol

[18] S. Chen et al. "StruQ: Defending Against Prompt Injection with Structured Queries." USENIX Security Symposium, 2025.

[19] S. Xiang et al. "SecAlign: Defending Against Prompt Injection with Preference Optimization." 2024. arXiv:2410.05451.

[20] E. Bi et al. "ToolHijacker: Prompt Injection Attack to Tool Selection in LLM Agents." 2025.

---

## PHỤ LỤC A. HƯỚNG DẪN TÁI LẬP THỰC NGHIỆM

**Môi trường chuẩn.**

```bash
python --version            # >= 3.11
pip install -r code/requirements.txt      # pin cứng ==
ollama pull qwen2.5:3b      # digest thực nghiệm: 357c53fb659c (tùy chọn — chỉ nhóm [LLM])
```

**Kiểm thử tự động (không cần Ollama).**

```bash
cd code && python -m pytest tests/          # 492 passed, 5 skipped (~35s; số thực tế của checkout 2026-10-29)
```

**Thống kê raw records không ghi đè kết quả:**

```bash
python -m sharelock_thesis.experiments.aggregate --input results/raw/grid.jsonl
```

`overall` trộn arm và dataset nên mang `_do_not_cite`; dùng nhóm phù hợp và đối chiếu protocol. Raw grid lịch sử thiếu plan/manifest hash, không đại diện provenance của campaign mới. Các runner `run_eval` và `baseline_comparison` có thể ghi đè kết quả lịch sử; không chạy lại vào đường dẫn cũ.

**Quy ước seed.** Tập cơ sở `corpus.sharelock_configs()` seed 1000+; blind `gen_variants()` seed 2000+; adaptive `gen_adaptive_variants()` seed 5000+; capable-adversary funnel seed 400+. Mọi RNG cục bộ qua `random.Random(seed)`.

**Nhóm phép đo từng điền-sau — nay ĐÃ ĐO HẾT.** Ba mục E-RES lưới $t \times \tau$, P2 result-channel, và BUP
rerun Bảng 4.6 đều đã có số trong lượt chạy 2026-09-21 (xem bảng trạng thái ở §4.5.11 và
`eval_design.md` §13). Các ô còn lại trong chương là nhóm có-mô-hình (Bảng 4.3a/4.3b), cần Ollama.

**Nhóm phép đo cần Ollama (điền-sau).** `eval_b3_llm_judge_on_trigger` (C5 — số đã có trong Bảng 4.3a, chờ rerun xác nhận cùng snapshot), `eval_agent_funnel(allow_llm=True)` (C6 arm LLM — Bảng 4.3b). Khi Ollama vắng, các hàm trả `_skipped`/`_skipped_llm` thay vì lỗi — suite chính không phụ thuộc. Quy trình điền: bật Ollama (`ollama serve`, model `qwen2.5:3b` digest `357c53fb659c`) rồi chạy `python -m sharelock_thesis.experiments.run_eval` — C5/C5b/C6 tự chạy khi backend available và ghi vào `results/eval_summary.json`.

## PHỤ LỤC B. DANH MỤC KIỂM THỬ TỰ ĐỘNG

| Nhóm | File tiêu biểu | Phạm vi |
|---|---|---|
| Attack & codec | test_sharelock_gen, test_shamir, test_codec | Thuật toán 1, mã hóa/giải mã |
| Detector | test_detector, test_xor_discriminator, test_aggregate | Signal 1/2, fusion, re-inclusion |
| Prevention | test_prevention_{state,policy,hardening,invariance,integration} | LCL, ledger, epoch capability |
| Prevention (auth/scale) | test_epoch_auth (5 test), test_scalability_stdio (shape, skip Windows) | host-secret gate begin/end, reset-budget thất bại, shape số stdio |
| Prevention (result) | test_prevention_result (9 test) | stub result, chung budget, chặn kênh result, packed-text non-claim |
| Gateway & stdio | test_router, test_stdio_integration, test_stdio_async_race | Pipeline, byte-stream thật, race |
| Baselines | test_baselines, test_baselines_scalability | b2–b5 đúng paradigm |
| Evaluation | test_dataset_eval, test_bounded_exposure_eval, test_c6_funnel, test_baseline_comparison |
| Đánh giá (CI) | test_metrics_ci (20 test) | CI Wilson không suy biến ở n nhỏ; ablation thật sự lặp (n = kịch bản × trial); hàm bóc điểm vận hành bỏ corpus thiếu khoá; FPR `null` ở arm không detector (M-9); `asr_real_at3` + cấm `asr_at_k` (S7) | Harness + khung đối chiếu |
| Lưới & baseline mở rộng | test_eval_gaps (5 test) | T5 tier A=1.0/tier B<1.0 + ms (M-3 nửa); S2 pair-unit + CI (M-1 tất định); concurrent matrix 4 ô (M-6); split-half MCPTox (M-10); giao $(n>t)\times$channel 90 cell (M-2) | Harness + khung đối chiếu |

Tổng cộng 497 test tại checkout 2026-10-29 (492 passed + 5 skipped; 3 LLM-disabled và 2 stdio portability skips trên Windows); các negative-control non-claim (packed-scalar $b_2$=False được assert trong `test_bounded_exposure_eval`; packed-text result 1-unit được assert trong `test_prevention_result.py::test_packed_text_single_unit_nonclaim`). Con số 390 ở các bản nháp trước là snapshot lịch sử, không phải trạng thái hiện tại.




