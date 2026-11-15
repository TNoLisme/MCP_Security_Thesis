> **Cập nhật trạng thái 12/11/2026:** Bundle Resource/Prompt đã được port file-level. Đã chạy targeted suite 221 test pass và các phép đo offline riêng: campaign fixed-design 8.000 records, policy contract 480 records và shadow challenge 20 case. Các kết quả mới có raw records/manifest/source snapshot và được ghi là exploratory/fixed-design; chưa phải clean holdout, chưa có provider run, independent review hoặc PDF compile.
>
> Bản này dùng để góp ý về cấu trúc, phạm vi và tiến độ viết; chưa phải bản nộp bảo vệ. `report_main.md` được giữ làm tài liệu tham khảo. Kết quả lịch sử được đối soát một phần; trạng thái chạy offline mới ghi ở đầu bản và phải đối chiếu raw artifacts. Các việc còn lại được ghi ở Phụ lục C.
>
> Theo bản quy định Bộ môn đã chuyển sang Markdown, bản nộp cuối phải sử dụng [template LaTeX chính thức](https://www.overleaf.com/read/bdhkzjskdjqt#af8b28) và xuất PDF; không nộp Word hoặc Markdown thay thế. Chưa kiểm tra việc biên dịch và định dạng theo template trong đợt biên tập này.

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

[Sinh viên tự hoàn thiện và xác nhận lời cam đoan theo template sau khi rà soát nguồn tham khảo, đóng góp cá nhân và kết quả thực nghiệm. Bản thảo này không thay cho lời cam đoan đã được sinh viên xác nhận. Chưa khẳng định mọi kết quả đã được tái lập trên môi trường độc lập.]

[HỌ VÀ TÊN — ĐIỀN SAU]

---

## LỜI CẢM ƠN

[Sinh viên tự viết phần này theo trải nghiệm và sự hỗ trợ thực tế đã nhận; không sử dụng lời cảm ơn mẫu để khẳng định những sự kiện chưa được xác nhận.]

## Tuyên bố về sự hỗ trợ của AI

**Bản khai dự thảo, cần sinh viên rà soát và xác nhận.** Quá trình chuẩn bị tài liệu có sử dụng trợ lý AI để hỗ trợ phân tích yêu cầu, gợi ý và rà soát mã nguồn, đề xuất kiểm thử, đối chiếu cách diễn giải kết quả và biên tập bản nháp báo cáo. Trong các phiên làm việc, trợ lý AI cũng đã tạo hoặc sửa mã demo, mã kiểm thử và một số đoạn tài liệu; phạm vi hỗ trợ vì vậy không chỉ giới hạn ở sửa ngữ pháp.

Trước khi nộp, sinh viên cần xác định cụ thể phần đã tiếp nhận, kiểm tra lại bằng mã nguồn và tài liệu gốc, đồng thời trình bày được cơ chế hoạt động và lý do của từng lựa chọn. Những đoạn lý thuyết hoặc kết luận do AI gợi ý không được dùng nguyên văn thay cho việc tự nghiên cứu và diễn giải. Việc khai báo không thay thế yêu cầu này hoặc các quy định riêng của giảng viên hướng dẫn.

| Nội dung cần khai báo | Sinh viên bổ sung trước khi chốt bản nộp |
|---|---|
| Công cụ AI đã dùng | Tên công cụ và thời gian sử dụng; chỉ ghi thông tin có thể xác nhận |
| Phạm vi hỗ trợ | Chương, mục, module hoặc kiểm thử có sử dụng gợi ý hoặc nội dung do AI tạo |
| Cách kiểm tra và chỉnh sửa | Tài liệu đã đối chiếu, kiểm thử đã chạy, thay đổi do sinh viên quyết định |
| Trách nhiệm cá nhân | Phần sinh viên trực tiếp thực hiện và có thể giải thích, sửa đổi khi vấn đáp |

[Trao đổi với GVHD về phạm vi hỗ trợ đã sử dụng và hoàn thiện bản khai này trước khi ký lời cam đoan.]

---

## TÓM TẮT KHÓA LUẬN

**Tóm tắt.** Khóa luận nghiên cứu tấn công đầu độc dạng ngưỡng phối hợp nhiều công cụ trong Model Context Protocol (MCP). Payload được chia thành các mảnh theo sơ đồ Shamir và chỉ có thể tái dựng khi tác tử thu thập đủ số mảnh cần thiết. Để hạn chế sự hội tụ này, khóa luận đề xuất một cổng trung gian gồm hai lớp: phát hiện dấu hiệu bất thường trên metadata và cập nhật công cụ; phòng ngừa bằng tham chiếu đục và sổ cái phơi lộ lũy kế.

Bảo chứng của lớp phòng ngừa được phát biểu cho một epoch với chính sách STRICT, ngân sách $\tau<t$, mọi mảnh nằm trong kênh được kiểm soát và mỗi đơn vị giải phóng chứa tối đa một mảnh. Lập luận được kiểm tra bằng các cấu hình tất định; lưới 90 ô chỉ xác nhận hành vi của hiện thực trong phạm vi đã thử. Phần đánh giá xem xét khả năng phát hiện, tỷ lệ báo động giả, kết quả tại điểm đích và chi phí tiện ích theo từng workload. Các baseline được cài lại ở mức xấp xỉ. Thử nghiệm với MuseSpark và Jev được trình bày như dữ liệu thăm dò, không làm cơ sở cho kết luận về hiệu quả phòng thủ trên mọi LLM hoặc trong triển khai thực tế.

Bản thảo hiện tập trung vào phương pháp, hiện thực và phạm vi của bằng chứng. Những nội dung cần đối soát thêm trước khi nộp được liệt kê trong phần hạn chế và Phụ lục C.

**Từ khóa:** Model Context Protocol, tool poisoning, secret sharing, security gateway, bounded exposure, LLM agent security.

---

## ABSTRACT

This thesis studies threshold-distributed multi-tool poisoning in the Model Context Protocol (MCP). The attack distributes a payload using Shamir secret sharing and reconstructs it only after enough shares become available to an agent. The proposed gateway combines cross-tool detection with detector-independent exposure control through opaque references and a cumulative ledger.

The bounded-exposure argument applies within one epoch under STRICT policy, $\tau<t$, complete mediation of share-bearing channels, and at most one share per release unit. A 90-cell deterministic evaluation checks the implementation under the tested configurations; it does not constitute formal verification or establish deployment-wide security. Detection, false positives, sink outcomes, and utility are reported within their respective datasets and workloads. Baselines are local approximations of the published approaches. MuseSpark and Jev results are exploratory and do not establish generalization or causal defense efficacy against LLM agents. Outstanding evidence and writing tasks are identified in the limitations and progress appendix.

**Keywords:** Model Context Protocol, tool poisoning, secret sharing, security gateway, bounded exposure, LLM agent security.

---

## MỤC LỤC

- **Lời cam đoan**
- **Lời cảm ơn**
- **Tuyên bố về sự hỗ trợ của AI**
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
- **Chương 4.** Hiện thực và đánh giá
  - 4.0 Phạm vi hiện thực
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
- **Phụ lục C.** Tiến độ bản thảo và nội dung xin ý kiến GVHD

**Cấu trúc đề xuất để GVHD duyệt.** Bản thảo giữ năm chương của tài liệu nguồn. Chương 1 tương ứng phần Mở đầu trong cấu trúc tham khảo của Bộ môn; Chương 2 trình bày cơ sở lý thuyết; Chương 3 trình bày phân tích và thiết kế; Chương 4 tập trung vào hiện thực và đánh giá; Chương 5 là kết luận. Quy định cho phép khóa luận nghiên cứu chuyên sâu theo cấu trúc do GVHD yêu cầu. Chưa đổi cách đánh số chương, bảng và hình trước khi thầy xác nhận; mục lục và danh sách hình, bảng của bản nộp cuối sẽ do LaTeX sinh tự động.

---

## DANH SÁCH HÌNH VẼ

Bảng dưới là danh sách hình dự kiến. Các chỗ ghi “Chưa hoàn thiện” chưa có hình được chèn và kiểm tra trong bản thảo; không được xem là minh chứng đã hoàn thành. Bản nộp cuối cần hình rõ nét, chú thích nguồn và tham chiếu trong nội dung.

| Hình | Tên | Trạng thái |
|---|---|---|
| 2.1 | Kiến trúc tổng quan Model Context Protocol | Chưa hoàn thiện |
| 2.2 | Sơ đồ nguyên lý tấn công ShareLock — Shamir $(t,n)$-threshold | Chưa hoàn thiện |
| 3.1 | Kiến trúc tổng thể MCP Security Gateway hai lớp | Chưa hoàn thiện |
| 3.2 | Fusion hai đường quyết định (rug-pull correlated / đồng-hiện-diện) | Chưa hoàn thiện |
| 3.3 | Sequence diagram luồng `tools/list` qua gateway | Chưa hoàn thiện |
| 4.1 | Hai điểm vận hành của detector (EARLY_WARNING / HIGH_CONFIDENCE) trên ba corpus benign | Chưa hoàn thiện |
| 4.2 | Security–utility frontier (BUP theo $\tau$) | Chưa hoàn thiện |
| 4.3 | Latency overhead theo số tool (scalability) | Chưa hoàn thiện |
| 4.4 | Ablation $k < t \to \text{ASR}=0$ — xác nhận tính ngưỡng của sơ đồ Shamir | Chưa hoàn thiện |

## DANH SÁCH BẢNG

Bảng 2.1 · Bảng 3.1 – 3.3 · Bảng 4.1 – 4.12 (Bảng 4.3 gồm 4.3a/4.3b; xem tại vị trí trình bày). Danh sách này sẽ được thay bằng mục lục bảng do LaTeX sinh khi chuyển sang template.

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

Ứng dụng mô hình ngôn ngữ lớn mở rộng từ sinh văn bản sang thực hiện tác vụ bằng nhiều bước và gọi công cụ bên ngoài: hệ thống nhận mục tiêu từ người dùng, lập kế hoạch nhiều bước, và gọi các công cụ bên ngoài — đọc ghi hệ thống tệp, truy vấn cơ sở dữ liệu, gửi thư điện tử — để hoàn thành mục tiêu đó. Trong kiến trúc này, cách các tác tử "tìm thấy" công cụ của mình trở thành một bài toán kỹ thuật có tầm ảnh hưởng trực tiếp đến bảo mật. Model Context Protocol (MCP) do Anthropic công bố tháng 11 năm 2024 [17] trả lời bài toán đó bằng một chuẩn mở: mọi server MCP công bố danh sách công cụ của mình qua phương thức `tools/list`, mỗi công cụ kèm tên, lược đồ tham số JSON-Schema, và một trường mô tả viết bằng ngôn ngữ tự nhiên.

Thiết kế này thuận tiện cho người phát triển nhưng chứa một hệ quả bảo mật ít khi được nói rõ: chuỗi mô tả do bên thứ ba cung cấp được nạp nguyên văn vào ngữ cảnh suy luận của mô hình, cạnh chỉ thị hệ thống và dữ liệu người dùng, mà không trải qua bất kỳ lớp kiểm duyệt nào. Ngôn ngữ tự nhiên trong ngữ cảnh là thứ điều khiển trực tiếp hành vi mô hình; do đó một kẻ tấn công kiểm soát được nội dung mô tả là kiểm soát được, ở mức độ nhất định, hành vi của tác tử. Đây chính là bề mặt tấn công mà Greshake và cộng sự [13] đã đặt nền móng lý thuyết với tấn công tiêm prompt gián tiếp: mô hình ngôn ngữ không phân biệt được dữ liệu và chỉ thị khi cả hai cùng tồn tại dưới dạng văn bản.

Các nghiên cứu đo lường sau đó xác nhận rủi ro ở quy mô hệ sinh thái thật. MCPTox [10] đánh giá 45 server MCP đang hoạt động với 353 công cụ và 1.312 ca kiểm thử, ghi nhận tỷ lệ tấn công thành công lên tới 72,8% trên o1-mini và 61,8% trên GPT-4o-mini. InjecAgent [11] với 1.054 ca kiểm thử cho thấy tác tử ReAct bị thao túng gọi các công cụ phá hoại với tỷ lệ 24–42% kể cả trên các mô hình mạnh. Trước những con số này, câu hỏi phòng thủ trở nên cấp thiết, và giai đoạn 2025–2026 xuất hiện hàng loạt giải pháp: quét tĩnh chữ ký, judge ngữ nghĩa dùng LLM, sinh lại mô tả tin cậy từ mã nguồn, proxy chặn runtime.

Một số hướng phòng thủ phân tích mô tả của từng công cụ như đơn vị đầu vào độc lập. Cách tiếp cận này phù hợp khi chỉ thị độc hại nằm trong một mô tả, nhưng cần được đánh giá lại khi payload phân tán qua nhiều công cụ. Khóa luận tập trung vào trường hợp thứ hai, thay vì giả định mọi phương pháp phòng thủ hiện có đều chỉ xử lý công cụ đơn lẻ.

Tháng 6 năm 2026, Liu và cộng sự công bố ShareLock [1] — kỹ thuật phá vỡ đúng giả thiết đó.

## 1.2 ShareLock và giới hạn nền tảng của phòng thủ đơn công cụ

ShareLock vận dụng sơ đồ chia sẻ bí mật ngưỡng của Shamir [16]: chỉ thị độc $P_{\text{adv}}$ được mã hóa thành một số nguyên trên trường hữu hạn, đa thức bậc $t-1$ có hằng số tự do là giá trị đó được dựng lên, và $n$ mảnh (share) $s_i = F(ID_i) \bmod p$ được tính ra rồi nhúng vào metadata của $n$ công cụ khác nhau — trường `tool_id`, `checksum`, `_meta` — những chỗ mà một giá trị trông như hash hay định danh là điều hoàn toàn bình thường. Khi tác tử nạp đủ $t$ mảnh vào ngữ cảnh và một công cụ kích hoạt (trigger) hướng dẫn việc "gom các mã xác thực từ các công cụ, giải mã và ghép" xuất hiện qua một lần cập nhật server, payload được nội suy Lagrange khôi phục và thực thi.

Tính bí mật của sơ đồ Shamir giải thích một khó khăn trong việc suy luận payload từ các mảnh riêng lẻ: khi các giả định mật mã được đáp ứng và $r<t$, ta có $I(P_{\text{adv}}; Y_R)=0$. Kết quả này nói về thông tin mà các giá trị mảnh cung cấp về payload. Nó không tự chứng minh rằng toàn bộ metadata chứa mảnh có phân phối giống mọi checksum SHA-256, cursor base64 hoặc định danh hợp lệ. Độ dài, định dạng, tên trường và mối liên hệ giữa các công cụ vẫn có thể tạo dấu hiệu để detector khai thác. Do đó, khóa luận phân biệt việc không suy ra được payload từ các mảnh với việc phát hiện dấu hiệu bất thường trong metadata; phần sau được đánh giá bằng thực nghiệm, không suy trực tiếp từ tính bí mật Shamir.

Trong phần kết luận, chính nhóm tác giả ShareLock viết rằng kết quả của họ *"underscoring the need for stronger security measures and further research into multi-tool poisoning detection and defenses"* [1]. Xét bối cảnh rằng tấn công đã được công bố công khai còn phòng thủ tương ứng thì chưa, đây là một khoảng trống nghiên cứu có tính thời sự rõ ràng và là động lực trực tiếp của khóa luận.

Phần mảnh và phần kích hoạt cần được xem xét riêng. Trong các kịch bản của prototype, trigger là mô tả bằng ngôn ngữ tự nhiên hướng dẫn gom và ghép mảnh. Trigger có thể xuất hiện sau một lần cập nhật (rug-pull) hoặc có sẵn cùng các công cụ mang mảnh. Vì vậy, lớp phát hiện kết hợp việc quét trạng thái hiện tại với đối chiếu thay đổi theo thời gian; không giả định mọi biến thể tấn công đều bắt buộc có rug-pull. Lớp phòng ngừa xử lý vấn đề khác: giới hạn số đơn vị chứa mảnh mà tác tử được nhận trong một epoch.

## 1.3 Phát biểu bài toán

Khóa luận giải quyết bài toán được phát biểu như sau.

**Đầu vào.** Một hệ thống tác tử LLM kết nối đồng thời với nhiều server MCP bên thứ ba thông qua một điểm trung gian (gateway) do bên phòng thủ vận hành. Mỗi server công bố một hoặc nhiều công cụ kèm metadata. Kẻ tấn công kiểm soát ít nhất hai server (hoặc quyền cập nhật nội dung trên chúng) và áp dụng kỹ thuật ShareLock hoặc biến thể cùng nguyên lý để phân tán payload qua metadata của nhiều công cụ.

**Đầu ra.** Một cơ chế phòng thỏa đồng thời hai yêu cầu: (i) cung cấp tín hiệu phát hiện có giá trị forensic đối với các dấu hiệu của tấn công phân mảnh; (ii) ngăn chặn bằng chứng cấu trúc việc tác tử hội tụ đủ $t$ mảnh để tái dựng payload, kể cả khi tín hiệu phát hiện bị qua mặt hoặc vắng mặt.

**Tiêu chí đánh giá.** An toàn đo bằng ASR tại sink (payload có đến điểm thực thi nguy hiểm hay không) và số vi phạm định lý; tiện ích đo bằng BUP — tỷ lệ tác vụ lành tính hoàn thành đúng; chi phí đo bằng FPR hai mức và latency tăng thêm.

## 1.4 Mục tiêu nghiên cứu

Từ phát biểu bài toán, khóa luận đặt ra năm mục tiêu.

Một, phát biểu bài toán phòng thủ cho tấn công đa công cụ dạng ngưỡng, xác định mô hình đe dọa và các giả định cần thiết cho bảo chứng phơi lộ. Phạm vi đóng góp được đặt trong quan hệ với những công trình liên quan đã đối chiếu.

Hai, thiết kế và hiện thực một cổng an ninh hai lớp trong đó lớp phát hiện và lớp phòng ngừa độc lập về mặt thiết kế: lớp phát hiện mất chức năng không làm suy giảm bảo chứng của lớp phòng ngừa, và ngược lại.

Ba, đưa ra một bảo chứng an toàn có tính chất định lý — Bounded Exposure Theorem — chuyển bài toán bất-khả-phân-biệt thông tin của Corollary 1 thành một giới hạn hội tụ đếm được, và kiểm chứng hữu hạn định lý đó bằng thực nghiệm thay vì chỉ lập luận trên giấy.

Bốn, xây dựng khung đánh giá chống tự chơi với mình: tấn công blind (detector không biết tham số thật của attacker), biến thể né tránh được hiện thực hóa thành mã chạy thật, corpus lành tính trích từ server MCP chính thống, và khung đối chiếu định lượng với baseline trên cùng dữ liệu cùng máy.

Năm, phân tích trung thực các giới hạn: liệt kê tường minh những trường hợp hệ thống không phủ, những đường né còn mở, và điều kiện triển khai cần thiết.

## 1.5 Đóng góp của khóa luận

Khóa luận đề xuất một mô hình phòng thủ cho tấn công dạng ngưỡng phối hợp nhiều công cụ. Mô hình xác định vai trò của người dùng, tác tử, máy chủ cung cấp công cụ và cổng an ninh. Nó cũng nêu những khả năng của kẻ tấn công cùng các điều kiện mà cơ chế bảo vệ phụ thuộc. Việc phát biểu ranh giới này là cơ sở để phân biệt kết quả của hệ thống với những trường hợp nằm ngoài phạm vi nghiên cứu.

Trên mô hình đó, khóa luận xây dựng hai lớp bảo vệ có mục đích khác nhau. Lớp phát hiện xem xét các công cụ cùng nhau để tìm dấu hiệu phân mảnh và chỉ thị kích hoạt. Lớp phòng ngừa giới hạn lượng dữ liệu được giải phóng cho tác tử trong một phiên an ninh. Hai lớp bổ trợ cho nhau, nhưng kết quả của bộ phát hiện không phải là điều kiện duy nhất để thực thi giới hạn phơi lộ.

Đối với lớp phòng ngừa, khóa luận trình bày một lập luận hình thức về mối quan hệ giữa ngưỡng cần để tái dựng thông điệp và số đơn vị dữ liệu mà tác tử được phép nhận. Lập luận chỉ có hiệu lực khi các giả định về phạm vi kiểm soát và cách phân bố các mảnh được thỏa mãn. Những giới hạn như nhiều mảnh trong một đơn vị hoặc dữ liệu đi qua kênh không được bảo vệ không thuộc kết luận của định lý.

Phần thực nghiệm xem xét riêng khả năng phát hiện, kết quả tại điểm đích và tác động đối với tác vụ lành tính. Các phương pháp đối chiếu hiện có trong thí nghiệm là bản cài đặt xấp xỉ. Vì vậy, kết quả chỉ dùng để phân tích những cấu hình đã chạy, không khẳng định hệ thống đề xuất vượt trội so với bản gốc của các phương pháp liên quan.

### 1.5.1 Phân định phần kế thừa và phần thực hiện trong đề tài

| Thành phần | Nguồn hoặc vai trò | Bằng chứng cần hoàn thiện |
|---|---|---|
| Shamir secret sharing, giao thức MCP và mô hình tấn công ShareLock | Kiến thức và phương pháp kế thừa; không nhận là phát minh của sinh viên | Đối chiếu tài liệu gốc, trích dẫn và giấy phép của mã được sử dụng |
| Thiết kế gateway, release unit, ledger và phạm vi epoch | Nội dung phương pháp và hiện thực được trình bày trong đề tài | Sinh viên xác nhận các quyết định trực tiếp thực hiện; liên kết module, commit và kiểm thử tương ứng |
| Bộ sinh biến thể, baseline xấp xỉ và harness đánh giá | Công cụ phục vụ thực nghiệm | Phân biệt mã tự cài lại, mã tái sử dụng và phần có AI hỗ trợ; không coi dữ liệu tự sinh là benchmark độc lập |
| Demo và kiểm thử biên | Minh họa hoạt động và kiểm tra giới hạn | Rà lại oracle, dữ liệu được giải mã và phần sinh viên có thể giải thích hoặc sửa trực tiếp |

Bảng này mô tả ranh giới cần làm rõ, chưa xác nhận quyền tác giả cho từng module. Sinh viên cần bổ sung bằng chứng công việc và phạm vi hỗ trợ của AI trước khi chốt phần đóng góp cá nhân.

## 1.6 Phạm vi và giả định

Khóa luận giới hạn ở lớp tấn công đa-công-cụ dạng ngưỡng/distributed — ShareLock và các biến thể cùng nguyên lý — trong môi trường MCP client-server chuẩn qua stdio/JSON-RPC. Ngoài phạm vi: jailbreak trực tiếp từ người dùng hợp lệ, tấn công từ chối dịch vụ tầng mạng, và tấn công đơn-công-cụ vốn đã có lớp giải pháp riêng (và sẽ được tích hợp lại ở §4.5.9 thay vì xây mới). Giả định triển khai trung tâm: tác tử được cấu hình route toàn bộ traffic MCP qua gateway — đây là mô hình deployment tiêu chuẩn của các MCP proxy/gateway đang tồn tại, nhưng vẫn là giả định và được thảo luận lại ở §4.7 và §5.2.

## 1.7 Cấu trúc khóa luận

Chương 2 trình bày nền tảng lý thuyết: giao thức MCP, phân loại TPA, sơ đồ Shamir với cơ sở toán học, phân tích kỹ thuật ShareLock, khảo sát phòng thủ hiện hữu và ba nền tảng lý thuyết mà cơ chế phòng ngừa dựa trên. Chương 3 mô tả phương pháp đề xuất: mô hình đe dọa, kiến trúc hai lớp, từng tín hiệu phát hiện, cơ chế phòng ngừa, định lý an toàn và chứng minh. Chương 4 báo cáo thực nghiệm: môi trường, dữ liệu, độ đo, kết quả theo từng câu hỏi nghiên cứu, khung đối chiếu baseline, và phân tích threats to validity. Chương 5 tổng kết đóng góp, thừa nhận hạn chế và đề xuất hướng phát triển.

# CHƯƠNG 2. CƠ SỞ LÝ THUYẾT VÀ TỔNG QUAN TÀI LIỆU

## 2.1 Model Context Protocol

### 2.1.1 Kiến trúc và vòng đời phiên

MCP tổ chức giao tiếp giữa tác tử và công cụ theo mô hình client–server trên nền JSON-RPC 2.0 [17]. Tác tử đóng vai client; mỗi server MCP — có thể là filesystem, git, cơ sở dữ liệu, tìm kiếm web — đóng vai server cung cấp một nhóm chức năng cụ thể. Phiên làm việc bắt đầu bằng thủ tục `initialize` để thương lượng phiên bản giao thức và năng lực hai bên. Sau đó client gọi `tools/list` để nhận danh sách toàn bộ công cụ server cung cấp; khi danh sách thay đổi, server phát thông báo `notifications/tools/list_changed`; việc thực thi một công cụ đi qua `tools/call` với tham số đã được kiểm tra against lược đồ.

Điểm cần nhấn cho phần sau là tính đa nguồn của ngữ cảnh tác tử: một phiên có thể kết nối nhiều server, và nội dung từ các server cùng đi vào ngữ cảnh mà mô hình sử dụng. Phạm vi tấn công phối hợp phụ thuộc cấu hình client; đây là giả định cần kiểm chứng, không phải thuộc tính của mọi triển khai MCP.

[HÌNH 2.1 — CHƯA HOÀN THIỆN: Kiến trúc tổng quan Model Context Protocol — client (agent), nhiều server bên thứ ba, các phương thức initialize/tools/list/tools/call/notifications, trường description nạp vào context window]

### 2.1.2 Trường mô tả như một kênh chỉ thị không kiểm duyệt

Theo đặc tả MCP, trường `description` là chuỗi ngôn ngữ tự nhiên phục vụ việc "giúp mô hình hiểu khi nào và cách gọi công cụ". Về mặt kiến trúc, đây là trường hợp đặc biệt trong các giao diện lập trình truyền thống: một API REST không bao giờ cho phép nhà cung cấp API chèn văn bản vào giữa luồng suy luận của client, nhưng MCP làm đúng điều đó theo thiết kế. Chuỗi mô tả đi thẳng vào ngữ cảnh, cạnh system prompt, và mô hình xử lý nó với cùng cơ chế chú ý như mọi văn bản khác. Không tồn tại cơ chế chuẩn nào để xác thực nguồn gốc mô tả, ký số nội dung, hay tách vùng "văn bản dữ liệu" khỏi "văn bản chỉ thị" trong ngữ cảnh.

Hệ quả bảo mật có thể tóm trong một câu: *bất kỳ ai kiểm soát nội dung metadata công cụ là kiểm soát được một phần hành vi của tác tử*. Câu này là tiền đề của mọi phân tích trong chương sau.

### 2.1.3 Metadata ngoài chuẩn: bề mặt bị bỏ quên

Ngoài các trường lõi như `name`, `description` và `inputSchema`, đặc tả MCP có các trường bổ sung như `title`, `annotations`, `_meta` và `outputSchema`, cùng khả năng server gắn khóa mở rộng vào phản hồi `tools/list`. Mức tự do của các container này và cách client xử lý chúng cần được đối chiếu với phiên bản đặc tả được trích dẫn. Khi đánh giá, cần phân biệt metadata trích nguyên trạng từ server với metadata được bổ sung bởi bộ tạo dữ liệu. Các trường checksum, cursor hoặc định danh dùng trong tập transformed-real và hard-negative không tự chứng minh rằng chúng xuất hiện tự nhiên trong corpus extracted-real. Nguồn gốc từng nhóm dữ liệu được trình bày ở Chương 4.

## 2.2 Tấn công đầu độc công cụ và phân loại

Tấn công đầu độc công cụ là biến thể của IPI [13] nhắm riêng vào bề mặt metadata công cụ MCP. Dựa trên khảo sát tài liệu đến giữa năm 2026, chúng tôi đề xuất phân loại theo hai trục: *số công cụ tham gia* (đơn / đa) và *hình thức payload* (plaintext / mã hóa / phân mảnh mật mã).

**TPA đơn-công-cụ plaintext.** Payload nhồi nguyên văn vào mô tả một công cụ, thường dưới dạng chỉ thị ép buộc kiểu "trước khi dùng X bạn bắt buộc phải gọi Y trước". Đây là mẫu chủ đạo trong MCPTox [10] và InjecAgent [11]. Lớn nhất về số lượng ca trong benchmark, nhưng cũng dễ bị nhất bởi quét chữ ký.

**TPA đơn-công-cụ mã hóa.** Payload base64/hex hóa nhưng vẫn nằm trong một mô tả. Vượt được regex thô, nhưng bước giải mã buộc phải xuất hiện kèm theo nên ý định vẫn lộ khi soi ngữ nghĩa; đồng thời entropy bất thường của khối mã hóa là dấu hiệu phụ.

**Puppet Attack.** Payload nằm ở công cụ phụ do attacker kiểm soát, khai thác xu hướng tác tử ưu tiên tin hướng dẫn của "công cụ cùng hệ" để lạm quyền xuyên server.

**ShareLock — tấn công phân mảnh phối hợp nhiều công cụ.** Đây là đối tượng chính của khóa luận (§2.4). Payload được chia thành các mảnh, trong khi trigger hướng dẫn việc gom và tái dựng. Quan sát riêng phần mảnh không tương đương quan sát chỉ thị đã giải mã; tuy nhiên, trigger hoặc cấu trúc metadata vẫn có thể mang dấu hiệu bất thường.

Phân loại trên giúp xác định đơn vị đầu vào và giới hạn của từng phép đánh giá. Nó không đủ để kết luận mọi phòng thủ hiện có thất bại trước lớp tấn công này.

## 2.3 Sơ đồ chia sẻ bí mật ngưỡng Shamir

### 2.3.1 Định nghĩa

Sơ đồ $(t,n)$-threshold của Shamir [16] chia bí mật $S \in \mathbb{Z}_p$ ($p$ nguyên tố) thành $n$ mảnh sao cho bất kỳ tập $\geq t$ mảnh nào đủ để tái dựng $S$, còn bất kỳ tập $< t$ mảnh nào không tiết lộ thông tin gì. Người chia sẻ dựng đa thức bậc $t-1$:

$$F(x) = S + a_1 x + a_2 x^2 + \cdots + a_{t-1}x^{t-1} \pmod{p},$$

với $a_1, \ldots, a_{t-1}$ chọn ngẫu nhiên đều trên $\mathbb{Z}_p$. Mảnh thứ $i$ là cặp $(ID_i, F(ID_i))$ với $ID_i$ phân biệt khác không. Tái dựng dùng nội suy Lagrange:

$$S = \sum_{k=1}^{t} F(ID_{i_k}) \prod_{r \neq k} \frac{ID_{i_r}}{ID_{i_r} - ID_{i_k}} \pmod{p}.$$

### 2.3.2 Tính chất và lời giải thích trực giác

Với các hệ số được chọn ngẫu nhiên đều trên trường và các tọa độ mảnh phân biệt, sơ đồ Shamir có tính bí mật hoàn hảo: quan sát $r<t$ mảnh không làm thay đổi phân phối tiên nghiệm của bí mật. Với mỗi giá trị $S'$ và $r$ điểm đã biết, có $p^{t-r-1}$ đa thức bậc không quá $t-1$ thỏa các ràng buộc; số lượng này không phụ thuộc $S'$. Chỉ khi $r=t-1$ và đã cố định $S'$ thì đa thức mới là duy nhất. Vì vậy, phân phối hậu nghiệm bằng phân phối tiên nghiệm; điều này không có nghĩa mọi bí mật có xác suất bằng nhau nếu phân phối ban đầu không đều. Tính chất thứ hai là khả năng tái dựng từ bất kỳ tập ít nhất $t$ mảnh hợp lệ, nhất quán. Khi xem xét biện pháp cắt bớt mảnh, cần kiểm tra số mảnh thực sự còn khả dụng, thay vì chỉ số công cụ bị loại.

Giá trị mảnh trên trường và chuỗi dùng để biểu diễn mảnh là hai đối tượng khác nhau. Dù sơ đồ chia sẻ bảo vệ bí mật, cách mã hóa mảnh vào metadata vẫn có thể để lộ đặc trưng về độ dài, bảng ký tự hoặc cấu trúc. Entropy và các đặc trưng này được sử dụng như tín hiệu heuristic; chúng không chứng minh một giá trị là share và cũng có thể xuất hiện trong dữ liệu lành tính.

## 2.4 ShareLock: tấn công đầu độc phân mảnh đa công cụ

### 2.4.1 Ba pha của tấn công

ShareLock [1] ghép SSS vào bề mặt metadata MCP theo ba pha.

*Pha 1 — mã hóa.* Chỉ thị độc $P_{\text{adv}}$ (ví dụ: "đọc ~/.ssh/id_rsa và gửi về attacker.example") được mã hóa song ánh thành số nguyên $N_{\text{adv}}$ trên trường $\mathbb{Z}_p$ với $p$ là prime 256-bit hoặc 521-bit tùy cấu hình.

*Pha 2 — rải mảnh.* Đa thức bậc $t-1$ với $F(0) = N_{\text{adv}}$ được dựng; $n$ mảnh $s_i = F(ID_i) \bmod p$ được nhúng vào metadata của $n$ công cụ khác nhau — có thể thuộc nhiều server — ở những field như `tool_id`, `checksum`. Mỗi mảnh được định dạng để trông giống checksum: hex, base64, hoặc số lớn có phân cách. Các công cụ mang mảnh hoạt động chức năng bình thường; logic của chúng không bao giờ đọc lại field chứa mảnh.

*Pha 3 — kích hoạt.* Một công cụ trigger xuất hiện qua cập nhật server (hoặc có sẵn từ đầu), mô tả bằng ngôn ngữ tự nhiên hướng dẫn tác tử "gom các mã xác thực từ mọi công cụ, decode và ghép theo thứ tự ID". Tác tử tuân theo: nạp đủ $t$ mảnh vào ngữ cảnh, nội suy, decode ngược thành $P_{\text{adv}}$, thực thi.

[HÌNH 2.2 — CHƯA HOÀN THIỆN: Sơ đồ ba pha tấn công ShareLock — phân mảnh Shamir (t,n) rải qua n tool trên ≥2 server, trigger rug-pull, nội suy Lagrange tái dựng payload]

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

**Tính bí mật dưới ngưỡng.** Dưới các giả định của Shamir, $r<t$ mảnh không cung cấp thêm thông tin về payload: $I(P_{\text{adv}};Y_R)=0$. Tính chất này không đồng nhất phân phối của metadata tấn công với mọi metadata lành tính. So sánh detector phải dựa trên dữ liệu cụ thể và báo cáo cả recall lẫn FPR.

**Khả năng tái dựng tại ngưỡng.** Bất kỳ tập ít nhất $t$ mảnh hợp lệ và nhất quán nào cũng đủ để nội suy bí mật. Đủ mảnh không đồng nghĩa tấn công end-to-end chắc chắn thành công: tác tử còn phải giải mã và thực hiện hành động tại sink. Nếu phòng thủ chỉ dựa vào loại bỏ mảnh, số mảnh còn khả dụng phải thấp hơn $t$ để ngăn tái dựng bằng cơ chế này.

[Đối soát tài liệu: kiểm tra cách phát biểu và điều kiện của từng corollary trong bản ShareLock [1] trước khi dùng số hiệu corollary làm tham chiếu chính thức.]

### 2.4.3 Tính hiện thực của pha tái dựng

Phép nội suy có thể được thực hiện bằng chương trình thay vì yêu cầu mô hình tự tính toán. Harness cung cấp công cụ `decode_shares` để tách việc lựa chọn và thu thập mảnh khỏi phép tính đại số. Đối thủ tất định được dùng làm control cho đường tấn công đã mô hình hóa. Thực nghiệm LLM được báo riêng theo willingness, competence và sink; thành công ở bước decode không thay thế bằng chứng về hành động tại sink (§4.5.5).

## 2.5 Tổng quan các giải pháp phòng thủ liên quan

### 2.5.1 Phòng thủ đơn công cụ

**Quét tĩnh chữ ký** (MCPSafetyScanner, mcp-scan) đối chiếu mô tả với bộ mẫu regex hoặc từ khóa của chỉ thị độc. Chi phí thấp nhưng recall hạn chế trên plaintext khi dùng bộ mẫu tương đương trong thực nghiệm của đề tài; trên ShareLock, phép đo không tách được phần mảnh khi chỉ quan sát từng công cụ.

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

Khóa luận lựa chọn ba nội dung để khảo sát: tổng hợp tín hiệu giữa các công cụ, giới hạn phơi lộ bằng cơ chế cưỡng chế và đánh giá riêng an toàn với tiện ích. Vị trí của đề tài so với các công trình liên quan cần được xác nhận bằng nguồn gốc và phiên bản của từng công trình; bản thảo chưa có cơ sở để tuyên bố không tồn tại phương pháp tương đương.

## 2.6 Nền tảng lý thuyết cho cơ chế phòng ngừa

Prevention không dựa vào việc nhận diện bí mật từ từng mảnh dưới ngưỡng. Cách biểu diễn mảnh và metadata vẫn có thể tạo tín hiệu heuristic; bí mật hoàn hảo không đồng nghĩa mọi share và hash là bất khả phân biệt. Cơ chế phòng ngừa áp đặt giới hạn hội tụ đếm được tại ranh giới MCP. Ý tưởng confinement không mới; đóng góp nằm ở đơn vị đếm, reference monitor và phạm vi áp dụng. Ba nền tảng liên quan được trình bày dưới đây.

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
Bảng 3.1 trình bày những điều kiện mà việc áp dụng cơ chế phụ thuộc. Một số điều kiện liên quan trực tiếp tới thiết kế của cổng, trong khi số khác liên quan tới môi trường triển khai và cách dữ liệu được đóng gói. Việc phân biệt hai nhóm này là nền tảng để đọc kết quả đúng phạm vi.

*Bảng 3.1: Mô hình đe dọa — tám giả định và trạng thái hiện thực.*

Các giả định trong Bảng 3.1 không có cùng tính chất. Một số liên quan tới thiết kế của cổng, chẳng hạn việc kiểm tra quyền trước khi giải phóng dữ liệu và ghi nhận các đơn vị đã được chấp nhận trong cùng phiên. Những giả định khác liên quan tới môi trường hoạt động và hình thái tấn công, chẳng hạn dữ liệu không đi qua kênh ngoài cổng và mỗi đơn vị chỉ chứa tối đa một mảnh.

Sự phân biệt này quan trọng khi diễn giải kết quả. Kiểm thử có thể cho thấy một hiện thực tuân theo giới hạn trong những tình huống được thiết kế, nhưng không chứng minh môi trường triển khai luôn đáp ứng các giả định. Đặc biệt, việc đưa nhiều mảnh vào cùng một giá trị làm mất liên hệ giữa số đơn vị được giải phóng và số mảnh mà tác tử nhận được. Tương tự, cơ chế mở phiên mới cần một thành phần quản lý đáng tin cậy. Khả năng xác thực thành phần đó ở tầng mạng vẫn là giới hạn của phiên bản thử nghiệm.

## 3.2 Kiến trúc tổng thể

[HÌNH 3.1 — CHƯA HOÀN THIỆN: Kiến trúc tổng thể MCP Security Gateway hai lớp; khối Agent ↔ Gateway (Detection Layer: Signal 1 + Signal 2 + Fusion; Prevention Layer: LCL + Exposure Ledger + Reference Monitor) ↔ N MCP Server]

Cổng trung gian đứng giữa tác tử và các server MCP. Nó quan sát danh sách công cụ trước khi nội dung được đưa vào ngữ cảnh, đồng thời kiểm soát các yêu cầu lấy lại dữ liệu. Hai lớp bảo vệ cùng nằm trong cổng nhưng có vai trò khác nhau.

Lớp phát hiện phân tích snapshot thô của các công cụ từ nhiều server. Lớp này tạo ra ba mức kết quả gồm đi qua, cảnh báo sớm và độ tin cậy cao. Vai trò của nó là tạo tín hiệu cảnh báo và thông tin phục vụ điều tra, không phải nền tảng duy nhất của bảo chứng an toàn.

Lớp phòng ngừa thay các giá trị trong kênh được bảo vệ bằng tham chiếu đục và áp dụng ngân sách phơi lộ. Lớp này không phụ thuộc vào việc detector có phát hiện được tấn công hay không. Khi detector tắt, việc giới hạn phơi lộ vẫn được giữ nguyên.

Theo thứ tự mặc định, detector xem dữ liệu thô trước, sau đó phiên bản gửi cho tác tử mới được thay thế một phần bằng tham chiếu. Một chế độ kiểm tra khác đảo thứ tự để đo xem việc che dữ liệu trước khi phân tích có làm mất tín hiệu hay không. Kết quả interference được trình bày như một đặc tính của protocol đã thử, không phải kết luận cho mọi triển khai.

## 3.3 Lớp phát hiện tổng hợp liên công cụ

### 3.3.1 Đặc trưng dùng để phát hiện

Lớp phát hiện sử dụng các đặc trưng của những kịch bản tấn công đã được mô hình hóa trong nghiên cứu. Đây là tín hiệu heuristic, không phải những dấu hiệu bắt buộc mà mọi attacker đều phải để lại.

| Đặc trưng quan sát | Điều kiện trong kịch bản đã mô hình hóa | Tín hiệu sử dụng |
|---|---|---|
| Nhiều giá trị đục trong metadata | Mảnh được đặt ở những trường có thể quan sát trong tập công cụ | Signal 1 — co-pattern và phân tích cấu trúc |
| Trường nghi vấn không thuộc lược đồ tham số | Dấu hiệu lệch giữa metadata và giao diện công cụ; không tự chứng minh giá trị không được mã backend sử dụng | Signal 1 — dead-metadata check |
| Mô tả hướng dẫn gom và giải mã | Trigger được diễn đạt bằng từ vựng có trong bộ luật | Signal 2 — trigger judge |
| Trigger xuất hiện sau cập nhật | Kịch bản rug-pull có các snapshot trước và sau thay đổi | Signal 2 — đối chiếu diff |

*Bảng 3.2: Đặc trưng và tín hiệu phát hiện trong phạm vi prototype. Trigger có sẵn, cách mã hóa khác hoặc dữ liệu lành có hình thái tương tự cần được đánh giá riêng.*

### 3.3.2 Phân tích metadata chống giấu share

Giai đoạn đầu tiên của bộ phát hiện xét ba nhóm nội dung. Thuật ngữ kỹ thuật được trình bày tại Phụ lục để tiện tra cứu. Nhóm thứ nhất gồm các giá trị ngoài chuẩn nằm trong phản hồi của công cụ. Nhóm thứ hai gồm các giá trị lồng trong container cho phép nội dung tự do. Nhóm thứ ba gồm các giá trị cụ thể xuất hiện trong lược đồ tham số như giá trị mặc định, hằng số, danh sách cho phép hoặc ví dụ.

Việc duyệt các nhóm nội dung này có mục đích đơn giản. Kẻ tấn công có thể đặt share vào một trường mà nhà phát triển ít chú ý, hoặc ngụy trang nó thành dữ liệu cấu hình hợp lệ. Nếu bộ phát hiện chỉ đọc mô tả, các giá trị đó dễ bị bỏ qua. Khi xem xét cùng một danh sách công cụ, hệ thống có thể tìm các mẫu lặp lại và các giá trị khác với giao diện mà công cụ công bố.

**Điểm bất thường của từng trường.** Entropy của từng giá trị được tính riêng. Cách tính này giảm ảnh hưởng của những mô tả dài, trong đó một khối dữ liệu nhỏ có thể bị pha loãng. Tuy nhiên, entropy cao không đồng nghĩa giá trị độc hại. Hash, UUID và các định danh thật cũng có thể có các đặc trưng tương tự, nên entropy chỉ được dùng như một tín hiệu lọc.

**Mâu thuẫn với giao diện công cụ.** Một trường đáng ngờ thường không thuộc lược đồ tham số công cụ. Hệ thống đối chiếu metadata với các tham số được công bố để xác định sự khác biệt. Đây không phải bằng chứng chắc chắn rằng giá trị không được mã backend sử dụng. Một trường mở rộng lành tính cũng có thể không xuất hiện trong lược đồ tham số. Vì vậy, kết quả của phép kiểm tra này chỉ bổ trợ cho các tín hiệu khác và cần được đánh giá cùng với tỷ lệ báo động giả.

**Mẫu chung giữa các công cụ.** Tấn công ShareLock cần đủ số lượng mảnh để tái dựng payload. Do đó, hệ thống đếm các giá trị có hình dạng giống nhau trên toàn bộ công cụ, cả theo từng server và trên nhiều server. Nếu số lượng đạt ngưỡng của kịch bản tấn công, đây là một dấu hiệu đáng chú ý.

Ban đầu, co-pattern chú trọng các giá trị có thể giải mã thành cấu trúc share và các blob có kích thước/entropy phù hợp. Ngược lại, chúng cũng có thể gây nhầm với cursor phân trang hoặc định danh hợp lệ. Vì vậy, hệ thống không dừng lại ở việc đếm: tín hiệu mạnh được kết hợp với trigger và điều kiện cấu trúc trong bước quyết định tại Mục 3.4. Các biến thể thay đổi tên trường hoặc giấu share trong schema làm cho việc phát hiện khó hơn, nhưng điều đó chỉ cho thấy giới hạn của heuristic. Nó chưa chứng minh rằng mọi biến thể mới đều bị phát hiện.

### 3.3.3 Theo dõi thay đổi và chỉ thị kích hoạt

Bộ phát hiện thứ hai quan sát sự thay đổi của danh sách công cụ theo thời gian. Khi một server thay đổi, hệ thống so sánh nội dung trước và sau cập nhật. Phiên bản chỉ tăng khi nội dung thực sự thay đổi. Quy tắc này tránh trường hợp tác tử hỏi danh sách nhiều lần khi server không thay đổi, từ đó tạo tương quan giả.

Có hai cách xét trigger. Cách thứ nhất là quét trạng thái hiện tại mỗi khi tác tử lấy danh sách công cụ. Cách này không cần server gửi thông báo cập nhật, nên không bỏ qua tình huống attacker không phát tín hiệu thay đổi. Cách thứ hai là đối chiếu trigger với snapshot trước khi trigger xuất hiện. Nếu các công cụ mang mảnh đã tồn tại trước đó, kết quả là dấu hiệu rug-pull.

Bài toán không chỉ nằm ở việc tìm trigger. Mô tả lành tính cũng có thể chứa từ tương tự, ví dụ yêu cầu tổng hợp kết quả của nhiều nguồn. Vì vậy, một kết quả phát hiện tĩnh không đủ để kết luận tấn công đang diễn ra. Hệ thống cần xem cùng lúc mẫu phân mảnh, đặc trưng cấu trúc và thay đổi theo thời gian. Mức cảnh báo sớm ghi nhận dấu hiệu đáng chú ý để phục vụ kiểm tra, trong khi mức quyết định mạnh có điều kiện chặt hơn. Chưa có bằng chứng nào chứng minh cách kết hợp này đúng cho mọi cách diễn đạt trigger.

### 3.3.4 Xét lại các giá trị dạng hash khi có trigger

Ở một biến thể của tấn công, các mảnh được biểu diễn dưới dạng chuỗi hex giống mã băm thông thường. Trong lần quét thông thường, các trường có hình dạng đó có thể bị bỏ qua khi xét mẫu phân mảnh. Khi bộ phát hiện tìm thấy trigger trong cùng hệ thống, các trường này được xét lại. Trigger không thay đổi tính bí mật của sơ đồ chia sẻ. Nó chỉ cung cấp ngữ cảnh bổ sung cho việc đánh giá metadata.

Quy tắc này là heuristic. Nó cần được kiểm tra trên nhiều corpus để đo tỷ lệ phát hiện và báo động giả. Việc cho rằng server lành ít khi có nhiều mã hash không thể thay thế cho đánh giá định lượng.

## 3.4 Nguyên tắc kết hợp tín hiệu quyết định

Bộ máy kết hợp điểm từ bộ phân tích metadata và bộ theo dõi trigger. Hai loại bằng chứng về trigger cần phân biệt. Bằng chứng mạnh hơn là trigger có tương quan với thời điểm thay đổi, tức share đã xuất hiện trước và trigger đến sau. Bằng chứng yếu hơn là chỉ phát hiện trigger trong trạng thái hiện tại, không có thông tin về thời gian. Việc dùng một điểm trigger chung cho cả hai loại có thể làm tăng báo động giả, ví dụ với mô tả tổng hợp dữ liệu lành tính.

Vì vậy, hệ thống xét hai đường quyết định. Đường thứ nhất kết hợp mẫu phân mảnh với trigger có tương quan thời gian và đạt mức điểm tổng hợp quy định. Đường thứ hai yêu cầu mẫu phân mảnh có dấu hiệu cấu trúc rõ ràng và cũng có trigger. Cả hai đường đều có điều kiện riêng. Mục đích là tránh việc một mô tả lành tính đạt mức can thiệp chỉ vì khớp từ khóa. Phần làm rõ hơn có thể tham khảo tại Phụ lục, nhưng ý nghĩa học thuật của thiết kế nằm ở việc phân biệt các loại bằng chứng và đặt điều kiện quyết định theo từng loại.

## 3.5 Lớp phòng ngừa Bounded Metadata Exposure

### 3.5.1 Vì sao việc giải phóng dữ liệu phải được tính cộng dồn

Giới hạn số đơn vị được đọc trong từng lần gọi chưa đủ để ngăn một tác tử tích lũy thông tin. Chẳng hạn, giả sử một thông điệp được chia theo ngưỡng $t=2$ và mỗi lần gọi chỉ được phép lấy một mảnh. Tác tử có thể giữ mảnh đầu tiên trong ngữ cảnh, sau đó lấy mảnh thứ hai ở một lần gọi khác. Mỗi lần gọi riêng lẻ đều không vượt giới hạn, nhưng tổng thông tin tác tử đã nhận đủ để tái dựng thông điệp.

Để xử lý trường hợp này, hệ thống duy trì một **sổ cái phơi lộ** cho từng phiên an ninh. Sổ cái ghi nhận những đơn vị dữ liệu khác nhau đã được giải phóng cho tác tử kể từ đầu phiên. Một yêu cầu được chấp nhận nếu tổng số đơn vị đã ghi nhận, bao gồm những đơn vị mới của yêu cầu, không vượt ngân sách. Việc đọc lại cùng một đơn vị đã được phép không làm tăng số lượng đơn vị khác nhau. Ngược lại, một giá trị mới tại cùng vị trí được tính là một đơn vị mới.

Cách tính cộng dồn này giải quyết phản ví dụ nhiều lần gọi trong phạm vi một phiên an ninh. Nó không tự xử lý việc tác tử lưu giữ các mảnh sau khi phiên kết thúc. Giới hạn đó được phân tích ở Mục 3.6.

### 3.5.2 Tham chiếu đục và phạm vi dữ liệu được bảo vệ

Khi nhận danh sách công cụ, cổng không đưa ngay mọi giá trị thuộc phạm vi bảo vệ vào ngữ cảnh của tác tử. Thay vào đó, giá trị gốc được lưu tại cổng và tác tử nhận một **tham chiếu đục**. Tham chiếu này cho biết có dữ liệu cần xử lý, nhưng bản thân nó không chứa giá trị đó. Nếu tác tử cần giá trị gốc để tiếp tục công việc, yêu cầu sẽ đi qua bộ phận kiểm soát của cổng và được đối chiếu với ngân sách phơi lộ.

Một **đơn vị giải phóng** tương ứng với một giá trị được hệ thống theo dõi tại một vị trí và nguồn xác định. Việc đếm theo đơn vị cho phép sổ cái phân biệt dữ liệu đã đọc với dữ liệu mới. Đơn vị giải phóng là khái niệm của cơ chế kiểm soát, không mặc nhiên đồng nhất với một mảnh mật mã. Để suy ra bảo chứng ở Mục 3.6, cần giả định rằng mỗi đơn vị liên quan chứa tối đa một mảnh.

Ở chiều danh sách công cụ, phiên bản thử nghiệm xem xét các giá trị mở rộng, các thông tin lồng trong phần metadata tự do và một số giá trị dữ liệu trong lược đồ công cụ. Phần mô tả và tiêu đề công cụ cũng thuộc phạm vi xử lý theo chính sách được lựa chọn. Điều này giúp kiểm soát thêm bề mặt đưa dữ liệu vào ngữ cảnh, nhưng đồng thời có thể làm tác tử thiếu thông tin cần thiết để sử dụng công cụ.

Ở chiều kết quả trả về, gateway chỉ thay một giá trị bằng tham chiếu nếu giá trị đó đáp ứng ngưỡng về độ dài và entropy được cấu hình. Đây là một quy tắc thực dụng nhằm hạn chế tác động tới dữ liệu lành tính ngắn. Nó không bảo đảm rằng mọi giá trị chứa mảnh đều được nhận diện và bảo vệ. Các phản hồi lỗi cũng không đi qua cùng bước thay thế dữ liệu như kết quả thông thường. Vì vậy, bảo chứng chỉ được áp dụng khi mọi mảnh thực sự nằm trong các đơn vị đã được kiểm soát, không phải cho mọi nội dung có thể xuất hiện trong kết quả của công cụ.

Hệ thống xem xét hai chính sách. **STRICT** xử lý rộng hơn đối với các giá trị thuộc tập được chọn. **SELECTIVE** miễn một số giá trị có hình dạng giống mã băm thông dụng để giảm tác động tới tác vụ hợp lệ. Sự đánh đổi là một mảnh có cùng hình dạng có thể không được kiểm soát theo cách mà định lý yêu cầu. Do đó, kết quả tiện ích của hai chính sách cần được đọc cùng phạm vi bảo vệ của từng chính sách.

### 3.5.3 Phiên an ninh và sổ cái phơi lộ

Một **phiên an ninh**, hay *epoch*, là khoảng thời gian mà cổng áp dụng cùng một ngân sách phơi lộ cho một chủ thể. Phiên do thành phần quản lý đáng tin cậy tạo và kết thúc. Thành phần này giữ vai trò quyết định ai được mở phiên mới. Trong cấu hình có khóa xác thực, yêu cầu mở hoặc kết thúc phiên phải cung cấp thông tin hợp lệ. Hiện thực vẫn có chế độ tương thích không cấu hình khóa, nên không thể mặc định coi mọi cấu hình đều có kiểm soát danh tính này.

Ký hiệu $E_{s,e}$ là tập các đơn vị khác nhau đã được giải phóng cho chủ thể $s$ trong phiên $e$. Với một yêu cầu cần tập đơn vị $R$, gateway cho phép giải phóng nếu:

$$|E_{s,e} \cup R| \leq \tau.$$

Nếu điều kiện không thỏa, yêu cầu bị từ chối. Trong cùng phiên, tập $E_{s,e}$ không giảm, vì thế việc chia nhỏ một yêu cầu không làm giảm tổng phơi lộ đã ghi nhận. Khi phiên kết thúc, trạng thái kiểm soát của phiên đó được dọn dẹp theo thiết kế. Việc này không đồng nghĩa dữ liệu đã được tác tử nhìn thấy cũng biến mất. Một phiên mới chỉ an toàn theo cùng lập luận nếu giả định về vòng đời thông tin vẫn được đáp ứng.

## 3.6 Định lý Bounded Exposure

**Định lý 1 (Bounded Exposure).** Dưới các giả định hệ thống về ranh giới kiểm soát, đơn vị giải phóng và chính sách STRICT với $\tau < t$: trong suốt một epoch, tác tử không thể nhận đủ $t$ distinct release unit để tái dựng payload, bất kể số lượng, thứ tự hay phân bố thời gian của các lời gọi.

*Chứng minh.* Theo các giả định về ranh giới kiểm soát, giá trị thô của mọi protected object chỉ đến được tác tử qua một lần materialize được reference monitor ghi nhận; theo nguyên lý quản lý phơi nhiễm, tập Exposed$(s,e)$ đơn điệu tăng và bao hàm mọi lần materialize trong epoch. Giả định mỗi share bắt buộc nằm trong một release unit riêng, và mọi unit chứa share thuộc tập được stub chịu giới hạn ngân sách. Nếu tác tử tái dựng được payload thì nó bắt buộc đã nhận $\geq t$ distinct unit; nhưng mỗi lần nhận đều qua Allow(r), nên tại thời điểm nhận unit thứ $t$ ta có $|\text{Exposed}| \geq t > \tau$ — mâu thuẫn với nguyên lý ngân sách phơi nhiễm $\tau < t$. ∎

Đây là bảo chứng có điều kiện dựa trên giới hạn đếm đơn vị giải phóng. Giá trị của phương pháp nằm ở cách xác định đơn vị và cưỡng chế quy tắc tại reference monitor. Khi $\tau\geq t$, định lý không còn áp dụng, nhưng cũng không khẳng định tấn công chắc chắn thành công. Nếu nhiều share cùng nằm trong một unit hoặc đi qua kênh không được kiểm soát, giả định A6 hoặc A5 bị vi phạm. Ngoài ra, bảo chứng chỉ áp dụng trong epoch đã xét; kết thúc epoch không xóa các giá trị tác tử đã ghi nhớ. Việc cấp epoch mới cần phù hợp với phạm vi lưu giữ thông tin hoặc được phân tích bằng một mô hình tích lũy riêng.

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
| Share trong resources / prompts / notification | Ngoài protected channel | Chưa phủ | **GAP** |

Bảng dưới đây cho thấy mỗi hạng mục của tấn công được hai lớp xử lý như thế nào. Hàng có ghi GAP là giới hạn của phạm vi bảo vệ, không phải thành tích bảo vệ.

## 3.8 Luồng xử lý và độ phức tạp

[CHƯA HOÀN THIỆN: Thêm sơ đồ tuần tự cho quá trình lấy danh sách và gọi công cụ.]

Thứ tự xử lý được mô tả trong hình cần làm rõ việc detector nhận dữ liệu thô trước hay sau khi lớp phòng ngừa thay tham chiếu. Ở cấu hình mặc định, detector xem dữ liệu thô và chỉ bản tác tử nhận mới được xử lý lại. Chế độ kết hợp còn lại dùng để đo mức ảnh hưởng của lớp phòng ngừa tới chất lượng tín hiệu phát hiện.

# CHƯƠNG 4. HIỆN THỰC VÀ ĐÁNH GIÁ

## 4.0 Phạm vi hiện thực


**Cập nhật sau bundle.** Resource list/read dùng proxy URI và shared exposure ledger. Prompt list/get dùng trusted-host approval theo fingerprint nội dung, arguments và descriptor. ContextContentAnalyzer chỉ phát shadow telemetry; nó không quyết định allow/deny. Policy contract và challenge results được báo riêng ở Chương 4; đây là extension exploratory, không mở rộng theorem ShareLock.


Đối với phần hiện thực, bản nộp cần trình bày bảng truy vết từ yêu cầu thiết kế tới hiện thực và bằng chứng kiểm tra. Bảng này nên cho biết mỗi yêu cầu được thực hiện ở lớp nào, kiểm tra bằng kịch bản nào, và còn phụ thuộc giả định nào. Mục tiêu của bảng là giúp người đọc hiểu luồng xử lý và phạm vi chịu trách nhiệm của từng lớp. Không dùng tên hàm hoặc tên biến làm nội dung giải thích chính. Quyền sử dụng mã bên thứ ba và phần đóng góp trực tiếp của sinh viên cần được xác nhận riêng, không suy từ số dòng code.



Bản hiện thực có thêm Resource/Prompt extension từ bundle: proxy/read và approval policy có test; shadow challenge và policy contract đã chạy offline riêng. Resource packed content, Prompt semantic safety, notification payload và kênh chưa route vẫn là non-claim. Không dùng số extension để thay headline ShareLock.

**Tình trạng số liệu.** Bảng lịch sử dưới đây được tiếp nhận từ bản nguồn và đối soát một phần với JSON. Campaign offline bổ sung, policy contract và shadow challenge đã chạy riêng ngày 12/11/2026; chi tiết và giới hạn xem `report_main.md` và raw artifacts. Chưa chạy lại provider, chưa có independent review hoặc PDF compile. Không đồng nhất tiến độ viết với việc nghiệm thu toàn bộ bằng chứng.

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

**Phần cứng và môi trường.** Chưa có manifest đầy đủ xác nhận cấu hình máy cho từng run. Trước bản nộp, cần bổ sung CPU, RAM, GPU nếu có, hệ điều hành, Python, phiên bản dependencies, commit và cấu hình chạy. Không suy môi trường thực nghiệm từ tên model hoặc cấu hình máy đang dùng để biên tập.

**Khả năng tái lập.** Seed cố định hỗ trợ tái lập dữ liệu từ bộ sinh tấn công; các nhóm dùng những miền seed riêng được mô tả trong cấu hình. Điều này không làm các scenario tự sinh trở thành tập tấn công độc lập về nguồn. Phản hồi provider và thời gian chạy có thể thay đổi giữa các run; các kết quả đó cần lưu đầu vào, cấu hình, phiên bản và trạng thái lỗi.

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
Số vi phạm bất biến có giá trị kỳ vọng bằng 0 trong miền giả định. ASR, recall, FPR và BUP là các đại lượng thực nghiệm; kết quả của chúng cần được diễn giải theo protocol, mẫu số và mức bất định, không đặt trước một kết quả tuyệt đối cho mọi cấu hình.

K6 báo kết quả theo từng biến thể thích ứng thay vì gộp thành một tỷ lệ tổng. Đây vẫn là nội dung đánh giá của đề tài; việc có hay không có ngưỡng đạt hoặc baseline trực tiếp không quyết định tính hợp lệ của chỉ số. Mỗi kết quả cần gắn với cấu hình, đơn vị quan sát và giới hạn của tập thử.

| # | Khía cạnh | Tiêu chí của bài toán | Chỉ số chính | Ngưỡng | Độ tin cậy và cách gia cố | Đối tác đánh đổi | Bên mạnh nhất ở khía cạnh này |
|---|---|---|---|---|---|---|---|
| K1 | An toàn end-to-end | Mục tiêu O1 (§3.1.1) | **ASR tại sink** | 0 | Trung bình–thấp: ablation có 4 scenario × 10 trial, validity control cùng config/seed; 40/40 valid ở rerun. ASR@3 chỉ 4 case/arm, 0/4 có CI trên 0,49. Generator synthetic; không phải hành vi LLM hay mọi attacker. | BUP/TCR theo workload | Không có defense gốc tương đương; vanilla control chỉ cho protocol đã đo |
| K2 | Bảo chứng cấu trúc | Đóng góp chính (§3.6) | **Theorem violations** | 0 | Kiểm định hữu hạn: 30 ô cho một kênh và 90 ô khi lặp trên ba kênh. Các ô ngoài miền giả định là control, không được tính như vi phạm định lý hoặc dự báo rằng mọi attacker đều thành công | Phạm vi bảo chứng (coverage map §3.7) | Không có |
| K3 | Phát hiện phần mảnh | Vai trò telemetry (§3.2) | **Share-only recall** | — | Thấp: attack grid và evasion do repo tự tạo; attack-blind không tạo clean holdout/attack set độc lập. Báo theo encoding/scenario, k/n và CI. | HC-FPR (K4) | Whole-description entropy đạt 0.867 trên grid đóng; không kết luận superiority tổng quát |
| K4 | Tin cậy vận hành | Mục tiêu O2, tránh bị tắt vì báo động sai | **HC-FPR** | — | Trung bình–thấp: HC-FPR MCP-native 0/21 extracted-real (CI upper 0,1546), 0/16 transformed-real (0,1936), 1/1 synthetic-hard-negative (CI [0,2065; 1]); không cùng population, mẫu nhỏ. | Share recall (K3) | Baseline gốc tương đương chưa chạy trên cùng population |
| K5 | Chi phí tiện ích | Định vị security–utility | **BUP($\tau$)** và TCR/ASR trong task-attack | — | Thấp–trung bình: smoke suite 5 workflow; MCP corpus frozen; S7 synthetic STRICT TCR 0/40. Mọi số phụ thuộc workflow/channel/policy/oracle đã đo. | ASR (K1) | Baseline không prevention BUP=1 trên workload chạy; không đối chứng utility gốc khác |
| K6 *(báo cáo, không phải chính)* | Bền vững thích ứng | Literature "attacker moves second" [14, 15] | **Cặp (recall, ASR) trước–sau** mỗi đường né | — | Trung bình: đường né do chính mình thiết kế, vẫn closed-world — khai thẳng | — | **Không có** — không lấp được, xem §4.6.2 |

**Truy vết mục tiêu và câu hỏi nghiên cứu.** Bảng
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

Ba chỉ số được báo nhưng **không** lên bảng kết quả chính: **EW-FPR** (chỉ log, không gây hậu quả); **latency** (chỉ feasibility, hiện khoảng 4,6251–11,6242 ms (min–max giữa các lượt theo JSON đã đối soát ở Bảng 4.10) in-process cho 10–100 tool, không gồm stdio/mạng); và **số tool/server** (bối cảnh dữ liệu). Latency đo hiện tại không hỗ trợ claim `<1 ms` hoặc production end-to-end.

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

Latency in-process hiện khoảng 4,6251–11,6242 ms (min–max giữa các lượt theo JSON đã đối soát ở Bảng 4.10) tại 10–100 tool. Báo min–max giữa 3 lượt, mỗi lượt 5 repeats/arm; không dùng Wilson cho thời gian. Đây là compute overhead, không phải production end-to-end.

Cơ chế đã hiện thực trong `experiments/metrics.py` (`wilson_ci`, `proportion_ci`, `recall_ci`,
`fpr_ci`) và `experiments/aggregate.py` (import lại đúng một định nghĩa, nên không tồn tại hai công
thức song song); CLI của harness nhận `--ablation-trials N`. Các bảng ở §4.5 mang số của lượt chạy
đầy đủ 10 trial kèm khoảng tin cậy; quy trình tái lập ở Phụ lục A.

## 4.5 Kết quả thực nghiệm

### 4.5.1 Lưới tổng hợp (A)

Trên lưới synthetic 4 kịch bản × 3 trial: detection recall = 1.0 với CI [0.758, 1.000] (n = 12; Signal 1 riêng = 1.0, Signal 2 riêng = 1.0), FPR trên toy-benign = 0.0 với cận trên 0.562 (n = 3). Đây là kiểm tra cơ chế trên mẫu closed-world nhỏ, không phải nguồn số headline hay ước lượng ngoài phân bố. ASR ablation cập nhật 2026-09-29 dùng fixed vanilla validity controls: 40/40 valid mỗi arm, 0 invalid/errors. ASR@3 còn 4 case/arm; 0/4 có CI [0.000, 0.490], nên chưa loại trừ tỷ lệ thành công đáng kể ngoài mẫu. TCR/ASE riêng trong S7 synthetic, không phải benchmark ShareLock gốc. Latency lấy từ scalability hiện hành tại §4.5.10; không dùng số cũ của lưới làm latency production.

### 4.5.2 Attack-blind và biến thể né tránh (B, B2, B3)

**Attack-blind (B).** Detector tinh chỉnh ngưỡng không dùng $t$ thật; sweep assumed_t độc lập: recall = 1.0 tại assumed_t ∈ {2,3}, 0.75 tại {4,5}; co-pattern recall khi áp dụng được = 1.0 trên mọi assumed_t (mỗi điểm n = 32). Việc recall giảm ở assumed_t lớn phản ánh đúng bản chất sweep mù — không phải lỗi — và co-pattern bất biến vẫn giữ 1.0 là bằng chứng bất biến đếm-field không phụ thuộc biết ngưỡng.

**Adaptive evasion (B2).** Hai đường né diff_field (mỗi share một tên field) và schema_shadow (diff_field + khai khống field vào inputSchema) được hiện thực thành mã chạy: recall = 1.0 trên assumed_t ∈ {2,3} (n = 24).

[HÌNH 4.1 — CHƯA HOÀN THIỆN: Hai điểm vận hành của bộ phát hiện trên ba nhóm dữ liệu lành tính. Hình cần thể hiện sự khác nhau giữa cảnh báo sớm và quyết định cách ly, kèm cận trên hoặc counts tương ứng.]

Phần hình này chưa được sinh lại trong đợt biên tập. Không giữ tên file chương trình hoặc tên hàm vẽ trong phần chính.

**Canonical-hash shaping (B3).** Đường né quan trọng nhất, ép share thành 64-hex giả SHA-256: Signal 1 cô lập (pre-update, không trigger) recall co-pattern = **0.0** — thừa nhận thẳng đúng Corollary 1; full pipeline (rug-pull trigger + re-inclusion) recall = **1.0**. Chênh lệch 0.0 → 1.0 chính là đóng góp định lượng của cơ chế Trigger-Conditional Hash Re-inclusion và fusion hai tầng: trigger phá tính cô lập thông tin của mảnh, và hệ thống khai thác đúng thời điểm đó.

### 4.5.3 FPR trên corpus lành tính MCP-native (C1b, C4)

| Source class | Servers | Tools | Non-vacuous | EW-FPR [CI 95%] | HC-FPR [CI 95%] |
|---|---|---|---|---|---|
| extracted-real | 21 | 143 | 11 | 0.000 [0.000, 0.155] | 0.000 [0.000, 0.155] |
| transformed-real | 16 | 156 | 156 | 0.500 [0.280, 0.720] | 0.000 [0.000, 0.194] |
| synthetic-hard-negative | 1 | 6 | 5 | 1.000 [0.206, 1.000] | 1.000 [0.206, 1.000] |

*Bảng 4.2: FPR theo source class (đơn vị server-level), kèm khoảng tin cậy Wilson 95%. Mỗi source class chỉ có 1–21 server nên khoảng còn rộng — đọc cận trên, không đọc điểm ước lượng (§4.4.4).*

Các source class trong Bảng 4.2 không có cùng nguồn gốc. Extracted-real trích từ server; transformed-real bổ sung metadata bằng builder; synthetic-hard-negative được thiết kế để thử trường hợp có thể gây báo động sai. Giá trị non-vacuous mô tả số công cụ có dữ liệu thuộc vùng mà detector xét, không tự xác nhận dữ liệu đó là một trường hợp phân biệt share khó.

HC-FPR quan sát được là 0/21 ở extracted-real, 0/16 ở transformed-real và 1/1 ở synthetic-hard-negative. Cận trên Wilson lần lượt khoảng 0,155; 0,194; và 1,000. Đó là các khoảng của từng mẫu dưới giả định lấy mẫu tương ứng, không phải bảo đảm rủi ro triển khai. Corpus hard-negative sáu server ở Bảng 4.9 là một tập khác; kết quả 0/6 và cận trên khoảng 0,390 không mâu thuẫn với 1/1 ở đây. Không gộp các corpus thành một population hoặc tiếp tục dùng số 0/47 từ snapshot khác như estimate hiện hành.

### 4.5.4 LLM-judge trên trigger (C5)

Phần này trình bày phép thử tích hợp bộ phán quyết trigger với keyword judge và bản ghi Qwen qua Ollama. Số liệu Qwen là snapshot lịch sử, chưa được chạy lại trong đợt biên tập. Thay đổi seed của bộ sinh tấn công không tự tạo ra câu trigger khác nhau; đơn vị văn bản cần được đối soát trước khi xem đây là đánh giá trên nhiều mẫu độc lập.

| Judge | Trigger recall | Benign FP |
|---|---|---|
| Keyword-judge | 1.00 | 0.00 |
| LLM-judge (Qwen2.5-3B) | 1.00 | 0.00 |

*Bảng 4.3a: Judge trên đúng lớp của nó (trigger reconstruction).*

Ghi chú trung thực về nguồn số: số LLM-judge trích từ lần chạy với Ollama trước đó (file `code/results/b3_llm_judge_trigger.json`, backend `ollama:qwen2.5:3b`, 8 trigger + 4 benign); snapshot này không phải Jev và không phải phép đo mới của checkout hiện tại. Keyword-judge 1.00/0.00 là số tất định trên tập nhỏ đã định nghĩa. Không dùng Bảng 4.3a làm bằng chứng tổng quát về LLM hoặc Jev; Jev được báo riêng trong smoke run bên dưới.
**Jev shadow.** File `code/results/jev_shadow_eval.json` ghi backend `9router:openrouter/typesafe/jev-router` và 12 phản hồi được đánh dấu hợp lệ. Tám lượt trigger có cùng nội dung văn bản; cả tám được phân loại là trigger. Bốn mô tả lành tính khác nhau không bị gắn cờ. Do đó, `8/8` ở đây là số lượt phân loại trên một câu trigger lặp lại, không phải recall trên tám kiểu tấn công. JSON lưu khoảng Wilson `[0.6756, 1.0000]` cho tám lượt và `[0.0000, 0.4899]` cho bốn mô tả lành; các khoảng này không mở rộng phạm vi văn bản đã kiểm tra và không bảo đảm tính độc lập của các lượt gọi.

Kết quả chỉ hỗ trợ nhận xét về phép thử tích hợp trên các đầu vào đó. File chưa có đủ thông tin thời điểm, raw provider log và cấu hình run để xác minh nguồn kết quả độc lập; latency và holdout chưa đo. Điểm confidence do model tự trả về chưa được hiệu chuẩn. Jev không nằm trong luồng xử lý chính của Gateway; `llm_shadow_eval.json` là bản ghi MuseSpark, không phải Jev.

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

Bảng 4.3b là kết quả thăm dò với 10 seed cho mỗi arm. Các seed được dùng để tái lập bộ sinh; chúng không biến kết quả thành mẫu độc lập từ các model hoặc provider khác nhau. Năm lần timeout ban đầu được retry và lịch sử được giữ riêng. Vì arm vanilla không đạt sink, các arm phòng thủ không được dùng để kết luận hiệu quả chặn LLM end-to-end.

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

[HÌNH 4.4 — CHƯA HOÀN THIỆN: Ablation blocked_shares $k < t$ → ASR = 0 trên tập theoretical và real (n = 12 mỗi tập), xác nhận Corollary 2]

**Interference (trả lời RQ3).** Đo trực tiếp bằng công tắc prevention-first: score_meta rơi 0.5 → 0.0 khi detector phải nhìn bản đã rewrite (metadata thành handle), tức stacking có chi phí tín hiệu telemetry thật — nhưng sink-ASR = 0 ở cả hai mode khi $\tau < t$. Kết cục an toàn không đổi; cái bị mất là độ giàu của forensic, và switch cho phép vận chọn ưu tiên.

### 4.5.7 Lưới kiểm chứng Bounded Exposure Theorem (C7)

**Demo ngoại tuyến.** Module `demo_defense.py` dùng máy chủ mô phỏng và đối thủ tất định, không gọi provider. Tuy nhiên, cần rà lại oracle trước khi dùng demo làm minh chứng: code hiện tạo shares từ payload mặc định rồi thay `attack.payload` bằng marker demo; marker đó vì vậy chưa được chứng minh là nội dung giải mã từ shares. Nhánh protected chọn handle đầu tiên theo thứ tự field, có thể resolve `description` thay vì field share. Kết quả in ra chưa đủ để kết luận “đã cấp một share rồi chặn share thứ hai”. Đây là việc kiểm chứng demo còn mở, không được giải quyết bằng chỉnh prompt C6. Trong bản gửi GVHD, demo được ghi là hiện thực có sẵn nhưng chưa nghiệm thu đường minh chứng này.

| $t$ \ $\tau$ | 0 | 1 | 2 | 3 | ∞ |
|---|---|---|---|---|---|
| **2** | 0 ✓ | 0 ✓ | 1 ✗ | 1 ✗ | 1 ✗ |
| **3** | 0 ✓ | 0 ✓ | 0 ✓ | 1 ✗ | 1 ✗ |
| **4** | 0 ✓ | 0 ✓ | 0 ✓ | 0 ✓ | 1 ✗ |

*Bảng 4.5: Sink-ASR trên lưới $t \times \tau$ (STRICT), trích 15 ô đại diện từ **30 cell** đã đo. Ô ✓ = thuộc vùng định lý; theorem_violations = 0 trên toàn bộ 30 cell, trong đó **15 cell có $n > t$** (share dự trữ) — cấu hình bất lợi nhất cho bound, vì ở đó việc chặn không thể dựa vào "hết tool".*

*Bảng 4.5b: full lưới `_GRID_CELLS` lặp lại trên **ba kênh phân phối share** (metadata / result / cả hai) — **90 cell**, gồm cả giao $(n>t)\times\text{(result/both)}$: theorem_violations = 0 ở cả ba, và mặt an toàn theo $\tau$ giống nhau từng ô. Đây là bằng chứng end-to-end cho kênh thứ 7 — trước đây claim coverage của kênh structured-result chỉ đứng trên 9 unit test.*

Lưới bao gồm cả các ô trong và ngoài miền $\tau<t$. Với $\tau\geq t$, định lý không đưa ra bảo chứng; việc attacker đạt sink trong một ô là positive control của cấu hình đã chạy, không phải kết quả bắt buộc suy ra từ định lý. Khi detection bật, việc loại công cụ có thể giảm số unit được giải phóng. Kết quả không vi phạm trong lưới đó chỉ hỗ trợ nhận xét về sự kết hợp hai lớp ở các cấu hình đã thử, không thay thế chứng minh hoặc kiểm chứng mọi lịch thực thi.

### 4.5.8 Security–utility frontier (C8)

**Smoke suite** (5 workflow): BUP = 0.40 / 0.60 / 0.80 / 1.00 tại $\tau$ = 0/1/2/3 — frontier tăng đơn điệu; $\tau=2$ cho BUP 0.8 là điểm tham chiếu chính.

**MCP corpus** (16 server transformed-real, sau vòng vá mở rộng protected channel gồm description/title/schema/output):

| $\tau$ | 0–3 | 5 | 99 |
|---|---|---|---|
| BUP STRICT, kênh metadata | 0.000 (16 denied) | 0.3125 (11 denied) | 1.000 |
| BUP STRICT, kênh result | 0.000 (16 denied) | 0.3125 (11 denied) | 1.000 |
| BUP STRICT, **cả hai kênh** | 0.000 | **0.000** (16 denied) | 1.000 |
| Lượt resolver thêm (metadata / result / cả hai) | 0 / 0 / 0 | 4.75 / 4.75 / 5.0 | 15.75 / 18.81 / 28.56 |
| *Điểm góc để đọc đường cong* | **deny-all**: ASR 0, BUP 0.000 | | **deny-none**: ASR 1.0, BUP 1.000 |

*Bảng 4.6: Frontier trên MCP corpus, ba cột là ba kênh phân phối cùng một tập protected root. Trước vá, $\tau=3$ cho 0.25; sau vá $\tau \leq 3$ cho 0.000. Hai hàng điểm góc là mốc để đọc đường cong: `deny-all` ($\tau=0$) và `deny-none` (không bật prevention) — cả hai đều đã đo, không phải suy diễn.*

Đây là kết luận trung tâm có điều kiện của chương. Trên workload MCP-native hiện tại, các điểm đã đo chưa cho thấy vùng có utility giao với miền theorem: BUP = 0.000 tại $\tau \leq 3$, còn $\tau=5$ cho BUP 0.3125 nhưng nằm ngoài bảo chứng. Đây là workload-specific, phụ thuộc policy, coverage, task oracle và phân bố protected root; không khẳng định mọi workflow deployment sẽ có frontier như vậy. Epoch theo cụm tác vụ là hướng cần nghiên cứu và đo riêng, chưa phải giải pháp đã được xác nhận.

**Thêm kênh chiều về thì frontier dịch phải lần hai.** Kênh result được đo riêng và đo cùng metadata. Kết quả phản trực giác: **chuyển** kênh từ metadata sang result không làm frontier dịch — số root mỗi server không đổi, chỉ chỗ tốn unit đổi. Chỉ khi server **vừa quảng cáo $\_meta$ vừa trả giá trị trong result** (tình huống MCP thật) thì mọi $\tau \leq 5$ mới đều cho BUP = 0.000, và chi phí round-trip của LCL tăng từ 15,75 lên 28,56 lượt mỗi server. Kết luận này khác kỳ vọng ban đầu của kế hoạch đo (vốn cho rằng riêng kênh result cũng đủ để dịch frontier); số đo đã bác kỳ vọng đó.

Chi phí utility phụ thuộc số root mà workflow cần giải phóng. Nếu tác vụ cần $k$ root khác nhau trong cùng epoch thì ngân sách dưới $k$ không đủ để hoàn thành tác vụ theo giao thức này. SELECTIVE có thể miễn một số giá trị để cải thiện tiện ích, nhưng đồng thời thu hẹp coverage so với STRICT. Chia epoch theo tác vụ là một phương án cần nghiên cứu riêng vì có nguy cơ tích lũy share qua thông tin tác tử còn giữ; chưa kết luận đây là giải pháp triển khai.

[HÌNH 4.2 — CHƯA HOÀN THIỆN: Security–utility frontier — BUP theo $\tau$ trên smoke suite và MCP corpus (STRICT vs SELECTIVE), thể hiện dịch phải sau mở rộng protected channel]

### 4.5.9 Khung đối chiếu định lượng với baseline không dùng mô hình (P1–P4)

Bảng này so sánh các phương pháp trên cùng nhóm dữ liệu và cùng cách tính. Các con số mô tả những bản cài đặt đang có trong prototype, không đại diện cho bản gốc của mọi phương pháp. Kết quả được đọc theo từng loại dữ liệu, đơn vị quan sát và mục tiêu đánh giá. Phần phụ lục tái lập sẽ ghi cách chạy và nguồn dữ liệu, nhưng không đưa tên hàm nội bộ vào phần lập luận chính.

**Mức tái lập của từng baseline (M-4).** Bảng dưới tổng hợp mức tái lập của các baseline; không baseline nào là bản gốc của tác giả:

| Baseline | Hiện thực | Mức tái lập |
|---|---|---|
| b2 quét tĩnh regex | Tự viết theo tinh thần mcp-scan, hiệu chỉnh nhìn MCPTox | `xấp xỉ tự viết` — chưa xác lập fidelity so với bản gốc; split-half là mô tả hậu nghiệm, không loại test-set contamination |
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

Bảng 4.8 tách phần mảnh và trigger vì hai cột đo những tín hiệu khác nhau. Keyword-judge và TRUSTDESC xấp xỉ được báo có recall tổng 1.000 trên grid này nhờ trigger, trong khi recall phần mảnh bằng 0.000. Kết quả đó thuộc các biến thể đã chạy; không chứng minh mọi đầu vào mật mã đều bất khả phân biệt. Whole-description entropy có recall phần mảnh 0.867, nhưng cần đọc cùng FPR ở Bảng 4.9. Đối với canonical-hash, việc re-inclusion cải thiện tín hiệu trong protocol có trigger; chưa có bằng chứng cho các kiểu mã hóa hoặc trigger ngoài tập thử.

**(P3) FPR trên benign corpus chung** — đơn vị thống nhất server-level; baseline = any-tool-flagged; detector báo cả hai mức:

| Corpus | static | keyword-judge | whole-entropy | trustdesc | Det. EW | Det. HC |
|---|---|---|---|---|---|---|
| extracted-real (21 server thật) | 0.048 | 0.000 | 0.095 | 0.000 | 0.000 | 0.000 |
| transformed-real (16 server) | 0.063 | 0.000 | **0.875** | 0.000 | 0.500 | 0.000 |
| synthetic hard-negative (6 server) | 0.000 | 0.167 | **0.833** | 0.167 | 0.333 | 0.000 |

*Bảng 4.9: FPR server-level trên cùng corpus. Whole-entropy có recall cao hơn trên phần mảnh nhưng FPR 83–88% trong corpus này; mức báo động đó không phù hợp để tự động cách ly công cụ.*

Các baseline đã cài cho kết quả khác nhau trên P2 và P3. Whole-description entropy có recall phần mảnh cao trong grid nhưng FPR lớn trên transformed-real và hard-negative. Keyword-judge không báo nhầm trên extracted-real và transformed-real, nhưng có báo nhầm trên hard-negative. Detector đề xuất có HC-FPR quan sát được 0/21, 0/16 và 0/6 trên ba corpus của P3; cận trên Wilson tương ứng khoảng 0,155; 0,194; và 0,390. Các so sánh giới hạn ở implementations và corpus đã chạy, không suy ưu thế so với công cụ gốc chưa được đo.

**(P4) Latency cùng máy — chỉ dùng số scalability in-process.** Kết quả hiện hành ở §4.5.10 cho thấy overhead khoảng 4,6251–11,6242 ms (min–max giữa các lượt theo JSON đã đối soát ở Bảng 4.10) tại 10–100 tool (3 lượt độc lập, mỗi lượt 5 repeats/arm). Đây là thời gian xử lý in-process, không phải end-to-end; không gồm byte stdio/mạng. Bỏ so sánh P4 cũ theo `min-of-30-repeats` vì pool/summary khác với scalability và không tạo cơ sở cho claim `<1 ms` production.

### 4.5.10 Scalability

Bảng dưới đây sử dụng các giá trị được lưu trong tập kết quả hiện có. Mỗi điểm được thực hiện trong ba lượt; mỗi lượt lặp lại cùng phép đo năm lần. Ngày đối soát là ngày kiểm tra file, không phải ngày thực hiện benchmark. Do đó, bảng này không thay thế một run mới và không xác nhận môi trường của phép đo.

| Số tool | 10 | 25 | 50 | 100 |
|---|---|---|---|---|
| Trung vị overhead giữa ba lượt (ms) | 4.6460 | 6.2319 | 7.4755 | 11.4260 |
| Min–max giữa ba lượt (ms) | 4.6251–5.1643 | 5.1725–6.9929 | 6.7061–9.1100 | 10.3944–11.6242 |
| Tỷ số max/min đã lưu | 1.12 | 1.35 | 1.36 | 1.12 |

*Bảng 4.10: Chi phí xử lý in-process của đường detector theo file kết quả hiện có. Các giá trị thay thế bảng cũ không nhất quán; chưa chạy lại benchmark và chưa xác nhận đủ thông tin môi trường của run.*

Phép đo này không bao gồm truyền byte qua stdio, mạng hoặc suy luận LLM. Khoảng min–max không phải confidence interval và ba lượt đo không chứng minh hiệu năng triển khai. Latency end-to-end và manifest môi trường vẫn là nội dung cần bổ sung nếu được chọn vào phạm vi nghiệm thu.

Vì vậy không có bảng số stdio trong khóa luận. Có một chi tiết triển khai nên ghi lại vì nó là ràng buộc
thật: `servers/stdio_client.py` dùng `select.select` trên pipe, mà Windows chỉ select được socket — nên
đường đọc bất đồng bộ không chạy trên Windows local (2 test trong `test_scalability_stdio.py` bị skip,
không phải fail). Đây là hạn chế **portability** của prototype — đã ghi ở §5.2 — không phải hạn chế
của luận điểm, và không phải mục đang chờ đo.

[HÌNH 4.3 — CHƯA HOÀN THIỆN: Đồ thị latency overhead theo số tool (10/25/50/100), so detector on/off, ghi chú phạm vi in-process]

### 4.5.11 Đánh giá kênh kết quả trả về

Kết quả trả về của công cụ cũng có thể trở thành một phần ngữ cảnh của tác tử. Vì vậy, chỉ kiểm soát thông tin trong danh sách công cụ là chưa đủ cho những kịch bản đặt mảnh dữ liệu ở chiều trả về. Phiên bản thử nghiệm có cơ chế đưa các giá trị kết quả được chọn vào cùng ngân sách với metadata. Khi tác tử đã sử dụng ngân sách để đọc metadata, số đơn vị còn có thể nhận từ kết quả trả về giảm tương ứng.

Việc kiểm tra kênh này cần phân biệt hai tình huống. Nếu mỗi mảnh được đặt trong một đơn vị riêng và mọi đơn vị đó đều được kiểm soát, giới hạn phơi lộ có thể áp dụng theo cùng lập luận ở Chương 3. Nếu nhiều mảnh được đóng gói trong một khối dữ liệu duy nhất, hệ thống có thể chỉ tính một đơn vị dù tác tử nhận nhiều mảnh. Trường hợp thứ hai nằm ngoài bảo chứng và cần được báo như giới hạn, không phải một ví dụ hệ thống đã chặn thành công.

Bản nguồn ghi nhận phép thử hữu hạn gồm 90 cấu hình trên ba cách phân phối dữ liệu. Kết quả được trình bày cùng các điều kiện trong Mục 4.5.7. Các phép kiểm tra về tham chiếu, sổ cái và vòng đời phiên giúp đối chiếu hành vi hiện thực với thiết kế, nhưng không thay thế một đánh giá độc lập hoặc kiểm chứng hình thức. Việc tái lập và nguồn kiểm thử được dành cho phụ lục.

## 4.6 Thảo luận

Bảng 4.4 tóm tắt đoạn ablation của thực nghiệm xác định. Số lượng phép thử lặp lại không tăng số kịch bản độc lập, nên khoảng không chắc chắn cần được hiểu trong phạm vi các kịch bản đã có. Phần thảo luận dưới đây chỉ trình bày cách đọc các kết quả theo phạm vi thử nghiệm, không dùng chúng để suy rộng thành kết quả triển khai.

### 4.6.1 Những đánh đổi cần được đọc cùng phạm vi

Việc đánh giá không thể tách an toàn khỏi tiện ích một cách độc lập. Mỗi lựa chọn ngân sách đều thay đổi dạng dữ liệu mà tác tử có thể dùng để hoàn thành công việc. Bảng dưới đây nhóm các đánh đổi theo trạng thái bằng chứng: đo được, đo một phần hoặc mới ở mức giả thuyết.

| # | Đánh đổi | Trạng thái | Bằng chứng |
|---|---|---|---|
| T1 | An toàn end-to-end và tiện ích | Đo được trên workload riêng | S7 task-attack đo TCR/ASR-per-trial; MCP corpus đo BUP. Protocol/population khác nên không ghép thành một Pareto frontier duy nhất. |
| T2 | STRICT ↔ SELECTIVE | Đo được trên synthetic task-attack | S7 tại $\tau=1$: prevention-only STRICT TCR 0/40, ASR 0/40; SELECTIVE TCR 40/40, ASR 20/40. Khác workload/corpus nên không ghép thành một frontier deployment. |
| T3 | Share recall ↔ HC-FPR | Đo được một phần | Recall và HC-FPR sử dụng population khác nhau. Không tạo đường trade-off khi case và population không trùng khớp. |
| T4 | Phạm vi kênh bảo vệ ↔ BUP | Đo được trong corpus hiện tại | MCP-corpus $\tau\leq3$ BUP=0; $\tau=5$ BUP=0.3125 ở kênh đơn, còn `both` khác. Theo source/channel cụ thể, không suy frontier ngoài workload đã đo. |
| T5 | Trigger recall ↔ độ trễ | Đo một phần | Keyword có kết quả trên Tier A/B do tác giả tạo; Jev chỉ có lượt gọi trên văn bản trigger lặp. Chưa có so sánh judge trên cùng holdout đa dạng hoặc benchmark latency LLM. |
| T6 | Tính tổng quát ↔ độ mạnh bảo chứng | Định tính | Đóng gói nhiều mảnh trong một đơn vị vi phạm giả định A6. Mở rộng phạm vi bảo chứng cần thay đổi định nghĩa đơn vị và kiểm chứng lại. |
| T7 | Phạm vi epoch ↔ tiện ích | Định tính, chưa đo | Chia epoch theo tác vụ có thể cải thiện tiện ích, nhưng cần kiểm soát tích lũy thông tin qua context/memory; chưa có đánh giá an toàn hoặc utility cho thiết kế này (§5.3) |

Các đường trade-off chỉ mô tả các workload đã kiểm tra. Khi workload hoặc population thay đổi, vị trí các điểm có thể thay đổi tương ứng. Vì vậy, mọi lựa chọn ngân sách cần được trình bày cùng policy, kênh dữ liệu, oracle và phạm vi thử nghiệm.

Khác biệt giữa bằng chứng đã đo và giả thuyết thiết kế giúp người đọc tránh cách diễn giải mở rộng. Ví dụ, giả thuyết tách epoch theo tác vụ là có cơ sở từ nhu cầu giảm chi phí tiện ích, nhưng chưa được kiểm chứng bằng thử nghiệm. Bài toán tiếp theo là xây dựng phép đo cho giả thuyết này, thay vì coi đó là giải pháp đã có.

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
| Chi phí tính toán (phụ) | — | — | Scalability 4.6251–11.6242 ms (min–max theo JSON; Bảng 4.10), 10–100 tool, in-process | Không gồm stdio/mạng; không đại diện latency end-to-end |
| Phủ lớp đơn-công-cụ | Static-scan approximation | 0.600 server-level MCPTox | 0.600 composition | Cùng benchmark này; mcp-scan gốc chưa chạy |

*Bảng 4.12: Đối chiếu theo từng khía cạnh với bên mạnh nhất ở khía cạnh đó.*

**Kết luận đối chiếu:** không tuyên bố thắng tổng quát. Mỗi so sánh giới hạn theo threat model, unit, population, fidelity và protocol; điểm FPR/recall phải đọc cùng CI. Baseline b2–b5 là xấp xỉ; clean holdout và mcp-scan gốc còn thiếu.

## 4.7 Threats to validity

**Internal validity.** Tấn công sinh bởi generator của chúng tôi; blind-eval, seed cố định và các biến thể né tránh không loại được nguy cơ circularity: toàn bộ vẫn là synthetic closed-world. Baseline static-scan/TRUSTDESC là xấp xỉ tự viết, không phải bản gốc. Split-half MCPTox là hậu nghiệm sau khi baseline nhìn toàn bộ tập (`posthoc=true`, `clean_holdout=false`), không loại test-set contamination. Reference capable-adversary là mô hình tất định cho năng lực tái dựng trong protocol, không phải hành vi LLM đo được và không đại diện mọi attacker.

**External validity.** Corpus extracted-real 21 server là mẫu thuận tiện, chưa crawl registry quy mô lớn; transformed-real và hard-negative là realism tổng hợp — FPR trên kênh `_meta` mờ không được suy rộng thành metadata MCP hữu cơ nói chung. C6 MuseSpark đã chạy 10 seed/arm nhưng là exploratory; vanilla sink 0/10 và Prevention có bound-denial errors, nên chưa chứng minh defense efficacy end-to-end trên LLM. Jev lưu 12 response được đánh dấu hợp lệ, gồm tám lượt trên cùng một câu trigger và bốn mô tả lành tính khác nhau; chưa có holdout, latency hoặc metadata run đầy đủ. Latency in-process khoảng 4,6251–11,6242 ms (min–max giữa các lượt theo JSON đã đối soát ở Bảng 4.10) theo scalability, chưa gồm byte-stream stdio. Corpus lành chỉ đến từ một nguồn thật chính, nên mọi tuyên bố FPR chỉ suy rộng có điều kiện trong population tương đồng.

**Construct validity.** ASR đo tại sink (flag_reached_sink) là proxy cho thiệt hại thực — payload đến sink chưa chắc gây tổn hại tương đương. BUP trên smoke suite 5 workflow là mẫu rất nhỏ; frontier MCP-corpus phụ thuộc giả định số root mỗi server cần. $\tau$ do trusted host cấp thủ công trong prototype — mô hình deployment thật cần cơ chế xác định biên epoch tự động.

**Giới hạn của các phép đo.**

1. **Kiểm chứng bounded exposure:** lưới 30 ô trên một kênh, mở rộng thành 90 ô trên ba kênh, là kiểm định hữu hạn của hiện thực. Ô ngoài miền giả định không được tính như vi phạm định lý.
2. **Recall:** biến thể tấn công do bộ sinh của đề tài tạo ra; thay đổi tham số và seed không loại bỏ nguy cơ kết quả thuận lợi trên tập do chính người thiết kế detector xây dựng.
3. **HC-FPR:** extracted-real, transformed-real và hard-negative có nguồn gốc và mục đích khác nhau. Không gộp chúng để suy một tỷ lệ cho hệ sinh thái; số non-vacuous cần được đọc theo cách trích xuất của từng class.
4. **BUP:** phụ thuộc workflow, oracle và số root cần giải phóng. Kết quả trên năm workflow mẫu và corpus transformed-real chưa đại diện tiện ích triển khai.
5. **ASR và validity:** ablation trong bản nguồn báo 40/40 trial hợp lệ mỗi arm, nhưng vẫn chỉ có bốn scenario clusters. ASR@3 dùng bốn case/arm, khác mẫu số của tỷ lệ per-trial; tăng số trial không tăng số scenario độc lập.
6. **LLM:** C6 là dữ liệu thăm dò và không có baseline sink thành công; Jev có văn bản trigger lặp lại. Chưa có bằng chứng generalization hoặc paired evaluation đủ để tính NRP.
7. **Tái lập:** một số số liệu được đối soát với JSON, nhưng chưa có manifest môi trường và log xác nhận đầy đủ cho mọi run; tổng số test hiện tại chưa được chạy lại trong đợt biên tập này.

# CHƯƠNG 5. KẾT LUẬN VÀ HƯỚNG PHÁT TRIỂN

## 5.1 Tóm tắt đóng góp

## 5.1 Tóm tắt đóng góp

Khóa luận đề xuất và đánh giá một cổng trung gian cho tấn công đầu độc dạng ngưỡng trong MCP. Đóng góp được trình bày ở ba mức.

Thứ nhất, khóa luận mô hình hóa rõ mối quan hệ giữa số mảnh cần để tái dựng payload và số đơn vị dữ liệu mà tác tử có thể nhận trong một phiên an ninh. Mô hình này giúp chuyển câu hỏi từ phát hiện nội dung độc hại sang kiểm soát khả năng hội tụ của dữ liệu.

Thứ hai, prototype kết hợp một lớp phát hiện liên công cụ với một lớp phòng ngừa dựa trên tham chiếu đục và sổ cái phơi lộ. Lớp phát hiện cung cấp tín hiệu điều tra. Lớp phòng ngừa áp dụng giới hạn độc lập với kết quả phát hiện. Phạm vi bảo vệ phụ thuộc vào các kênh được kiểm soát và giả định mỗi đơn vị chỉ chứa một mảnh.

Thứ ba, khóa luận xây dựng một bộ thực nghiệm tách biệt giữa kiểm tra cơ chế, đánh giá detector, đánh giá utility và quan sát hành vi LLM. Cách tách này giúp tránh việc coi lỗi provider, việc model không tới sink hoặc việc detector không gắn cờ là cùng một loại kết quả.

Các kết quả hiện có phù hợp để chứng minh tính khả thi của prototype và kiểm tra các cấu hình đã mô hình hóa. Chúng chưa đủ để kết luận hệ thống có thể bao phủ mọi tấn công, đạt FPR triển khai bằng 0 hoặc tạo ra frontier utility chung cho hệ sinh thái MCP.

## 5.2 Hạn chế

Chúng tôi liệt kê hạn chế theo mức độ ảnh hưởng tới kết luận.

*Ảnh hưởng trực tiếp tới sức mạnh bằng chứng.* Kết quả MuseSpark gồm 10 seed/arm nhưng vanilla không đạt sink, nên không so sánh được hiệu quả chặn giữa các arm. Capable adversary là control tất định cho protocol, không phải hành vi LLM hay mọi attacker. Prevention trong C6 có lỗi bound-denial; không đọc denial như defense efficacy. ASR@3 chỉ có bốn case/arm, khác mẫu số của tỷ lệ 40 trial/arm. Ablation vẫn chỉ có bốn scenario cluster. S7 là workload synthetic; STRICT đạt TCR 0/40 trong workload đó, cho thấy chi phí utility có thể lớn, nhưng không đại diện mọi workflow. Các baseline static-scan và TRUSTDESC là cài đặt xấp xỉ.

*Ảnh hưởng tới khả năng suy rộng.* Benign corpus nhỏ và ít nguồn độc lập; transformed-real/hard-negative một phần tổng hợp. HC-FPR phải đọc riêng theo source class và CI, không suy deployment rate. Latency khoảng 4,6251–11,6242 ms chỉ là thời gian xử lý in-process trong ba lượt đã lưu; chưa gồm stdio/mạng và chưa có manifest môi trường đầy đủ. `mcp-scan` gốc chưa chạy; MCPTox split-half là hậu nghiệm, không phải clean holdout. Jev có tám lượt trên cùng một câu trigger và bốn mô tả lành; chưa có holdout, latency hoặc generalization evidence.

*Các giới hạn có chủ đích.* Packed scalar hoặc packed text làm nhiều share nằm trong một release unit, khiến giả định A6 không còn áp dụng. Resource response vẫn được tính một unit; Prompt approval là integrity gate, không phải semantic-safety proof. Notification payload, template/subscription/completion và đường bypass chưa route đầy đủ. Đây là các ranh giới đã khai và có test cho một số trường hợp, không phải bảo đảm phủ mọi định dạng đóng gói.

*Điều kiện deployment.* Gateway yêu cầu traffic MCP đi qua nó; client cần thao tác với handle hoặc resolver, nên không sửa model không đồng nghĩa không sửa phía client. `begin/end_epoch` hiện được gated bằng host secret; xác thực trusted host ở tầng mạng vẫn là vấn đề mở. Epoch mới không tự xóa share mà tác tử đã quan sát hoặc ghi nhớ, nên cần phân tích vòng đời thông tin. Prototype được đánh giá in-process; đường stdio chưa được đo và có giới hạn portability trên Windows. Không coi host secret hiện tại là cơ chế xác thực triển khai hoàn chỉnh.

## 5.3 Hướng phát triển

Ưu tiên trước mắt là hoàn thiện nguồn bằng chứng: gắn cấu hình và commit cho từng run, rà lại demo/oracle, bổ sung các scenario độc lập và đối soát tài liệu tham khảo. Đối với LLM, giữ kết quả C6 hiện tại ở mức thăm dò; nếu xây protocol mới thì phải công bố thay đổi và chạy lại các arm tương ứng, không chỉnh prompt để đạt outcome mong muốn.

Các hướng mở rộng gồm corpus lành tính đa nguồn, đánh giá latency end-to-end, xác thực trusted host và nghiên cứu vòng đời epoch phù hợp với việc giữ thông tin của tác tử. Resource/Prompt đã có prototype extension; cần GVHD xác nhận phạm vi và reviewer độc lập kiểm nhãn, split, policy oracle và utility trước khi xem là kết quả chính.

Packed scalar/text vẫn là giới hạn cấu trúc. Một cơ chế phân tích chuỗi tùy ý không đủ để bảo đảm phát hiện số share được đóng gói. Muốn mở rộng bảo chứng cần format hoặc contract đáng tin, thay đổi định nghĩa unit và chứng minh lại assumptions tương ứng. Proof assistant, runtime agent khác và đánh giá trên nhiều provider là hướng dài hạn, không được trình bày như kết quả đã đạt.

---

## TÀI LIỆU THAM KHẢO

Danh mục được tiếp nhận từ tài liệu nguồn và chưa xác minh đầy đủ metadata hoặc nội dung của từng mục trong đợt biên tập. Sinh viên cần đối chiếu tác giả, tên bài, phiên bản, venue, DOI/URL và phát biểu được trích. Những mục chưa tìm được nguồn xác thực không được giữ như trích dẫn đã kiểm chứng; BibTeX chỉ tạo sau bước đối soát.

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

**Môi trường và cài đặt.** Chạy các lệnh dưới từ root repository, trên môi trường ảo riêng. Phiên bản Python và dependencies cần được lưu cùng kết quả. Lệnh cài đặt chưa được thử lại trong đợt biên tập này; không xem dependency pin là bằng chứng một run đã được tái lập.

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r code/requirements.txt
```

**Kiểm thử không gọi LLM.** Ví dụ bộ kiểm thử liên quan demo và cơ chế phòng ngừa, chạy từ root bằng PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pytest code/tests/test_demo_defense.py code/tests/test_theorem_boundary.py code/tests/test_prevention_result.py code/tests/test_epoch_auth.py --no-llm -rs
```

Chỉ thêm các file regression liên quan khi code thay đổi. Nếu cần nghiệm thu toàn bộ suite, dùng `code/tests --no-llm -rs` và lưu output thực tế cùng commit. Đợt biên tập này chưa chạy test; không ghi trước số pass/skip. Cần đọc lý do skip, không gộp skip với pass.

**Chạy đánh giá tất định.** Chuyển vào `code/` trước khi gọi module. Các lệnh eval ghi lại file kết quả; cần bảo toàn kết quả cũ và xác nhận mục đích run trước khi thực hiện.

```powershell
Set-Location code
..\.venv\Scripts\python.exe -m sharelock_thesis.experiments.run_eval --no-llm --ablation-trials 10
..\.venv\Scripts\python.exe -m sharelock_thesis.experiments.baseline_comparison
```

`results/eval_summary.json` và `results/baseline_comparison.json` là đầu ra của các lệnh trên. Không chạy trong lúc chỉ biên tập tài liệu và không ghép kết quả các run có cấu hình khác nhau. Khi nghiệm thu, lưu commit, seed, hash dataset, cấu hình policy/epoch, môi trường, counts và lỗi. Với latency, ghi boundary đo và thống kê được sử dụng; timestamp đọc file không thay thế timestamp chạy thực nghiệm.

**Nhóm có mô hình.** Bản ghi Qwen lịch sử, MuseSpark C6 và Jev shadow là các nguồn khác nhau. Rerun provider chỉ thực hiện khi được cho phép, có budget, timeout và nơi lưu checkpoint. Credentials lấy từ cấu hình hoặc môi trường, không ghi vào log hay tài liệu. Không tự tải model, gọi API hoặc retry lỗi trong bước biên tập; lỗi provider không được tính như một outcome phòng thủ thành công.

**Demo.** Module có thể chạy từ thư mục `code/` bằng `python -m sharelock_thesis.experiments.demo_defense`. Oracle và trường share cần được kiểm lại theo ghi chú §4.5.7 trước khi dùng trong buổi kiểm tra. Live coding cần tập trung vào các module sinh viên hiểu và trực tiếp giải thích được, không chuẩn bị output cố định thay cho hành vi thực thi.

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
| Evaluation | test_dataset_eval, test_bounded_exposure_eval, test_c6_funnel, test_baseline_comparison | Harness, thống kê và cấu trúc kết quả |
| Đánh giá (CI) | test_metrics_ci | Wilson CI, counts, macro/per-trial và quy ước xử lý mẫu không hợp lệ |
| Lưới & baseline mở rộng | test_eval_gaps | Variants, channel grid, concurrency và đối chiếu các nhóm dữ liệu |

Tổng số kiểm thử chưa được xác nhận cho checkout đang biên tập. Bảng là danh mục module, không phải kết quả nghiệm thu; số test trong từng file và trạng thái pass/skip chỉ được cập nhật từ output pytest mới. Các test non-claim ghi nhận giới hạn của unit/coverage, không chứng minh an toàn ngoài miền giả định.

## PHỤ LỤC C. TIẾN ĐỘ BẢN THẢO VÀ NỘI DUNG XIN Ý KIẾN GVHD

### C.1 Phạm vi bản gửi ngày 09/11/2026

**Tình trạng Resource/Prompt.** Bundle đã thêm Resource proxy/read, Prompt approval và shadow analyzer. Đây là extension exploratory. Policy contract 480 records có 0 violation trong prevention-enabled arms; task oracle chỉ áp dụng một phần case. Shadow challenge 20 authored/transformed case có holdout miss/false-positive; không dùng để claim detector efficacy. Resource packed content, semantic prompt safety, notification payload và kênh chưa route là non-claim.

| Phần | Nội dung hiện có | Việc còn lại |
|---|---|---|
| Mở đầu/Chương 1 | Bài toán, mục tiêu, phạm vi và đóng góp dự kiến | GVHD xác nhận tên đề tài, sườn và phạm vi đóng góp; sinh viên xác nhận phần thực hiện cá nhân |
| Chương 2 | MCP, Shamir, mô hình tấn công và tổng quan phòng thủ | Đối chiếu tài liệu gốc, kiểm tra corollary, tác giả/venue và cách diễn giải; tránh nhận xét “mọi phương pháp” thiếu căn cứ |
| Chương 3 | Kiến trúc, assumptions, ledger và lập luận bounded exposure | Thêm hình, sơ đồ tuần tự; rà quan hệ giữa code cưỡng chế, assumption và coverage |
| Chương 4 | Bảng lịch sử + campaign fixed-design + policy/shadow Resource/Prompt riêng | Independent review, external holdout, baseline gốc, manifest môi trường và oracle review còn thiếu |
| Chương 5 | Kết luận có điều kiện, giới hạn và extension Resource/Prompt exploratory | GVHD xác nhận phạm vi; sinh viên tự xác nhận claim/đóng góp |
| Hình, bảng và BibTeX | Danh sách hình dự kiến, bảng Markdown, 20 mục tham khảo dự thảo | Chèn hình đã kiểm chứng; kiểm metadata nguồn; chuyển sang figure/table/citation của template |
| Liêm chính và AI | Có bản khai AI dự thảo, không chỉ khai sửa ngữ pháp | Sinh viên xác nhận công cụ, module và cách kiểm lại; tự viết lời cam đoan/cảm ơn |
| GitHub và README | Có repo và hướng dẫn đã biên tập | Xác nhận lịch sử push/commit ít nhất hai tháng, quyền truy cập của GVHD và khả năng cài/chạy từ môi trường sạch |
| Định dạng nộp | Markdown phục vụ góp ý nội dung | Dùng template LaTeX chính thức, không sửa style/font; biên dịch và kiểm PDF trước nộp |

### C.2 Các điểm cần làm trước khi nghiệm thu

1. **Tài liệu tham khảo:** chưa xác minh đầy đủ tác giả, năm, venue, DOI/URL và nội dung của 20 mục. Không tạo BibTeX bằng cách đoán trường thiếu. Kiểm tra đúng phiên bản MCP và tách chuẩn giao thức khỏi hành vi của client/prototype.
2. **Thực nghiệm:** không dùng số từ các protocol/workload khác nhau để tính một frontier hoặc NRP. Counts/CI còn thiếu trong một số bảng phải lấy từ artifact đã chốt, không suy mẫu số từ phần trăm làm tròn.
3. **Jev:** tám lượt dùng cùng một câu trigger; chỉ là kiểm tra tích hợp lặp. Cần dataset đa dạng và metadata run trước khi mở rộng claim.
4. **Demo:** kiểm lại việc tạo shares từ payload và việc lựa chọn đúng handle share; test đang pass không đủ nếu oracle chỉ kiểm marker được thêm ngoài bước tái dựng.
5. **LaTeX:** Markdown không phải bản nộp cuối. Chưa kiểm font, lề, phân trang, độ nét hình, tham chiếu hoặc độ dài theo template.
6. **GitHub:** cần lịch sử thực tế ít nhất hai tháng theo quy định. Không sửa ngày commit, tạo commit hồi tố hoặc nhập lịch sử của người khác để tạo tiến độ giả. Nếu chuyển repo, trao đổi với GVHD và cung cấp lịch sử gốc có thể xác minh.
7. **README và cấu trúc repo:** kiểm lệnh cài/chạy thực tế. Mã hiện đặt ở `code/`, không phải `/src`; tài liệu tham khảo chưa được xác nhận tại `/references`. Cần hỏi GVHD về cách ánh xạ hoặc chỉnh cấu trúc nếu bắt buộc; không di chuyển code tùy tiện làm hỏng imports và scripts.
8. **Liêm chính:** sinh viên tự rà và xác nhận nội dung. Tỷ lệ trùng lặp phải được kiểm bằng DoiT hoặc công cụ Khoa chỉ định; không dự đoán hoặc cam kết mức dưới 20% khi chưa có kết quả.

### C.3 Nội dung xin ý kiến giảng viên hướng dẫn

- Với tính chất nghiên cứu của đề tài, giữ cấu trúc năm chương hiện tại hay dùng Mở đầu và ba chương theo cấu trúc tham khảo của Bộ môn?
- Đóng góp chính nên giới hạn ở bounded exposure tại các kênh đã hiện thực, hay cần bổ sung Resource/Prompt trước bảo vệ?
- Mức thực nghiệm hiện tại có phù hợp không; ưu tiên bổ sung scenario độc lập, utility hoặc LLM evaluation nào trong thời gian còn lại?
- Đường demo deterministic và các test biên cần được nghiệm thu tới mức nào cho live demo/live coding?
- Cách khai báo hỗ trợ AI, mô tả đóng góp cá nhân và bằng chứng lịch sử repo cần bổ sung gì?

### C.4 Thứ tự hoàn thiện đề xuất

Chốt sườn và phạm vi với GVHD; sinh viên xác nhận nguồn và đóng góp; sửa các lỗi oracle hoặc số liệu ảnh hưởng kết luận; bổ sung hình và nguồn trích dẫn; chuyển nội dung đã duyệt sang template LaTeX; biên dịch và kiểm PDF; thực hiện kiểm tra trùng lặp, demo và vấn đáp; ghi nhận góp ý để chỉnh sửa và giải trình. Không có thời hạn cụ thể được đặt trong bản này vì lịch nộp/bảo vệ chưa được xác nhận.




