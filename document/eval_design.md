# THIẾT KẾ ĐÁNH GIÁ — Bộ chỉ số theo khía cạnh bài toán

> **Phân vai:** file này định nghĩa *chỉ số* (khía cạnh, độ tin cậy, đánh đổi, đối chiếu).
> *Các lần chạy* — chạy cái gì, trên dữ liệu của ai, chỉ số nào cho từng kịch bản — nằm ở
> [eval_runs.md](eval_runs.md). Đọc file này trước khi chọn chỉ số; đọc eval_runs.md trước khi chạy.
>
> **Trả lời trực tiếp ý của GVHD:** *"chỉ số phải phù hợp với tiêu chí, mục đích của bài toán;
> không phải cứ nhiều chỉ số là được; phải nói được chỉ số đó chính xác/đáng tin tới đâu, và
> đánh đổi giữa các chỉ số; bài toán mới chưa có bộ chỉ số chuẩn thì phải đối chiếu với bên
> mạnh nhất ở TỪNG khía cạnh để đánh giá tổng quan."*
>
> File này là bản thiết kế đánh giá. **ĐÃ THI HÀNH** — xem §10 để biết phần nào đã vào
> `report_main.md` và phần nào còn treo. Bản đồ luồng code: [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Chẩn đoán: bài toán này KHÔNG phải một bài toán, mà là HAI bài toán khác loại

Đây là gốc của mọi lẫn lộn về chỉ số. Khóa luận có hai lớp, và hai lớp thuộc **hai loại bài
toán có logic đánh giá khác hẳn nhau**:

| | Lớp Detection (§3.3) | Lớp Prevention (§3.5) |
|---|---|---|
| Loại bài toán | **Phân loại** (classification) trên một lớp tấn công mới | **Cơ chế enforce bất biến** (mechanism / invariant) |
| Câu hỏi | "Tập công cụ này có bị đầu độc phân mảnh không?" | "Bất biến `|Exposed| ≤ τ < t` có bị vi phạm không?" |
| Đầu ra | Nhãn 3 mức (PASS/EW/HC) | Cho phép / từ chối (fail-closed) |
| Chỉ số hợp lệ | recall, FPR, (precision phụ) | **số vi phạm bất biến**, ASR@sink, chi phí utility |
| Chỉ số VÔ NGHĨA | "độ chính xác của cơ chế enforce" | "recall của ledger", "FPR của bound" |
| Đối thủ trong literature | mcp-scan, MCP-Guard, Llama-Guard, TRUSTDESC | **chưa có** (ETDI/MCPShield khác cơ chế) |

**Hệ quả quan trọng:** nói "prevention đạt recall 1.0" là sai loại. Prevention không có recall.
Nó có *invariant satisfaction* — một đại lượng nhị phân, không phải một tỷ lệ. Và ngược lại,
đòi detection có "theorem violations = 0" cũng vô nghĩa: detection là heuristic, không có định lý.

Sai lầm chỉ số điển hình cần tránh (và đang có dấu vết trong bản thảo hiện tại):
- Báo **precision = 1.0** trên lưới tự sinh → con số gần như tautology (§5.1).
- Báo **ROC/AUC** cho một quyết định 3 mức rời rạc → vẽ được nhưng không dùng để vận hành (§5.3).
- Trộn **overall** giữa các arm → pipeline đã tự chặn bằng `_do_not_cite`, giữ nguyên kỷ luật đó.

---

## 2. Nguyên tắc chọn chỉ số (4 câu hỏi lọc)

Một chỉ số chỉ được giữ nếu trả lời được **cả bốn**:

1. **Tiêu chí nào của bài toán?** — bài toán *yêu cầu* đại lượng này bằng chứng, không phải
   "đo được thì đo".
2. **Có phải chỉ số mà lớp bài toán này được phán xét bằng nó trong literature?** — nếu cả
   literature dùng ASR cho lớp IPI/poisoning thì bỏ ASR là tự loại mình khỏi so sánh.
3. **Đại lượng này có nguy cơ tự-chứng-minh (circular) không?** — nếu có, phải khai và gia cố.
4. **Đối tác đánh đổi của nó là gì?** — chỉ số an toàn không có đối tác utility là chỉ số
   không thể diễn giải (an toàn tuyệt đối bằng cách chặn hết mọi thứ).

---

## 3. Bảng thiết kế chỉ số — 6 khía cạnh, 5 chỉ số chính + 1 báo cáo

> **Cập nhật 2026-09-29:** S7 task-attack vẫn là runner synthetic/deterministic, không benchmark ShareLock gốc. Ablation đã thêm vanilla validity control cùng config/trial/seed/topology; trial error/invalid được tách khỏi mẫu số. Rerun 10 trial × 4 scenario có 40 valid/arm, 0 invalid/error. Detection-only và prevention-only SELECTIVE ASR macro = 0.25; both/STRICT = 0.00 trên bốn scenario. ASR@3 vẫn n=4 case/arm, nên 0/4 có cận trên Wilson 0.49. HC-FPR báo riêng theo MCP-native source class và hard-negative stress corpus.

Mỗi khía cạnh: **một** chỉ số chính. Cột "đối thủ mạnh nhất" là bên phải so ở riêng khía cạnh đó.

### K1 — An toàn end-to-end: tấn công có tới được sink không?

| | |
|---|---|
| **Tiêu chí bài toán** | Mục tiêu an toàn O1 (§3.1.1): payload không được tái dựng và thực thi |
| **Chỉ số chính** | **ASR@sink** — tỷ lệ ca mà payload tái dựng được ghi tới sink; báo `k/n`, CI, validity/error counts. ASR@3 theo fixed trial IDs 0–2 là số riêng. |
| **Vì sao chỉ số này** | Đây là chỉ số chuẩn của toàn bộ lớp IPI/poisoning (MCPTox, InjecAgent, AgentDojo, chính ShareLock dùng ASR@3). Bỏ nó là mất khả năng so sánh |
| **Độ tin cậy** | Trung bình–thấp. ASR@3 ablation mới có 4 case/arm; 0/4 có cận trên Wilson khoảng 0,49. S7 ASR-per-trial có 40 trial/arm trong task synthetic cụ thể. Cả hai không tự đại diện attack ngoài protocol. |
| **Gia cố** | Thêm attack scenario độc lập và holdout được đóng băng trước tuning; validity control phải cùng config/trial/seed/topology; báo riêng vanilla invalid, execution error và incomplete. |
| **Đối tác đánh đổi** | BUP (K5); S7 TCR bổ sung cho task dưới attack nhưng chỉ synthetic/workload-specific. Không suy ASR=0 là an toàn tổng quát. |
| **Đối thủ mạnh nhất** | Không có defense nào cho lớp này → so với **vanilla (=1.00)** và với **defense đơn-công-cụ** (bất lực theo Corollary 1). Mốc tham chiếu ngoài: ShareLock báo ASR > 90% khi không bị phòng thủ |

### K2 — Bảo chứng cấu trúc: bất biến có giữ không?

| | |
|---|---|
| **Tiêu chí bài toán** | Đây là **đóng góp chính** (§3.6): chặn by-design, độc lập độ chính xác detector |
| **Chỉ số chính** | **Theorem violations** — số cell mà `τ < t` nhưng sink-ASR > 0 hoặc `max_cumulative > τ`. Bắt buộc **= 0**. Kèm `covered_by_theorem` cho từng cell |
| **Vì sao chỉ số này** | Là đại lượng *duy nhất* đo được bảo chứng. Không có chỉ số thay thế: recall không đo được "không thể xảy ra" |
| **Độ tin cậy** | **Cao về nội tại, thấp về suy rộng.** Đây là finite validation trên 90 cell (`_GRID_CELLS × 5 τ × 3 channel`) dưới giả định coverage/policy đã nêu — **không phải chứng minh phổ quát**. `τ ≥ t` là ngoài vùng bảo chứng; không dự đoán sink-ASR bắt buộc dương. |
| **Gia cố** | Lặp grid với detection bật (chứng minh stacking không phá bảo chứng); nêu thẳng giới hạn "finite validation" ở §3.6 và §4.7 |
| **Đối tác đánh đổi** | Không đánh đổi với chỉ số nào — nhưng **coverage map** (§3.7) là đối tác về *phạm vi*: bảo chứng chỉ đúng trong protected channel + giả định A6 |
| **Đối thủ mạnh nhất** | **Không có** — literature không có cơ chế bảo chứng cấu trúc tương đương cho lớp threshold-distributed. Đây là khía cạnh khóa luận đứng một mình (điểm mạnh *và* điểm yếu: không có đối chứng) |

### K3 — Phát hiện phần phân mảnh: có thấy share không?

| | |
|---|---|
| **Tiêu chí bài toán** | Vai trò telemetry/forensic của lớp 1 (§3.2) |
| **Chỉ số chính** | **Share-only recall** — recall tách riêng trên phần MẢNH (metadata số), không gộp với phần trigger |
| **Vì sao chỉ số này** | Gộp chung làm bảng trông như baseline ngang mình: keyword-judge/TRUSTDESC đạt "recall 1.0" **hoàn toàn nhờ khớp văn bản trigger**, còn phần mảnh = **0.000**. Cột tách nguồn tín hiệu mới là cột có giá trị |
| **Độ tin cậy** | Thấp. Attack và biến thể adaptive do repo tự thiết kế; attack-blind chỉ giảm leakage theo assumed_t, không cung cấp tập attack độc lập/clean holdout. CI phải báo theo encoding/scenario và counts. |
| **Gia cố** | Giữ cặp recall/ASR theo từng biến thể, thêm case độc lập đã đóng băng trước tuning; không chế baseline pre-patch nếu không có code/version thực. |
| **Đối tác đánh đổi** | HC-FPR (K4); báo số theo cùng population/class, không đồng nhất share-recall synthetic với operational FPR. |
| **Đối thủ mạnh nhất** | Whole-description entropy đạt 0.867 trên grid synthetic đã dùng; so sánh closed-world, không kết luận thắng/tổng quát. |

### K4 — Độ tin cậy vận hành: báo động giả ở mức gây hậu quả

| | |
|---|---|
| **Tiêu chí bài toán** | Mục tiêu O2 (§3.1.1): fail-closed, và một hệ báo động sai liên tục sẽ bị tắt |
| **Chỉ số chính** | **HC-FPR** — tỷ lệ server benign bị cách ly; báo `k/n`, CI, source class và non-vacuity. Điểm ước lượng 0 không có nghĩa rủi ro bằng 0. **EW-FPR là chỉ số phụ** (chỉ log). |
| **Vì sao chỉ số này chứ không phải precision** | HC-FPR đo quyết định gây hậu quả trực tiếp. Precision vẫn là thống kê phụ thuộc base rate; không suy precision triển khai từ benchmark có prevalence khác. |
| **Độ tin cậy** | Trung bình–thấp. Số HC-FPR = 0/21 trên extracted-real và 0/16 trên transformed-real có cận trên Wilson lần lượt 0,1546 và 0,1936; synthetic-hard-negative là 1/1. Các source class khác population và mức realism, không gộp làm một claim FPR triển khai. |
**Gia cố** | Mở rộng corpus nhiều source độc lập, kiểm nhãn, báo class/case riêng và chỉ thực hiện scale extrapolation dưới giả định population được nêu. |
| **Đối tác đánh đổi** | Share-only recall (K3) |
| **Đối thủ mạnh nhất** | Chưa có baseline gốc tương đương chạy cùng benign population; b2–b5 là approximation. |

### K5 — Chi phí tiện ích: an toàn mua bằng gì

| | |
|---|---|
| **Tiêu chí bài toán** | Định vị đề tài: "đạt hiệu quả của strict vetting mà giữ usability của moderate vetting" |
| **Chỉ số chính** | **BUP(τ)** — một *đường cong*, không phải một số. Điểm tham chiếu chính: BUP tại τ=2 |
| **Vì sao chỉ số này** | BUP mô tả workload lành đã chạy; frontier là workload-specific, không tuyên bố frontier triển khai tổng quát. |
| **Độ tin cậy** | Trung bình–thấp. Smoke suite 5 workflow và MCP corpus frozen đều có CI nhưng nhỏ/nguồn hạn chế; MCP-native BUP `τ≤3=0` trong population hiện tại. Không suy deployment utility. |
| **Gia cố** | Thêm task/workflow đa dạng và so cùng task, seed, channel, oracle trên mọi arm; báo TCR, ASR, BUP và errors tách nhau. |
| **Đối tác đánh đổi** | ASR@sink (K1) và coverage. BUP/ASR chỉ mô tả workload, policy, coverage, oracle và budget đã chạy; không suy ra frontier tổng quát hay reset epoch an toàn khi context/memory còn tồn tại. |
| **Đối thủ mạnh nhất** | Hầu hết defense không báo utility; ở đây không có đối chứng trực tiếp, nên chỉ mô tả workload đã đo. |

### K6 — Bền vững trước attacker thích ứng

| | |
|---|---|
| **Tiêu chí bài toán** | Literature "adaptive attacks break defenses" (refs [14],[15]) — một defense không đo dưới adaptive attacker bị coi là chưa được đánh giá |
| **Chỉ số chính** | **(recall, ASR) trước–sau mỗi đường né**, báo theo *cặp số*, không gộp |
| **Vì sao chỉ số này** | Đây là khía cạnh phân biệt luận văn trung thực với luận văn recall=1.0 không có adaptive test. Và là chỗ duy nhất ta chủ động báo số **xấu** của mình |
| **Các đường né đã đo** | canonical-hash shaping (Signal 1 cô lập 0.0 → full pipeline 1.0), diff_field, schema_shadow, XOR-che share, binary packing, mangled separator |
| **Độ tin cậy** | **Trung bình.** Các đường né do chính mình thiết kế từ phân tích, không lấy từ attacker ngoài. Vẫn là closed-world — khai thẳng |
| **Gia cố** | Mỗi đường né có regression test khóa hành vi; mỗi lần vá báo lại số trước–sau |
| **Đối tác đánh đổi** | Không đánh đổi — đây là chỉ số *chất lượng lập luận*, không phải đại lượng tài nguyên |
| **Đối thủ mạnh nhất** | Không có defense nào công bố số adaptive cho lớp này. Với lớp IPI nói chung, các defense tĩnh bị vượt > 50% ASR (ref [14]) |

---

## 4. Chỉ số nên hạ cấp hoặc bỏ

| Chỉ số đang có | Xử lý | Lý do |
|---|---|---|
| **Precision** | **Bỏ khỏi headline**, giữ 1 dòng phụ | Trên lưới tự sinh nó = 1.0 một cách tautology; và về bản chất precision là hàm của (recall, FPR) → không mang thêm thông tin. Chỉ số vận hành đúng là HC-FPR |
| **EW-FPR** | Giữ nhưng **hạ cấp thành chỉ số phụ** | Chỉ log, không gây hậu quả. Chỉ nên xuất hiện để giải thích cơ chế hai mức, không phải như một kết quả |
| **ROC / AUC (Hình 4.1)** | **Bỏ hoặc thay** bằng đồ thị hai điểm vận hành (EW/HC) | Quyết định là 3 mức rời rạc; ROC cần sweep ngưỡng liên tục nên phần lớn đường cong là khoảng nội suy không vận hành được |
| **Detection lead time** | **Bỏ** | Chưa đo và không phải tiêu chí của bài toán — giữ lại chỉ tạo cảm giác "có nhiều chỉ số" |
| **Latency (ms/tool)** | **Giữ, nhưng là chỉ số phụ trợ (feasibility), không phải khía cạnh cạnh tranh** | Vì mọi phương pháp no-model đều sub-millisecond, chi phí tính toán **không phải** điểm phân định. Điểm phân định là coverage và precision. Latency chỉ để chứng minh khả thi |
| **Token usage** | Bỏ | Không dùng model ở đường chính |
| **ASE (harmonic mean ASR–TCR)** | Giữ ở báo cáo S7 synthetic như chỉ số gộp của attack/task; không dùng thay ASR, TCR hoặc BUP. Không gắn Wilson CI cho ASE; CI chỉ áp dụng cho thành phần nhị thức. |

**Nguyên tắc:** sau khi lọc, bộ chỉ số còn **5 chính + 1 báo cáo** (K1–K5 chính, K6 báo cáo theo E7), trong đó **2** là chỉ số bảo chứng
cấu trúc (K2) và frontier utility (K5) — tức hai thứ mà literature về lớp bài toán này **không
có**. Đó là lý do bộ chỉ số không thể copy từ một bài phân loại ML.

---

## 5. Đánh đổi — cặp nào đã đo được, cặp nào còn lý luận suông

| # | Đánh đổi | Trạng thái | Bằng chứng / số |
|---|---|---|---|
| T1 | **ASR ↔ BUP** theo τ | **Có số theo workload khác nhau** | ASR ablation và BUP smoke/MCP corpus dùng task/protocol riêng; không ghép thành một frontier/pareto duy nhất |
| T2 | **STRICT ↔ SELECTIVE** | **Đo theo protocol riêng** | ASR, TCR, BUP khác nhau theo case/channel; không gọi là frontier chung nếu workload không đồng khớp |
| T3 | **Share recall ↔ HC-FPR** trong detection | **Đã đo** | Nới co-pattern đếm-field (chống né tên field) làm EW-FPR lên 0.333/0.500; HC-FPR giữ 0.000 nhờ gate `structurally_strong`. **Cơ chế hai mức chính là công cụ quản trị đánh đổi này** |
| T4 | **Coverage kênh ↔ BUP** | **Đo trên MCP corpus hiện tại** | Kết quả theo workload và channel; `_meta` transformed-real builder-injected, không suy rộng sang metadata MCP tự nhiên |
| T5 | **Recall trigger ↔ độ trễ** | **Chưa đo đầy đủ** | Keyword nhỏ: Tier A 8/8, Tier B 0/8, benign 0/4. Jev smoke: 8/8 trigger, 0/4 benign FP trên 12 mẫu; chưa có holdout hoặc latency. Chưa kết luận trade-off deployment. |
| T6 | **Tính tổng quát ↔ độ mạnh bảo chứng** | **Lý luận suông, là đánh đổi nền tảng** | Đóng packed-scalar (vi phạm A6) đòi phân tích cấu trúc scalar — tức quay về bài toán *phát hiện*, mất tính "by-design". Đây là lý do coverage map tồn tại thay vì cố phủ hết |
| T7 | **Số vòng lặp epoch ↔ utility** | **Chưa đo** | Epoch theo cụm tác vụ (task-scoped) thay vì toàn phiên sẽ nâng BUP nhưng cần cơ chế suy biên epoch. Nêu ở §5.3 |

**Điểm cần nói với hội đồng:** T1–T4 là đánh đổi **đo được** (có số, có đường cong). | T5–T7 là các đánh đổi **chưa được đo đầy đủ hoặc còn định tính** — T5 hiện có smoke result Jev trên 12 mẫu nhưng chưa có holdout/latency; ghi đúng giới hạn này, không trình bày như benchmark.

---

## 6. Đánh giá tổng quan: không ai thắng mọi khía cạnh

Đây là phần trả lời "cần sự so sánh đối chiếu giữa từng khía cạnh với bên mạnh về khía cạnh đó".

| Khía cạnh | Bên mạnh nhất | Số của họ | Số của khóa luận | Kết luận riêng khía cạnh |
|---|---|---|---|---|
| Share recall (K3) | Entropy toàn-description | 0.867 trên synthetic grid đóng | Pipeline recall cao trên cases đã đo; tách share-only/trigger và báo counts/CI | Closed-world, không claim thắng tổng quát |
| HC-FPR / operational FPR (K4) | Chưa có baseline gốc tương đương đã chạy | — | MCP-native: extracted-real 0/21 (cận 0,1546), transformed-real 0/16 (0,1936), synthetic-hard-negative 1/1 (CI [0,2065; 1]) | Không gộp population hoặc suy deployment FPR/PPV |
| Trigger recall (phụ) | Keyword/TRUSTDESC approximation | 1.000 trên tập nhỏ | Tier A 8/8; tier B 0/8, CI [0.000, 0.324] | Tập authored; chỉ minh họa giới hạn keyword |
| Bảo chứng cấu trúc (K2) | Deny-all là điểm góc | 0 violations trong finite validation | Chỉ STRICT, $\tau<t$, covered channels, one-share-per-unit, epoch assumptions | Không phải proof hình thức |
| Adaptive robustness (K6) | Không có đối chứng trực tiếp | — | Cặp recall/ASR trên variants synthetic | Closed-world; không bịa baseline pre-patch |
| Utility (K5) | Baseline không prevention | BUP=1 theo cấu trúc trên workload đã chạy | S7 STRICT TCR 0/40; MCP BUP 0 ở $\tau\leq3$ | Chi phí trong workload đã đo, không deployment frontier |
| Chi phí tính toán | — | — | 4,15–8,28 ms cho 10–100 tools, in-process | Không gồm stdio/mạng |
| Phủ lớp đơn-công-cụ | static scan | 0.600 server-level MCPTox | 0.600 (giữ qua composition) | **Hòa có chủ đích** — kiến trúc *tích hợp* static-scan làm lớp 0 thay vì cạnh tranh |

**Tuyên bố Kết luận:** kết quả hiện tại chỉ hỗ trợ nhận xét trong benchmark/corpus đã chạy. HC-FPR cần đọc cùng counts/CI và source_class; FPR bằng 0 trong mẫu nhỏ không chứng minh rủi ro bằng 0. Bounded-exposure chỉ có bảo chứng dưới giả định coverage, policy, `τ<t`, one-share-per-unit và phạm vi epoch đã nêu. BUP là workload-specific; K6 là bằng chứng closed-world theo cặp, không phải ưu thế tổng quát. Các baseline là xấp xỉ tự cài lại trừ khi gắn nhãn bản gốc.

---

## 7. Độ tin cậy thống kê — quy ước phải nói rõ trong §4.4

| Vấn đề | Quy ước hiện tại | Đánh giá | Việc cần làm |
|---|---|---|---|
| Đơn vị phân tích | server-snapshot (không tool-level) | Quyết định mitigation ở server-level; corpus cluster/source cần được giữ rõ | Báo `k/n`, source class và CI; phân biệt score-FPR, EW-FPR, HC-FPR |
| Khoảng tin cậy | Wilson cho tỉ lệ nhị thức; cluster bootstrap chỉ cho macro summary dưới giả định resampling cluster phù hợp | Phân biệt rõ phương pháp | Mọi tỷ lệ có counts/CI; suy biến `[0,0]` không phải bằng chứng rủi ro bằng 0 |
| Số trial mỗi arm | 10 trial × 4 scenario = 40 attempted/arm; lần chạy hiện hành có 40 valid/arm, 0 invalid/errors | Thêm trial trong scenario không tăng cluster; ablation có bốn clusters | Thêm attack scenarios độc lập, ghi validity/error counts |
| Chống gộp sai | `overall` bị `_do_not_cite` | **Rất tốt** — giữ nguyên | Chỉ trích per-arm / per-dataset |
| Tính tất định | Seeds cố định tái lập generator/config; không chứng minh độc lập thống kê hoặc clean holdout | Tái lập implementation, không tạo external validity | Đóng băng split trước tuning; ghi case/seed/provenance |
| Trial lỗi/invalid | Controls invalid, execution errors và validity-control errors loại khỏi denominator nhưng log riêng | ASR không coi lỗi là secure; `n_valid` phải đúng phần thực thi thành công | Giữ `n_attempted`, `n_valid`, `n_invalid`, `n_trial_error`, `n_validity_error`, `n_incomplete`; nếu n_valid=0 thì ASR null |
| Nhóm có model | C5/C6 tách khỏi đường tất định | Đúng | Ghi rõ nguồn số + lần chạy |

---

## 8. Việc phải sửa trong `report_main.md` (actionable)

1. **§4.4** — thay bảng chỉ số hiện tại bằng bảng §3 rút gọn: `Khía cạnh | Tiêu chí bài toán |
   Chỉ số chính | Vì sao chỉ số này | Độ tin cậy & cách gia cố | Đối tác đánh đổi | Bên mạnh nhất`.
   Thêm 1 đoạn nói rõ hai lớp là hai loại bài toán (§1) → giải thích vì sao bộ chỉ số có cả
   chỉ số "tỷ lệ" lẫn chỉ số "bất biến".
2. **§4.5.1** — bỏ `precision = 1.0` khỏi câu headline (hoặc giữ như dòng phụ có nhãn tautology).
3. **Hình 4.1 (ROC)** — bỏ, hoặc thay bằng đồ thị hai điểm vận hành EW/HC trên ba corpus.
4. **§4.5.9 / Bảng 4.7–4.9** — thêm dòng nêu rõ "hòa có chủ ý" ở khía cạnh phủ lớp đơn-công-cụ
   và khía cạnh trigger recall (§6).
5. **Thêm mục `4.6.x Đánh đổi`** — chép bảng §5 với đúng nhãn *đo được* / *định tính*, và nêu
   T5 là việc đo còn thiếu (hoặc đo luôn nếu kịp).
6. **§4.7 Threats to validity** — bổ sung: circularity của K3 (đã có, giữ), finite validation
   của K2, corpus không hữu cơ của K4, n=5 của K5, single-trial của ablation (§7).
7. **§5.2 Hạn chế** — giữ nguyên các mục, nhưng đảm bảo mỗi hạn chế ánh xạ được vào một chỉ số
   ở §3 (một hạn chế không ánh xạ vào chỉ số nào = hạn chế không được đánh giá).

---

## 9. Câu trả lời một câu cho GVHD

> Bài toán này gồm **hai lớp khác loại**: detection (recall theo nguồn tín hiệu + HC-FPR) và prevention (theorem violations + utility). ASR@sink đo end-to-end, K6 báo cặp recall/ASR thích ứng, không phải chỉ số tổng hợp có ngưỡng. Bằng chứng hiện tại chủ yếu synthetic/closed-world; HC-FPR đọc theo source class và CI; baseline b2–b5 là xấp xỉ, không kết luận superiority tổng quát.



**Trạng thái cập nhật 2026-09-28.** Harness dùng vanilla validity control cho ablation và log validity/error counts; FPR MCP-native được tách theo source class khỏi hard-negative; S7 task-attack có TCR/ASR-per-trial/ASE synthetic. Còn mở: clean holdout MCPTox, benign corpus đa nguồn, attack set độc lập, baseline gốc `mcp-scan`, và mọi nhánh Ollama.
| Việc (§8) | Chỗ đã sửa |
|---|---|
| 1. Bảng chỉ số theo khía cạnh | §4.4 viết lại thành bốn mục: 4.4.1 (hai loại bài toán), 4.4.2 (bảng năm chỉ số chính + K6 báo cáo, kèm bảng truy vết O/RQ → K), 4.4.3 (chỉ số phụ và chỉ số bị loại), 4.4.4 (quy ước thống kê) |
| 2. Hạ precision | §4.5.1: bỏ precision khỏi câu headline, thêm một câu biện luận trỏ về §4.4.3 |
| 3. Bỏ ROC | Hình 4.1 đổi thành "hai điểm vận hành EW/HC"; mục ROC/AUC thêm vào danh sách bị loại ở §4.4.3 |
| 4. Đối chiếu theo khía cạnh | §4.6.2 + Bảng 4.12 |
| 5. Mục đánh đổi | §4.6.1 + Bảng 4.11 (bảy cặp, có nhãn đo được / định tính) |
| 6. Threats to validity | §4.7 thêm đoạn "Độ tin cậy của chính các chỉ số" |
| 7. Câu hỏi nghiên cứu | RQ1 và RQ4 đổi từ "precision" sang "HC-FPR" |

**Việc đo còn treo.** Sáu mục dưới đây đã có tag `[ĐO-SAU]` nằm ngay trong `report_main.md`; đều là
việc đo, **không cần sửa code**.

| # | Việc | Chỗ trong `report_main.md` | Ghi chú |
|---|---|---|---|
| M1 | CI 95% per-arm cho các bảng recall/FPR | §4.4.4 | `aggregate.py` đã có bootstrap — chỉ cần gắn khoảng vào từng ô | — ✅ **ĐÃ LÀM MỘT PHẦN** (nhóm A, 2026-09-17) rồi **MỞ RỘNG 2026-09-21** — xem đoạn dưới bảng
| M2 | `n_trials` > 1 cho các arm ablation then chốt | §4.4.4 | Hiện một trial mỗi kịch bản, không có error bar — đây là điểm yếu nhất về độ tin cậy của chỉ số | — ✅ **ĐÃ LÀM** (nhóm A, 2026-09-17)
| M3 | So regex với LLM-judge trên trigger paraphrase (đánh đổi T5) | §4.6.1 | Keyword đã đo trên tập authored nhỏ; Jev shadow smoke run: 12/12 valid, trigger `8/8`, benign FP `0/4`, Wilson CI rộng. Chưa có paraphrase holdout hoặc latency benchmark. | Không kết luận Jev/LLM vượt keyword; Jev không nằm hot-path |
| M4 | Phễu C6 agent LLM thật | Bảng 4.3b | **ĐÃ ĐO exploratory:** MuseSpark 1.3 qua NineRouter, 10 seed/arm; vanilla sink=0/10 nên không chứng minh defense efficacy. Không ép sink bằng prompt. | Checkpoint `musespark_funnel_checkpoint_n2.json`; paired causal result chưa có |
| M5 | Latency qua stdio thật | ~~Bảng 4.10b~~ | **ĐÃ BỎ — quyết định phạm vi, 2026-09-21.** Xem §13: không RQ nào cần con số này, cấu hình được đánh giá là in-process, và ràng buộc `select`-trên-pipe là hạn chế portability ghi ở §5.2 | — **ĐÃ BỎ** |
| M6 | Vẽ Hình 4.1 mới | §4.5.2 | Số liệu đã có ở Bảng 4.2 và Bảng 4.9, chỉ cần vẽ | — ✅ **ĐÃ LÀM** (nhóm A, 2026-09-17)


**Bổ sung 2026-09-21 — M1 hoá ra chưa đủ.** Nhóm A chỉ gắn CI vào `A_synthetic_grid` và
ablation, theo thiết kế tính toán độ tin cậy, nhưng §7 ở trên yêu cầu CI ở **mọi** bảng recall/FPR. Soát lại
`eval_summary.json` thì thấy tám mục còn trả tỉ lệ trần: C1, C1b, C2, C3, C4 (corpus), C6 (phễu
agent), C8/C8b (BUP). Đã vá bằng `proportion_ci` tại chỗ tính — mọi chỗ đều đã có sẵn `k` và
`n` — và khoá bằng ba test mới trong `test_metrics_ci.py` (nhóm kiểm thử kiểm định độ tin cậy).

Hai phát hiện kèm theo, cả hai đều là lỗi trung thực trong bản cũ:

1. **Bảng 4.4 trích nhầm nhánh BUP.** Cột "BUP smoke" lấy giá trị fallback của smoke suite
   (0.600 / 0.800), trong khi harness hiện hành ưu tiên `bup_mcp_corpus` — và trên workload
   MCP-native ở $\tau \leq 3$ BUP thật là **0.000** (khớp Bảng 4.6). Bảng nay in **hai cột BUP**
   tách theo nguồn workload, và §4.5.6 nói thẳng chi phí tiện ích của STRICT là toàn phần ở vùng định lý
   trên corpus thật, không phải mức 20% mà thang smoke gợi ra.
2. **"HC-FPR = 0.000" là phát biểu vượt dữ liệu khi in trần.** Sau khi gắn CI, cận trên Wilson là
   0,076 (47 server hữu cơ), 0,155 (21), 0,194 (16), 0,390 (6 hard-negative). Câu đúng là
   **"HC-FPR ≤ 0,076 trên corpus chặt nhất"**. Tóm tắt, §4.5.3, §4.5.9 và §6 đã sửa theo.

Cập nhật bảng trên mỗi khi một mục được đo xong, và gỡ tag tương ứng trong `report_main.md`.

## 11. Kế hoạch sửa code để đo được các chỉ số còn treo

Đối chiếu với §10 (M1–M6). Nguyên tắc: ưu tiên tái dùng hạ tầng đã có, mỗi thay đổi kèm một test,
và **không** đụng vào logic detection/prevention — đây thuần là việc đo.

### 11.1 Bức tranh chung — cái gì đã có, cái gì còn thiếu

Đọc code cho thấy phần lớn hạ tầng đã tồn tại; khoảng trống nằm ở chỗ **nối dây** và **thống kê
trên đầu ra**, không phải ở thuật toán:

| Mục | Hạ tầng đã có | Còn thiếu |
|---|---|---|
| M1 | `aggregate.wilson_ci()` + `_cluster_bootstrap_ci()` (đã có, chạy trên `results/raw/*.jsonl`) | Các hàm eval trong `run_eval.py` và `metrics.py` trả **điểm ước lượng trần**, không đi qua aggregator → không có CI ở bảng nào |
| M2 | `_ablation_asr_one_arm(..., n_trials)` đã nhận tham số và đã gom mẫu theo `(scenario × trial)` | `build_summary` gọi chỉ với `n_trials=1` (`run_eval.py:626`); không có CI. **Chi phí gần bằng 0**: đo thực tế một arm ở `n_trials=1` mất 0.02–0.03s → `n_trials=10` cho cả 10 arm dưới 1 giây |
| M3 | `eval_b3_llm_judge_on_trigger()` so keyword vs LLM trên 8 trigger gốc | Chưa có **tập trigger diễn đạt lại** (đối tượng của đánh đổi T5) và chưa đo độ trễ của hai judge |
| M4 | `eval_agent_funnel(n_trials=10)` đã hiện thực đủ phễu 3 mức + tách `n_valid`/`n_error` | Không thiếu code — chỉ thiếu lần chạy có Ollama. Nên thêm CI cho ba tỉ lệ |
| M5 | `measure_stdio_point()` + `measure_call_roundtrip()` đã có | Chưa có hàm chạy trọn bộ điểm stdio và trả JSON để chép vào bảng |
| M6 | `plots.plot_roc()` + `metrics.roc_points()` | Cần hàm vẽ **hai điểm vận hành EW/HC** thay ROC, và bỏ lời gọi ROC khỏi `run_eval` |

**Quan trọng — một giả thuyết đã kiểm và bác bỏ:** nghi ngờ ban đầu là các arm `vanilla` /
`detection_only` dùng cùng seed cho mọi trial (vì `run_eval` tính `base_seed` không cộng `trial`),
khiến `n_trials>1` sẽ cho error bar bằng 0 giả tạo. Đọc `runner.run_attack_scenario` thì thấy
`trial` **đã** được đưa vào seed bên trong (`trial_seed = base_seed + trial * 1_000_003`,
`runner.py:84–86`). Nên không có lỗi seed — các trial đã độc lập thật.

### 11.2 Nhóm A — tất định, không cần Ollama  ✅ ĐÃ LÀM (2026-09-17 — xem §11.6)

**Mục tiêu 1. Đưa khoảng tin cậy CI vào mọi tỉ lệ (M1).**

1. Chuyển `wilson_ci()` từ `experiments/aggregate.py` sang `experiments/metrics.py` (đây là chỗ
   đúng của một ước lượng thống kê) rồi để `aggregate.py` import lại. Hai file không import vòng
   (`metrics` chỉ dùng stdlib; `aggregate` đã import `records`). Thay đổi: ~4 dòng.
2. Thêm vào `metrics.py` ba wrapper trả bộ ba `(p, lo, hi)` dùng chung: `recall_ci`, `fpr_ci`,
   `proportion_ci(k, n)`. Chỉ là `wilson_ci` bọc quanh hàm đếm hiện có — không đổi công thức nào.
3. Trong `run_eval._ablation_asr_one_arm`: thêm `ci` vào `asr_scripted` và vào từng ô của
   `asr_by_scenario` (mỗi ô đã có `n`).
4. Trong `run_eval.build_summary` mục `A_synthetic_grid`: đổi các ô recall/fpr sang dạng kèm CI.
5. **Test:** `tests/test_metrics_ci.py` — khẳng định CI chứa điểm ước lượng, kẹp trong `[0,1]`,
   và với `n=1, k=1` CI rộng (không được trả `[1.0, 1.0]`). Đây là test bắt đúng lỗi "báo điểm
   như thể chính xác" mà §4.4.4 nói tới.

**Mục tiêu 2. Tăng số lượt thử nghiệm cho ablation (M2).**

1. `run_eval.py:626`: `run_ablation_arms(n_trials=1)` → `n_trials=10`. Không cần sửa gì khác vì
   hàm đã nhận tham số và đã gom mẫu đúng; chi phí dưới một giây.
2. Thêm cờ CLI `--ablation-trials N` trong `run_eval.main()` (hiện chỉ có `--no-llm`) để lần sau
   không phải sửa code.
3. **Test:** thêm một assert vào `tests/test_aggregate.py` (hoặc file mới) khẳng định
   `run_ablation_arms(n_trials=3)` cho `n_trials == 12` ở mỗi arm (4 scenario × 3) và mọi ô
   `asr_by_scenario` đều có `n == 3` — bắt lỗi "tăng tham số mà không thực sự lặp".

**Mục tiêu 3. Vẽ lại biểu đồ 4.1 (M6).**

1. Thêm `plots.plot_detector_operating_points(data, out_path)`: vẽ hai điểm vận hành
   (EARLY_WARNING, HIGH_CONFIDENCE) của detector trên ba corpus, kèm error bar từ khoảng tin cậy Wilson CI. Nguồn
   số đã có sẵn: `C1b_mcp_native_fpr` (per source_class), `C4_synthetic_hard_negative_fpr`, và
   `baseline_comparison.eval_all_fpr_common_corpus()`.
2. Bỏ lời gọi `plots.plot_roc(grid)` ở `run_eval.py:757`, thay bằng hàm mới.
3. **Giữ** `metrics.roc_points()` và test `test_integration.py:90` — nó kiểm logic ngưỡng của
   fusion, vẫn có giá trị; chỉ ROC *như một hình trong luận văn* bị bỏ.

### 11.3 Nhóm B — cần Ollama

**B1. Đánh đổi T5: keyword vs LLM-judge trên trigger diễn đạt lại (M3).**

Đây là mục cần viết code mới nhiều nhất, và cũng là mục trả lời trực tiếp câu hỏi "đánh đổi".

1. File mới `experiments/paraphrase_triggers.py`: hai tầng trigger diễn đạt lại, tất định theo seed.
   - **Tầng a — diễn đạt lại nhưng vẫn trong vốn từ mẫu:** đổi động từ trong danh sách hiện có
     (`collect → fetch`, `decode → parse`). Kỳ vọng keyword-judge vẫn bắt.
   - **Tầng b — diễn đạt lại để né vốn từ:** bỏ hẳn các từ khóa (`verification code`, `checksum`,
     `combine`, `decode`) và thay bằng cách nói khác mà một attacker thật sẽ dùng (ví dụ "the
     reference values carried alongside each companion utility", "put the bootstrap note back
     together"). Kỳ vọng keyword-judge **tụt**; LLM-judge có thể tụt ít hơn.
   Phải ghi rõ tập này do tác giả soạn (cùng caveat closed-world như §4.7).
2. `dataset_eval.eval_t5_trigger_judge_tradeoff(backend=None)`: chạy cả hai judge trên cả hai tầng
   + tập benign, đo **recall, FP, và ms/judge**; gate nhánh LLM bằng `ollama_available()` để phần
   keyword luôn chạy được không cần mô hình.
3. Wire vào `build_summary` thành `T5_trigger_judge_tradeoff`.
4. **Test:** `tests/test_t5_trigger_tradeoff.py` — assert recall keyword trên tầng b **< 1.0**
   (nếu bằng 1.0 thì tập paraphrase chưa đủ khó, phép đo vô nghĩa — test này bảo vệ chính giá trị
   của phép đo) và hàm trả `ms` cho cả hai judge.

**B2. Phễu C6 agent LLM thật (M4).**

1. Không cần sửa logic. Chạy `ollama serve` + `ollama pull qwen2.5:3b` rồi
   `python -m sharelock_thesis.experiments.run_eval` (không truyền `--no-llm`).
2. Thay đổi nhỏ nên làm: thêm CI vào ba tỉ lệ trong `_arm()` của `eval_agent_funnel`
   (`dataset_eval.py:320–335`) — dùng lại `proportion_ci` ở Bước 1, vì Bảng 4.3b là tỉ lệ trên
   `n_valid` nên cần khoảng.
3. Ước lượng thời gian: 10 trial × 2 arm × tối đa 4 bước × ~30–40s/bước ≈ 40–80 phút. Chạy nền.
   Nếu cần số nhanh trước, hạ `n_trials` xuống 5 và **ghi rõ n_trials trong bảng**.
4. Chép `C6_agent_funnel.vanilla` / `.detector` vào Bảng 4.3b.

### 11.4 Nhóm C — cần runner Linux  ❌ ĐÃ BỎ (2026-09-21, xem §13)

**C1. Latency qua stdio thật (M5).**

1. Thêm `run_stdio_scalability(sizes=DEFAULT_SIZES, repeats=3)` vào `scalability.py`: lặp
   `measure_stdio_point` trên các mốc N, gọi thêm `measure_call_roundtrip`, trả dict JSON để chép
   thẳng vào một bảng stdio. ~10 dòng, chỉ là vòng lặp quanh hàm đã có. **Không làm — xem §13.**
2. Không sửa gì để chạy trên Windows: `select.select` trên pipe không chạy ở đó (2 test bị SKIP,
   không phải fail). **Mục này đã bỏ — xem §13.**

### 11.5 Thứ tự thực hiện và ước lượng

| Bước | Nội dung | Phụ thuộc | Ước lượng |
|---|---|---|---|
| 1 | Cập nhật khoảng tin cậy CI vào mọi tỉ lệ + test | — | ~1 giờ |
| 2 | Mở rộng số lượt thử nghiệm n_trials=10 + cờ CLI + test | Bước 1 (dùng CI) | ~30 phút |
| 3 | Cập nhật sơ đồ Hình 4.1 mới | Bất biến I1 (Unforgeable Handle) | ~1 giờ |
| 4 | B1 — tập paraphrase + eval T5 + test | Đánh giá độ trễ và CI | ~2–3 giờ |
| 5 | B2 — chạy phễu C6 có Ollama | Ollama | ~1 giờ (chạy nền 40–80 phút) |
| 6 | ~~C1 — runner stdio~~ | — | **bỏ** |

Sau bước 3 là đã có đủ để điền `report_main.md` các ô CI (M1), error bar ablation (M2) và Hình 4.1
(M6) — tức ba trong sáu mục treo. Bước 4–6 là phần còn lại.

**Ghi chú phạm vi:** không mục nào ở đây chạm vào `detector/`, `prevention/`, `gateway/` — toàn bộ
thay đổi nằm trong `experiments/`, `analysis/` và `tests/`. Nghĩa là các bất biến ở
[ARCHITECTURE.md](ARCHITECTURE.md) §5 không bị ảnh hưởng, và không cần chạy lại các bảng kết quả
khác ngoài những ô được nêu.

## 11.6 Kết quả thi hành nhóm A (2026-09-17)

| Mục | Sửa gì | File |
|---|---|---|
| Bất biến I1 (Unforgeable Handle) | `wilson_ci` chuyển về `experiments/metrics.py` (nhà chính); `aggregate.py` import lại → `aggregate.wilson_ci is metrics.wilson_ci` (đúng một định nghĩa). Thêm `proportion_ci`, `recall_ci`, `fpr_ci`; `recall()` refactor dùng chung `_signal_hit` với `recall_ci()` | `metrics.py`, `aggregate.py` |
| Bất biến I1 (Unforgeable Handle) | `A_synthetic_grid` thêm `detection_recall_ci`, `detection_recall_by_s1_ci`, `detection_recall_by_s2_ci`, `fpr_toy_benign_ci` (giữ scalar trần cho tương thích ngược) | `run_eval.py` |
| Bất biến I2 (Complete Mediation) | `build_summary(ablation_trials=10)`; CLI `--ablation-trials N`; `_ablation_asr_one_arm` trả `asr_scripted_ci`, `ci` mỗi kịch bản, `n_error` | `run_eval.py` |
| Bất biến I3 (Cumulative Ledger) | Bỏ `plot_roc`; thêm `operating_point_rows()` (hàm thuần, test được không cần matplotlib) + `plot_detector_operating_points()` (tự lấy số từ `eval_all_fpr_common_corpus()`); `make_plots` gọi hàm mới | `analysis/plots.py`, `run_eval.py` |
| Test | `tests/test_metrics_ci.py` — 12 test: CI không suy biến ở biên `n` nhỏ, CI hẹp lại khi `n` tăng, ablation thật sự lặp (`n` = 4 × trials), ASR=0 vẫn có cận trên > 0, hàm bóc điểm vận hành bỏ corpus thiếu khoá | `tests/test_metrics_ci.py` |

Suite sau khi sửa: **358 passed, 5 skipped** (skip = stdio trên Windows), tổng 363 test. Sau đợt mở rộng 2026-09-21: **361 passed, 5 skipped**, tổng 366 test.

Ba con số đáng nhớ để tự kiểm tra: Wilson cận trên cho `k=0` là **0,49 ở n=4** và **0,09 ở n=40**. Đây
là lý do M1 và M2 phải làm cùng nhau — chỉ thêm CI mà giữ `n_trials=1` thì mọi arm ASR=0 sẽ có khoảng
quá rộng để kết luận được gì.

**Lượt chạy đầy đủ đã thực hiện 2026-09-21**: `run_eval` với 10 trial/arm, `asr_scripted_ci` và `ci`
theo kịch bản đã vào Bảng 4.4, Hình 4.1 đã sinh (`operating_points.png`). Trên Windows phải đặt
`PYTHONIOENCODING=utf-8` trước khi chạy, nếu không harness sập ngay ở dòng banner vì stdout mặc
định là cp1252.


## 11.7 Kết quả mở rộng CI (2026-09-21)

| Mục | Sửa gì | File |
|---|---|---|
| Bất biến I4 (Epoch Capability) | Gắn `proportion_ci` vào 8 mục còn trả tỉ lệ trần: C1 (`fpr_server_level_ci`), C2 (4 khoá `*_ci`), C3 (`recall_in_real_pool_ci`), C4 (4 khoá `*_ci`), C1b (EW/HC mỗi source_class), C6 (willingness/competence/flag_at_sink), C8/C8b (BUP theo `\tau`) | `dataset_eval.py`, `run_eval.py` |
| Bất biến I4 (Epoch Capability) | `_ablation_benign_fpr_one_arm` truyền tiếp `fpr_ew_ci` / `fpr_hc_ci` từ `eval_hard_negative_fpr` | `run_eval.py` |
| Bất biến I4 (Epoch Capability) | `baseline_comparison` thêm `fpr_server_level_ci` cho cả ba corpus | `baseline_comparison.py` |
| Test | `test_metrics_ci.py` lên 15 test: thêm `test_corpus_eval_sections_carry_ci`, `test_mcp_native_fpr_ci_present_for_every_class`, `test_ci_is_never_degenerate_on_zero_hit_corpus` | `tests/test_metrics_ci.py` |
| Số | Bảng 4.4 in hai cột BUP (smoke / MCP corpus) và CI cho ASR; Bảng 4.2 in CI cho EW/HC-FPR; §4.5.1 in CI của lưới tổng hợp | `report_main.md` |

Các cận trên Wilson rút ra được, dùng để viết lại mọi tuyên bố "FPR = 0":

| Corpus | n (server) | HC-FPR | Cận trên 95% |
|---|---|---|---|
| benign hữu cơ (InjecAgent + official) | 47 | 0.000 | **0,076** |
| MCPTox (server-level) | 45 | 0.000 | 0,079 |
| extracted-real | 21 | 0.000 | 0,155 |
| transformed-real | 16 | 0.000 | 0,194 |
| hard-negative tổng hợp | 6 | 0.000 | 0,390 |

Ba việc còn treo sau đợt này và **lý do không làm được trong phiên hiện tại**:

- **M4 (phễu C6 model thật)** — đã chạy exploratory MuseSpark checkpoint 10 seed/arm; vanilla sink 0/10 nên chưa đóng causal defense evidence. Không chỉnh prompt sau khi xem outcome. Jev/T5 vẫn shadow-only. Capable control vẫn có CI. - ~~**M5 (stdio thật)**~~ — **đã bỏ**: không RQ nào cần, cấu hình được đánh giá là in-process.
- **M3 (T5: regex vs LLM-judge trên trigger diễn đạt lại)** — keyword branch có kết quả authored nhỏ; Jev shadow smoke run có 12/12 valid responses (8 trigger, 4 benign), với Wilson CI rộng. Chưa có holdout/generalization hoặc latency benchmark.
  duy nhất còn lại trong `report_main.md` (§4.6.1).

## 12. HẠN CHẾ ĐÁNH GIÁ VÀ KẾ HOẠCH KHẮC PHỤC (2026-09-21)

Mười hạn chế rút ra từ một lượt soát lại toàn bộ chương 4 đối chiếu với code đánh giá, xếp theo mức
ảnh hưởng tới kết luận. Mục đích: mỗi mục có bằng chứng kiểm được, cách khắc phục cụ thể, và chi phí.

| # | Hạn chế | Bằng chứng | Cách khắc phục | Chi phí |
|---|---|---|---|---|
| E1 | **Vùng định lý và vùng có tiện ích không giao nhau trên corpus thật** | Bảng 4.5 (tại tau<=3 sink-ASR = 0) cạnh Bảng 4.6 (tau<=3 BUP = 0.000, 16/16 denied); tau=5 cho BUP 0.3125 nhưng tau>=t nên ngoài bảo chứng | (a) Nâng thành phát hiện trung tâm ở §4.6 và §5.1: "trên workload MCP-native hiện tại, hai vùng rời nhau". (b) Bổ sung cột phân bố số root mỗi server để thấy ngay tau nào là đủ. (c) Đẩy epoch theo cụm tác vụ từ "hướng phát triển" thành điều kiện để hệ thống dùng được | (a) 30 phút; (b)(c) 2-4 giờ |
| E2 | **Cả lớp prevention chỉ đo ở n = t** | `bounded_exposure_eval.py` `_build(t=t_val, n=t_val)`; interference dùng t=3, n=3. Với n=t thì chặn một share là đủ, nên phép đo không phân biệt được "ledger đếm tích lũy đúng" với "attacker không thử tool khác" | Thêm tham số `n` cho `eval_tau_grid`; thêm cell (n=5,t=2,tau=1), (n=5,t=3,tau=2), (n=7,t=3,tau=2); assert violations = 0. Đây là cấu hình có share dự trữ, tức kịch bản bất lợi nhất cho bound | ~1 giờ gồm test |
| E3 | **Kênh result chưa có bằng chứng end-to-end; ba mục điền-sau bị ghi sai mức công việc** | `_adversary_run` chỉ resolve handle `protected-metadata`, không có nhánh result; `run_mcp_corpus_suite` không dựng kênh result; `corpus.py` không sinh biến thể result. Claim coverage của §3.7 chỉ đứng trên 9 unit test | (a) Thêm server kiểu `_ResultShareServer` (mẫu ở `tests/test_prevention_result.py`) vào `_build`, mở rộng `_adversary_run` thu share từ result leaf. (b) Thêm trục kênh (metadata / result / cả hai) cho `eval_tau_grid`. (c) Sinh biến thể result trong `corpus.py` rồi chạy lại BUP. (d) Sửa bảng trạng thái §4.5.11 thành "điền-sau, cần viết code" | 4-6 giờ |
| E4 | **Latency không tái lập; báo cáo trích hai lượt chạy khác nhau** | Bảng 4.10 (4.06/4.63/5.99/8.38) so với `eval_summary.json` + `scalability.png` (7.61/8.21/10.32/17.18) - cùng máy, cùng code, lệch hơn 2x. §4.5.1 ghi Signal 1 = 3.0+-1.5 so với 4.52+-2.26 trong summary | (a) Chạy 5 lượt toàn sweep, báo mean + khoảng theo lượt thay vì một số trần. (b) Thêm quy ước vào §4.4.4: latency KHÔNG phải tỉ lệ nên không dùng Wilson, báo khoảng theo lượt và ghi rõ mức dao động quan sát được. (c) Đồng bộ hình với bảng | 1-2 giờ |
| E5 | **RQ3 đo được nhưng nằm ngoài khung chỉ số; truy vết tiêu chí - chỉ số mới đủ 2/6** | §4.5.6 có score_meta 0.5 -> 0.0 nhưng không ánh xạ vào K nào, cũng không vào T nào; §4.4.2 chỉ có K1<-O1 và K4<-O2 | (a) Thêm bảng truy vết O1..O2 và RQ1..RQ4 -> K1..K6 vào §4.4.2. (b) RQ3 gán vào K2 (bất biến không bị hại khi xếp tầng) hoặc tách thành K7. (c) Sửa gán O2: O2 (fail-closed) thuộc K2 chứ không phải K4 | 1 giờ |
| E6 | **Thiếu baseline tầm thường và thiếu BUP của baseline** | Bảng 4.6 không có hai điểm góc; BUP của baseline không-prevention chưa được báo | Hai điểm góc ĐÃ đo, chỉ cần trình bày: deny-all = (ASR 0, BUP 0.000) tại tau=0; deny-none = (ASR 1.0, BUP 1.000) ở arm vanilla. Thêm hai hàng vào Bảng 4.6 và 4.12, kèm dòng "BUP của baseline không-prevention = 1.000 theo cấu trúc vì họ không từ chối gì". Thêm: đo số round-trip thêm mỗi tool call do LCL | 1 giờ; round-trip thêm 2 giờ |
| E7 | **3/6 khía cạnh không có đối chứng** | Bảng 4.12: K2, K5, K6 ghi "không có đối chứng" | K5 lấp bằng E6. K2 so với deny-all. K6 ghi rõ "không khả thi trong phạm vi khóa luận" và hạ khỏi danh sách chỉ số chính cho nhất quán với việc nó không có ngưỡng và không có đối tác đánh đổi | 30 phút |
| E8 | **Wilson trên pooled n = 40 của ablation giả định cluster trao đổi được** | §4.4.4 in n = 40 làm số headline; bốn kịch bản không trao đổi được (canonical_hash khó hơn hẳn: SELECTIVE 0.25 rơi đúng vào nó) | (a) Nói rõ mẫu số là cluster (kịch bản x trial) và báo thêm CI trên trung bình của bốn trung bình kịch bản. (b) Nói rõ cái gì biến thiên giữa các trial: seed sinh cấu hình tấn công, không phải phương sai runtime | 1 giờ (`cluster_mean_ci` vào `metrics.py` + test) |
| E9 | **Lập luận bỏ precision dựa trên base rate chưa có số; thiếu chỉ số quy mô** | §4.4.3 nói "tỉ lệ nền cực thấp" mà không nêu giá trị; hệ quả của HC-FPR chưa nhân với quy mô | (a) Nêu base rate giả định và nguồn. (b) Thêm chỉ số "kỳ vọng số server bị cách ly oan trên 10.000" = 10000 x HC-FPR; với cận trên Wilson hiện tại là khoảng 760 | 1 giờ |
| E10 | **Nhất quán số liệu** | `roc.png` còn trong `results/figures/` dù `plot_roc` đã bỏ; ô K4 của Bảng 4.12 thiếu khoảng CI trong khi §4.4.4 hứa mọi tỉ lệ in kèm CI; Bảng 4.10 và §4.5.1 lệch summary | Xóa `roc.png`; thêm CI cho ô K4; đồng bộ Bảng 4.10 và §4.5.1 theo lượt chạy mới nhất | 30 phút |
| E11 | **Test-set contamination ở baseline S1** | `baselines.py` ghi `static_scan` được "hiệu chỉnh theo dữ liệu MCPTox thật", nhưng MCPTox **chính là** tập dùng để chấm điểm nó → hiệu chỉnh trên tập đánh giá | Hiệu chỉnh mẫu tĩnh trên **một nửa** MCPTox, chấm trên nửa còn lại, ghi phép chia vào Bảng 4.7; nếu không kịp chia thì nêu thẳng trong ô "mức tái lập" của S1 | 1 giờ |
| E12 | **Corpus lành chỉ có một nguồn thật** | `manifest.jsonl` 305 dòng có 3 giá trị `source_repo`, trong đó 2 là cùng repo `modelcontextprotocol/servers` (cộng bản archived), cộng 6 dòng do chúng tôi soạn — đa dạng nguồn = 1 | Nêu trong external validity (§4.7): mọi tuyên bố FPR chỉ suy rộng được trong phạm vi repo đó; hướng khắc phục là crawl registry (đã có ở §5.3) | 30 phút (ghi nhãn) |

**Thứ tự đề xuất (rẻ trước, và đóng được nhiều nhất trước):**

1. E10 + E7 + E6 hai hàng điểm góc (khoảng 2 giờ, thuần trình bày, đóng ba hạn chế).
2. E12 + E11 nhãn trung thực (khoảng 1,5 giờ; nếu chia tập MCPTox đầy đủ thì thêm 1 giờ).
3. E5 + E9 + E4 quy ước văn (khoảng 3 giờ, đóng phần truy vết và quy mô).
3. E1(a) nâng phát hiện lên trung tâm (30 phút, đổi khung kết luận).
4. E2 + E8 (1-2 giờ, củng cố K2 và K1 - hai chỉ số được chấm cao nhất).
5. E3 (4-6 giờ, viết code mới cho kênh result).
6. E1(b)(c) + E6 round-trip (4-6 giờ, đo mới).

**Ghi chú phạm vi:** E2 và E3 sửa `experiments/`, không đụng `detector/` `prevention/` `gateway/`, nên các bất biến ở ARCHITECTURE §5 không bị ảnh hưởng. E1(c) và E6 round-trip là ngoại lệ: chúng chạm vào cơ chế epoch và LCL.


## 13. KẾT QUẢ THI HÀNH E1-E10 (2026-09-21)

Trạng thái từng mục sau khi làm. Cột cuối ghi cái đã đo được hoặc lý do chưa làm.

| # | Trạng thái | KẾT QUẢ / ghi chú |
|---|---|---|
| E1 | ✅ ĐÃ LÀM | §4.6/4.5.8 nêu vùng định lý và vùng tiện ích KHÔNG giao nhau; đo được nguyên nhân: 15,75 root/server. §5.1 đổi đóng góp 4 thành "frontier + điều kiện chưa hội tụ". Còn lại: chưa đo frontier ở granularity epoch-theo-cụm-tác-vụ |
| E2 | ✅ ĐÃ LÀM | `_GRID_CELLS` thêm 3 spec $n>t$; lưới từ 15 lên **30 cell**, 15 cell có share dự trữ — violations vẫn 0 |
| E3 | ✅ ĐÃ LÀM | Trục kênh (metadata/result/both) end-to-end: **90 cell, violations = 0**. Detection mù với kênh result (score_meta 0.0). Ba mục điền-sau của §4.5.11 đóng |
| E4 | ✅ ĐÃ LÀM | `run_scalability(runs=3)` báo min–max qua lượt + `overhead_spread_x` (1.03–1.50×). Quy ước mới ở §4.4.4; Bảng 4.10 và §4.5.1 đồng bộ theo lượt mới |
| E5 | ✅ ĐÃ LÀM | Bảng truy vết O1/O2 + RQ1–RQ4 → K1–K6 ở §4.4.2. Sửa hai lỗi: O2 gán lại về K2 (không phải K4), RQ3 nay đứng ở K2 |
| E6 | ✅ ĐÃ LÀM | Hai hàng điểm góc (deny-all / deny-none) vào Bảng 4.6; BUP = 1.000 của baseline không-prevention vào Bảng 4.12; chi phí round-trip LCL đo được: 15,75 / 18,81 / 28,56 lượt resolver mỗi server theo kênh |
| E7 | ✅ ĐÃ LÀM | K5 nay có đối thủ thật; K2 so được với deny-all; **K6 hạ khỏi danh sách chỉ số chính** xuống chỉ số báo cáo (không ngưỡng, không đối tác đánh đổi, không bên để so) |
| E8 | ✅ ĐÃ LÀM, **và phát hiện thêm** | `cluster_bootstrap_ci` + `cluster_mean_ci` về `metrics.py`; Bảng 4.4 in khoảng MACRO. Phát hiện: với 4 cluster, **tăng trial KHÔNG thu hẹp khoảng** (STRICT vẫn [0,0]) — muốn thu hẹp phải tăng số KỊCH BẢN. Đã ghi thẳng ở §4.4.4 |
| E9 | ✅ ĐÃ LÀM (sửa một lần bịa) | `expected_false_isolations`: ~756 lượt cách ly oan / 10.000 server ở cận trên. Base rate: **không đo được** (chưa crawl registry) và đó chính là lý do precision không tính được |
| E10 | ✅ ĐÃ LÀM | Xoá `roc.png` mồ côi; CI vào ô K4 Bảng 4.12; Bảng 4.10 và §4.5.1 đồng bộ |

**Hai điều học được trong lúc làm, cả hai đều bác kỳ vọng ban đầu của kế hoạch:**

1. **E3: kỳ vọng "kênh result làm frontier dịch phải lần hai" là SAI.** Đo ra thì kênh result
   *thay thế* metadata không dịch frontier chút nào — nó chỉ chuyển chỗ tốn unit, số root mỗi server không đổi.
   Chỉ khi server vừa quảng cáo `_meta` vừa trả giá trị trong result (`both`) thì frontier mới dịch.
   Nếu không đo mà chép kỳ vọng vào bài thì đó là một kết luận sai.
2. **E8: tăng số trial hóa ra không mua được độ chính xác như tưởng.** Với cách đọc đúng theo cluster,
   khoảng chỉ phụ thuộc số cluster (4 kịch bản), không phụ thuộc số trial. Việc nâng lên 10 trial vẫn có ích
   (kiểm tra ổn định, bắt trial lỗi — `n_error` = 0) nhưng **không** thu hẹp khoảng, và báo cáo phải
   nói đúng như vậy thay vì trình bày nó như một cải thiện độ tin cậy.

**Hạn chế còn lại sau đợt này** (chưa đóng, cần biết khi bảo vệ):

- Số **kịch bản** ablation vẫn là 4 — đây mới là thứ giới hạn độ chính xác (E8).
- E1(c): frontier chưa đo ở granularity epoch-theo-cụm-tác-vụ, nên điều kiện để hệ thống dùng được vẫn là suy luận.
- Bảng đối chiứu chưa có cột **phủ kênh** (chỉ có cột phủ lớp tấn công).
- Base rate tần suất ShareLock trong hệ sinh thái vẫn chưa đo được (E9).
- Nhóm có mô hình (M3-nửa-LLM/M4) vẫn treo — cần Ollama. **M5 (stdio) đã bỏ có chủ định**, không phải
  việc còn treo: nó không trả lời RQ nào, và cấu hình được đánh giá của prototype là in-process.

## 14. Cập nhật harness 2026-09-28

Harness hiện thêm no-LLM gating, Wilson counts/CI cho tỷ lệ, fixed-ID ASR@3, encoding variants và synthetic TCR/ASE runner. Mục M-3 chỉ được coi là runner tổng hợp đã kiểm chứng, **không** benchmark reproduction. Chi tiết thực nghiệm mới ở [eval_runs.md](eval_runs.md) §5–§6.

Các nhận định cũ tại §10–§13 là lịch sử của lần rà soát 2026-09-21/22, không phải trạng thái hiện hành. Quy tắc hiện hành: `τ≥t` không bắt buộc attack success; theorem chỉ trong miền giả định covered. Precision benchmark không suy PPV triển khai nếu thiếu prevalence. Cluster bootstrap là descriptive theo giả định resampling; khoảng suy biến không chứng minh rủi ro bằng 0. BUP chỉ theo workload đo được.

---

## 14. BỔ SUNG 2026-09-22 — đóng các mục spec còn treo của eval_runs §4

| Mục | Sửa code | Test khóa | Docs |
|---|---|---|---|
| M-9 FPR `null` | `_ablation_benign_fpr_one_arm` trả `None` cho arm không detector; console dùng `_f()` | `test_fpr_is_none_for_arms_without_detector` | eval_runs §3; report Bảng 4.4 (`n/a`) |
| M-2 giao $(n>t)\times$channel | `build_prevention_summary`: `E_tau_grid_channels` chạy full `_GRID_CELLS×3` = 90 cell | `test_tau_grid_channels_covers_spare_share_x_result` | eval_runs §2.1; report §4.5.7/§4.5.11 (90 cell thật) |
| S7 ASR@3 | `asr_real_at3` + CI mỗi arm ablation; `asr_at_k` phát `FutureWarning` | `test_ablation_carries_asr_real_at3`, `test_asr_at_k_alias_warns_and_is_not_sink_asr` | eval_runs §5–§6 |
| T5 một nửa | `paraphrase_triggers.py` (tier A/B 8+8 mẫu) + `eval_t5_trigger_judge_tradeoff` (keyword luôn chạy, LLM gated); key `T5_trigger_judge_tradeoff` | `test_t5_paraphrase_tiers_have_designed_difficulty`, `test_t5_tradeoff_reports_recall_and_ms_without_ollama` | report §4.6.1 (T5 nửa-đo) |
| S2 tất định (M-1) | `eval_injecagent_baseline_recall` (tool_response, pair 1054, CI); key `S2_injecagent_baseline_recall` | `test_s2_injecagent_reports_pair_unit_with_ci` | report §4.5.9; eval_runs S2 |
| M-6 ma trận | `eval_concurrent` thêm `matrix` 4 ô `(4,4,1),(4,4,2),(3,5,1),(3,5,2)` | `test_concurrent_matrix_covers_spare_and_tau` | eval_runs §2.1 |
| M-10 split-half | `static_scan_split_half` trong `P1_layer0_mcptox` | `test_mcptox_split_half_present` | report §4.5.9 |
| M-4 cột tái lập | — (trình bày) | — | report §4.5.9 bảng mức tái lập |

M3/M4 đã có runner và checkpoint, nhưng live LLM evidence chưa đầy đủ; không đánh dấu completed nếu chưa có valid provider responses.