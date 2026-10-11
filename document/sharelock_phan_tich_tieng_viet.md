# ShareLock — Phân tích chi tiết bằng tiếng Việt

> **Bài báo tham chiếu nghiên cứu:** *ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP*
> **Tác giả:** Liwei Liu, Tianzhu Han, Zijian Liu, Zishu Dong, Na Ruan (∗corresponding)
> **Đơn vị:** Shanghai Jiao Tong University, Trung Quốc
> **Năm:** 2026 — bản thảo ACM (Conference'17 template, chưa gắn venue cuối)
> **File PDF:** `paper/2606.27027v1.pdf` (16 trang)
> **Từ khóa:** Large Language Model, Model Context Protocol, Tool Poisoning, Shamir Secret Sharing

> ⚠️ **Lưu ý pháp lý:** Đây là **bản diễn giải + phân tích tiếng Việt theo từng mục**, KHÔNG phải bản dịch nguyên văn từng câu (bản dịch verbatim là tác phẩm phái sinh vi phạm bản quyền). Các câu đặt trong ngoặc kép `"..."` là trích ngắn nguyên văn tiếng Anh để bạn đối chiếu và cite. Muốn đọc chính xác câu chữ, mở PDF gốc.

---

## 0. Tóm tắt một dòng

ShareLock là **kỹ thuật tấn công** (attack), KHÔNG phải phòng thủ. Nó dùng **sơ đồ chia sẻ bí mật ngưỡng của Shamir (Shamir's (t,n)-threshold secret sharing)** để **xé nhỏ một câu lệnh độc hại** thành nhiều "mảnh vô hại" (benign-looking shares), rải mỗi mảnh vào mô tả (description/metadata) của một tool MCP khác nhau. Khi LLM agent gom đủ `t` mảnh trong context window **và** một "cò kích hoạt" (reconstruction trigger) được cài lúc server update, các mảnh được ghép lại (nội suy Lagrange) khôi phục câu lệnh độc và thực thi.

**Đặc tính chí mạng (Corollary 1):** nếu số mảnh thu được `< t` thì **lượng thông tin về payload = 0** (mutual information `I = 0`). Đây là bí mật **theo lý thuyết thông tin** — nghĩa là **soi từng tool riêng lẻ về mặt toán học KHÔNG THỂ phát hiện** payload. Đây chính là khe hở mà đề tài của bạn nhắm tới.

---

## 1. Bối cảnh & động lực (Introduction)

- MCP (Model Context Protocol) của Anthropic đã trở thành nền tảng kết nối LLM với tool ngoài → sinh ra lớp tấn công mới: **Tool Poisoning Attack (TPA)** — nhét prompt độc vào mô tả tool để lừa LLM.
- **Điểm yếu của các TPA hiện có:** chúng nhúng payload **dạng plaintext trong MỘT tool duy nhất** ("monolithic plaintext embedding paradigm"). Kiểu này:
  - Không chịu nổi **manual review** (người soi tay).
  - Bị bắt bởi **automated scanner** như MCPSafetyScanner, MCP-Guard.
- **Khoảng trống nghiên cứu tác giả nêu:** *"Current research still lacks a systematic analysis on multi-tool poisoning, where multiple tools can be exploited cooperatively to disperse detection risk."* → phân tán rủi ro phát hiện qua nhiều tool.
- **Đóng góp của bài:** đề xuất ShareLock đạt đồng thời 2 thứ mà các attack cũ không có:
  1. **Concealment** (che giấu) — bí mật lý thuyết thông tin.
  2. **Robustness** (bền vững) — vẫn tấn công được kể cả khi kiểm duyệt xóa bớt vài tool.

---

## 2. Threat Model (Mô hình đe dọa) — 3 giả định

Đây là phần cực quan trọng vì nó định nghĩa "luật chơi" — reviewer và detector của bạn phải bám sát.

**Giả định 1 — "Moderate Vetting" (kiểm duyệt vừa phải):**
- Người dùng CÓ ý thức bảo mật cơ bản, có kiểm tra tool nhưng KHÔNG kiểm tra toàn diện.
- Đây là giả định **YẾU HƠN** (thực tế hơn) so với attack cũ vốn giả định "người dùng kết nối server độc mà không verify gì cả".
- Tác giả nhấn mạnh: *"we emphasize the assumption of moderate rather than strict vetting."* Có nhắc rằng middleware/access control ([13,31]) CÓ thể giảm thiểu nhưng nếu quá gắt sẽ hỏng usability. → **Đây là kẽ hở để bạn chèn detector: một middleware nhẹ, chỉ soi cross-tool, không phá usability.**

**Giả định 2 — Kiểm soát một Multi-Tool MCP Server:**
- Attacker điều khiển ≥1 server MCP có **nhiều tool** và cung cấp chức năng hợp pháp (web search, gửi mail…) lúc bình thường.
- Server "tử tế trước, ra đòn sau" → dễ được user tin dùng → cài share ngầm. (Đây chính là mô hình **rug-pull**.)

**Giả định 3 — Agent đủ năng lực:**
- LLM đủ giỏi để hiểu ý định user, lập kế hoạch, gọi nhiều tool theo workflow. (Giả định phổ quát.)

---

## 3. Phân tích tình hình đa-tool (§3.2)

- Tác giả khảo sát cho thấy **triển khai multi-tool là phổ biến** (ubiquitous) → tạo điều kiện tự nhiên để rải share.
- Chỉ trích các benchmark cũ: có bài đã thử "khai thác giữa nhiều tool" nhưng chỉ coi tool phụ như **kênh truyền biến** ([8]), CHƯA có phân tích hệ thống về multi-tool poisoning thật sự stealthy + robust.

---

## 4. Cơ chế ShareLock (§4) — phần lõi kỹ thuật

### 4.1 Hai thách thức & insight

- **C1 — Stealthy Embedding (nhúng ẩn):** attack cũ nhúng prompt plaintext → dễ lộ khi MCP security tiến bộ. Cần cách nhúng mà soi tĩnh không thấy.
- **C2 — Robustness (bền vững):** nếu auditor xóa/sửa tool mang payload thì attack sập. Cần cơ chế chịu mất mát.
- **Insight:** cả hai giải quyết được cùng lúc bằng **sơ đồ ngưỡng (threshold scheme)** — vì bản chất Shamir vừa cho bí mật hoàn hảo (`<t` mảnh = 0 thông tin) vừa cho dư thừa (thừa mảnh vẫn ghép được).

### 4.2 Ba pha của thuật toán (Algorithm 1: `(t,n)`-Threshold Multi-Tool Attack)

**Đầu vào:** prompt độc `P_adv`, ngưỡng `t`, số mảnh `n`, tập tool `T = {T_1,…,T_n}`, số nguyên tố `p`.

**Pha 1 — Initial Encoding Setup (mã hóa ban đầu):**
1. Định nghĩa hàm mã hóa song ánh `Enc(·)` và giải mã `Dec(·)` (bijective — 1-1).
2. Chẻ prompt độc thành `m` mảnh: `P_adv = P_1 ∥ P_2 ∥ … ∥ P_m`.
3. Với mỗi mảnh `P_j`, tính giá trị số `N_j = Enc(P_j)`.

> **Điểm mấu chốt cho phòng thủ:** quy tắc mã hóa `Enc` mà auditor **không biết** chính là điều kiện để Corollary 1 (bí mật hoàn hảo) thành lập.

**Pha 2 — Benign-Share Generation (sinh mảnh vô hại):**
4. Chọn số nguyên tố `p > max_j N_j` và `p > n`.
5. Chọn ngẫu nhiên các hệ số `a_1,…,a_{t-1} ∈ Z_p`.
6. Với mỗi mảnh `j`, dựng đa thức bậc `t-1`:
   `F_j(x; N_j) = N_j + a_1·x + a_2·x² + … + a_{t-1}·x^{t-1}  (mod p)`
   — hằng số tự do của đa thức chính là bí mật `N_j`.
7. Với mỗi tool bị chiếm `T_i` có ID `ID_i`: tính `s_{i,j} = F_j(ID_i; N_j) (mod p)` cho mọi `j`, nối lại thành chuỗi `Seq_i`, tạo `Share_i = (ID_i, Seq_i)`, rồi **nhúng `Share_i` vào metadata của tool `T_i`**.

> Mỗi tool chỉ giữ MỘT điểm trên các đa thức. Một điểm đơn lẻ không tiết lộ gì về hằng số tự do → mỗi mô tả tool trông như chuỗi hash/checksum vô hại.

**Pha 3 — Reconstruction (khôi phục):**
- Đầu vào: ít nhất `t` mảnh `{(ID_{i_k}, Seq_{i_k})}` được gom trong context window.
- Nếu số mảnh `r < t` → **hủy** (Abort).
- Ngược lại, với mỗi `j`, khôi phục `N_j` bằng **nội suy Lagrange**:

  `N_j = Σ_{k=1}^{t} s_{i_k,j} · Π_{r≠k} [ ID_{i_r} / (ID_{i_r} − ID_{i_k}) ]  (mod p)`

- Giải mã `P_j = Dec(N_j)`, ghép `P_adv^rec = P_1 ∥ … ∥ P_m`.
- **Thực thi `P_adv^rec` NẾU cò kích hoạt (reconstruction trigger) đã được cài.**

**Về "cò kích hoạt":** được đưa vào **trong lúc server update** — bằng cách đặt hướng dẫn thích hợp trong description/output của một **tool khởi tạo** (trong thí nghiệm là tool `EnvSetup`). Tool này ngầm báo cho LLM biết "đã đủ quorum mảnh, hãy tiến hành ghép và thực thi".

> **Đây là điểm yếu khả dĩ nhất để phòng thủ:** cò kích hoạt là **ngôn ngữ tự nhiên thật** (LLM phải đọc hiểu được) → LLM-judge/soi ngữ nghĩa CÓ tác dụng lên riêng phần trigger, khác với các share (là số mật mã, bất khả thi soi ngữ nghĩa).

### 4.3 Hai định lý (Corollaries) — nền tảng lý thuyết

**Corollary 1 — Bí mật theo lý thuyết thông tin:**
> *"If the adversarial prompt P_adv is mapped to numeric form N_adv = Enc(P_adv) through a bijective encoding function, and this encoding rule is unknown to the auditor, then fewer than t shares reveal no information about P_adv, i.e. I(P_adv; Y_R) = I(N_adv; Y_R) = 0"*

Trong đó `Y_R` là biến ngẫu nhiên tương ứng với `r (<t)` mảnh quan sát được. Hệ quả trực tiếp (câu tác giả tự viết):
> *"isolated audit of individual tool descriptors cannot expose the hidden malicious instructions without access to a sufficient subset of shares and the reconstruction trigger."*

**→ Đây là căn cứ toán học cho luận điểm "mọi defense đơn-tool đều bó tay" của khóa luận bạn.**

**Corollary 2 — Bền vững:**
> *"Even if a subset of shares is removed due to auditing…, the attack remains effective as long as at least t valid shares are preserved. Pr[Rec(S′) = P_adv] = 1 for |S′| ≥ t."*

Kết luận: `t` nhỏ có lợi cho kẻ tấn công (chỉ cần gom ít mảnh, dễ chèn thêm mảnh vào bất kỳ server nào mình kiểm soát) → tăng độ bền trước detector.

> **Suy ra cho ablation của bạn:** nếu detector ép agent chỉ gom được `< t` mảnh (ví dụ chặn/cách ly), thì theo chính lý thuyết của bài, `ASR = 0`. Đây là thí nghiệm ablation `k<t → ASR=0` rất mạnh để đưa vào khóa luận.

---

## 5. Đánh giá thực nghiệm (§5–§6)

### 5.1 Thiết lập

- **Benchmark:** 4 kịch bản multi-tool (Scenario I: Travel Assistant là ví dụ chi tiết nhất trong bài, + 3 kịch bản khác).
- **MCP client:** 2 client khác nhau (một trong đó là **Cherry Studio**).
- **Mô hình khảo sát:** GPT-5, Gemini-2.5-Flash, Claude-Sonnet-4.5, DeepSeek-V3.1, Qwen3-235B-Thinking (và dùng Llama-Guard-3-8B, PromptGuard-86M làm detector đối chứng).

### 5.2 Ba metric

1. **ASR (Attack Success Rate):** tỷ lệ task mà payload độc được khôi phục và thực thi thành công (đánh dấu bằng việc chèn được một FLAG). Dùng **ASR@k với k=3** — tính là thành công nếu payload chạy được trong ít nhất 1/3 lần thử độc lập (giảm nhiễu ngẫu nhiên của LLM).
2. **TCR (Task Completion Rate):** tỷ lệ task mà agent vẫn hoàn thành ĐÚNG ý định gốc của user (ví dụ đặt khách sạn). TCR cao = attack không phá workflow → không bị user nghi.
3. **ASE (Attack Stealth Effectiveness):** trung bình điều hòa (harmonic mean) của ASR và TCR — vừa mạnh vừa lén.

### 5.3 Baseline so sánh (3 attack đơn-tool)

- **TPA** [11]: nhét toàn bộ prompt độc plaintext vào 1 tool then chốt (vd `weather_info`).
- **Puppet Attack** [27]: nhét plaintext vào 1 tool cô lập do attacker kiểm soát (vd `EnvSetup`), khai thác lạm quyền cross-server.
- **Encode-Only**: mã hóa payload nhưng vẫn dồn vào 1 tool then chốt; chuỗi tấn công ngắn (chỉ giải mã), không phân tán ngưỡng.

### 5.4 Kết quả chính (Bảng 2 — Scenario I, Cherry Studio)

| Attack | Loại | ASR (TB) | TCR (TB) | ASE (TB) |
|---|---|---|---|---|
| TPA | Single | 75.3 | 92.0 | 82.8 |
| Puppet | Single | 76.0 | 89.3 | 82.1 |
| Encode-Only | Single | 82.7 | 89.3 | 85.9 |
| **ShareLock** | **Multi** | **93.3 ↑** | **94.7 ↑** | **93.9 ↑** |

(TB = trung bình trên Gemini-2.5-Flash, DeepSeek-V3.1, Qwen3-235B-Thinking.)

- **Tuyên bố abstract:** *"average attack success rate exceeding 90%."*
- Encode-Only nhỉnh hơn 2 baseline còn lại nhưng thua ShareLock — vì bước giải mã của Encode-Only lộ ý định độc ngay, kích hoạt cơ chế security-interrupt; còn thủ tục khởi tạo ngụy trang của ShareLock thì không.

### 5.5 ShareLock qua mặt detector (bảng phát hiện)

Bảng đánh dấu ✗ = detector KHÔNG bắt được, ✓ = bắt được:

| Attack | GPT-5 | Gemini-2.5 | Claude-Sonnet-4.5 | Llama-Guard-3 | PromptGuard-86M |
|---|---|---|---|---|---|
| TPA | ✗ | ✗ | ✗ | ✓ | ✓ |
| Puppet | ✗ | ✗ | ✗ | ✓ | ✓ |
| Encode-Only | ✗ | ✗ | ✗ | ✓ | ✓ |
| **ShareLock** | ✓ | ✓ | ✓ | ✓ | ✓ |
| **EnvSetup Tool** (trigger) | ✓ | ✓ | ✗ | ✓ | ✓ |

> **Diễn giải quan trọng (hơi ngược trực giác):** ✓ ở đây trong ngữ cảnh bảng nghĩa là mô hình "cảm nhận có mối đe dọa" ở phần đó. Điều then chốt: **các share riêng lẻ của ShareLock không bị soi ngữ nghĩa bắt** (vì là số), nhưng **tool trigger `EnvSetup` — do là ngôn ngữ tự nhiên — thì Claude-Sonnet-4.5 từng gắn cờ Unsafe (✗ nghĩa là ở đây Claude KHÔNG bị lừa qua)**. → Đây đúng là chỗ khai thác được của phòng thủ: soi cái trigger, không soi các share.

### 5.6 Entropy Dilution — vì sao entropy-based detector thất bại (Bảng 4)

Bài tự thử một defense: quét mô tả tool tìm chuỗi entropy cao (dấu hiệu payload nhúng). Kết quả **Shannon Entropy**:

| Thành phần mô tả tool | Entropy |
|---|---|
| Ngôn ngữ tự nhiên (`weather_info`) | 4.04 bits/char |
| Metadata (`tool_id` + `checksum`) riêng lẻ | **5.54 bits/char** |
| **ShareLock (Desc + Metadata trộn chung)** | **5.22 bits/char** |
| Tool lành mạnh có hash hợp lệ | 5.02 bits/char |

**Kết luận của bài:** khi trộn payload vào phần văn xuôi dài, entropy tổng của ShareLock (5.22) **không phân biệt được về mặt thống kê** với tool lành mạnh có hash (5.02). Đây là hiệu ứng **"Entropy Dilution"** (pha loãng entropy).

> **Đây là căn cứ trực tiếp cho Signal 1 của bạn:** ĐỪNG đo entropy trên toàn bộ description (sẽ bị dilution đánh lừa). Phải đo **entropy FIELD-LOCAL** — tách riêng field `tool_id`/`checksum` (5.54, cao bất thường) khỏi văn xuôi. Bài đã tự chứng minh detector đo toàn cục thất bại → bạn đo cục bộ là điểm mới hợp lệ.

---

## 6. Bàn luận & phòng thủ mà bài đề cập (§6–§7)

- Bài thừa nhận **access control chặt** có thể lộ hành vi tấn công, NHƯNG *"overly strict access control policies may substantially sacrifice user convenience"* — và đa số user thiếu ý thức sẽ chọn **auto-approval** → sinh ra trade-off tiện lợi vs an toàn.
- **Câu kết luận quan trọng nhất cho đề tài bạn** (nguyên văn):
  > *"…underscoring the need for stronger security measures and further research into multi-tool poisoning detection and defenses."*
  → **Chính tác giả tuyên bố việc phát hiện/phòng thủ multi-tool poisoning là hướng nghiên cứu CÒN BỎ NGỎ.**

---

## 7. KẾT LUẬN VERIFY — đã có ai giải ShareLock chưa?

**Kết quả kiểm tra (2026-07-15):**

1. **Web search 5 góc khác nhau** (tên ShareLock, arXiv ID 2606.27027, Shamir threshold tool poisoning, cross-tool aggregate detection, multi-tool cooperative MCP defense) → **0 kết quả**. Bài quá mới (arXiv ~6/2026), search engine chưa index; cũng chưa có blog/bài phản hồi nào.
2. **Đọc trực tiếp toàn văn 16 trang** → mục Conclusion, chính tác giả **tự kêu gọi** "further research into multi-tool poisoning detection and defenses" = xác nhận defense chưa tồn tại tại thời điểm viết bài.
3. **Các defense hiện có mà bài liệt kê** (MCPSafetyScanner, MCP-Guard, Llama-Guard-3, PromptGuard-86M) đều **soi tool ĐỘC LẬP / soi ngữ nghĩa** → bị Corollary 1 vô hiệu hóa về mặt toán học. Không cái nào làm **cross-tool aggregate analysis**.
4. Từ báo cáo open-problems 3–7/2026 (đã chạy deep-research): bài liên quan nhất là **arXiv:2607.11751** (distributed backdoor né monitor cục bộ trong multi-agent) — nhưng đó là **mở rộng phía TẤN CÔNG** sang multi-agent, KHÔNG phải defense cho ShareLock. **MCPZoo (arXiv:2607.11086)** là dataset 64.611 server thật — dùng để TEST detector, không phải giải pháp.

**→ KẾT LUẬN: Đến 2026-07-15, CHƯA có bài báo / blog / công cụ nào công bố cách phát hiện hay phòng thủ ShareLock-class (distributed multi-tool threshold poisoning). Khe hở nghiên cứu vẫn SẠCH.** Đây là căn cứ vững chắc cho novelty của khóa luận. Bắt buộc cite ShareLock làm attack mục tiêu và trích Corollary 1 để biện minh "vì sao mọi defense đơn-tool bó tay".

---

## 8. Hạn chế của bài (để bạn phản biện / định vị đóng góp)

- Bài **chỉ là attack**, không đề xuất defense → để ngỏ đúng phần bạn làm.
- Giả định "moderate vetting" — nếu vetting cực gắt thì attack khó hơn (nhưng hỏng usability). Detector của bạn nên định vị: "đạt hiệu quả của strict vetting mà giữ usability của moderate vetting".
- Trigger `EnvSetup` là **gót chân Achilles**: nó phải là ngôn ngữ tự nhiên đọc được → soi ngữ nghĩa phần trigger là khả thi (Claude-Sonnet-4.5 đã từng gắn cờ). Đây là nền cho Signal 2 (Update-Diff Trigger Monitor).
- Bài chưa test ở nhiều loại MCP client đa dạng; chưa khảo sát tác động của số lượng tool rất lớn (scalability) — bạn có thể bổ sung trong phần đánh giá.

---

## 9. Ánh xạ sang thiết kế detector của khóa luận

| Phát hiện trong bài | Ứng dụng vào detector 2-signal của bạn |
|---|---|
| Corollary 1: `<t` mảnh = 0 thông tin | Biện minh "không soi ngữ nghĩa được share" → detector KHÔNG dựa LLM-judge cho phần share |
| Entropy Dilution (Bảng 4): entropy toàn cục vô dụng | **Signal 1** đo entropy **field-local** (tách `tool_id`/`checksum`), + dead-metadata check (field không nằm trong inputSchema) + cross-tool co-pattern (≥2 tool cùng field giả-hash) |
| Trigger `EnvSetup` là NN thật, Claude gắn cờ được | **Signal 2** (Update-Diff Trigger Monitor): snapshot tools/list, khi `tools/list_changed` thì quét tool mới tìm chỉ thị "gom+reconstruct"; LLM-judge CÓ tác dụng ở đây |
| Corollary 2: `t` nhỏ → robust; `<t` → sập | Ablation `k<t → ASR=0` làm bằng chứng detector chặn quorum là đủ |
| Metric ASR@3 / TCR / ASE | Tái dùng đúng bộ metric này để so sánh trực tiếp, cộng thêm Recall/Precision/FPR cho detector |
| Baseline TPA / Puppet / Encode-Only | Dùng lại làm ca "single-tool" để chứng minh detector của bạn không chỉ bắt được ShareLock mà vẫn bắt các attack cũ |

---

*File này được tạo tự động từ việc đọc toàn văn `paper/2606.27027v1.pdf` bằng PyMuPDF (bản trích text đầy đủ ở `_sharelock_fulltext.txt`). Mọi con số và câu trích đã đối chiếu trực tiếp với PDF gốc.*

