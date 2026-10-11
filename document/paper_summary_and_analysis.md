# BÁO CÁO TÓM TẮT & PHÂN TÍCH CHUYÊN SÂU 20 BÀI BÁO KHOA HỌC THỰC TẾ

> **ĐỌC TRƯỚC — file này có HAI phần khác vai:**
>
> - **NHÓM 1–5 (mục 1–146): related-work notes** — tóm tắt 20 bài, còn dùng được làm nền cho
>   Ch.2 của [report_main.md](report_main.md) (§2.5 tổng quan phòng thủ).
> - **Mục "4. TỔNG KẾT — định hướng đề tài" (từ dòng ~148): HƯỚNG ĐÃ BỊ BỎ.** Đề xuất
>   "MCP Secure Gateway" (taint tracking + honeytools + dynamic session firewall, mục tiêu
>   <15ms) là hướng khảo sát ban đầu, **không phải** đề tài hiện tại. Đề tài chốt là phòng ngừa
>   tấn công phân mảnh ShareLock — xem [report_main.md](report_main.md) và
>   [ARCHITECTURE.md](ARCHITECTURE.md). Phần này chỉ còn giá trị như dấu vết khảo sát, **không
>   dùng để định hướng công việc**.

---

## NHÓM 1: ĐO LƯỜNG RỦI RO, TẤN CÔNG & BENCHMARK (7 bài PDF)

### 1. Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection
*   **Vấn đề giải quyết:** Nghiên cứu đầu tiên chứng minh và đặt nền móng cho tấn công **Indirect Prompt Injection (IPI)**. Khi mô hình LLM tự động đọc các tài liệu ngoại vi (email, website), kẻ tấn công có thể chèn mã độc vào tài liệu đó để điều khiển LLM thực thi hành động ngoài ý muốn.
*   **Khía cạnh bài toán:** Định nghĩa bề mặt tấn công IPI (Attack Surface).
*   **Kiến trúc/Mô hình:** Tác giả thử nghiệm trên các chatbot thực tế (như ChatGPT, Bing Chat) để chứng minh LLM coi dữ liệu đầu vào (data) là chỉ thị (instruction).
*   **Hạn chế:** Chỉ dừng lại ở mức mô tả tấn công và cảnh báo lỗ hổng, chưa đề xuất được giải pháp phòng thủ triệt để ở tầng giao thức.

### 2. BIPIA: Benchmarking Indirect Prompt Injection Attacks on LLMs
*   **Vấn đề giải quyết:** Xây dựng một bộ Benchmark có tên là **BIPIA** nhằm đo lường khả năng chống chịu tấn công IPI của các mô hình LLM trên 2 tác vụ phổ biến: tóm tắt văn bản và trả lời câu hỏi.
*   **Khía cạnh bài toán:** Benchmark và Đo lường độ an toàn (Evaluation Metrics).
*   **Kiến trúc/Mô hình:** Sử dụng phương pháp chèn prompt độc hại vào văn bản lành tính theo nhiều vị trí (đầu, giữa, cuối) và định dạng (văn bản thường, XML, Markdown) để kiểm tra mức độ "dính bẫy" của LLM.
*   **Hạn chế:** Chỉ đánh giá trên các tác vụ LLM đơn giản dạng Text-in/Text-out, chưa kiểm tra trên hệ thống Agentic phức tạp có gọi Tool qua MCP.

### 3. InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents
*   **Vấn đề giải quyết:** Đo lường lỗ hổng IPI trong hệ thống Agent có khả năng gọi công cụ (Tool-use). Kẻ tấn công lợi dụng dữ liệu để lừa LLM gọi các Tool phá hoại (ví dụ: `delete_email`, `execute_code`).
*   **Khía cạnh bài toán:** Benchmark chuyên biệt cho Agent gọi Tool.
*   **Kiến trúc/Mô hình:** Xây dựng **1.054 test cases** mô phỏng luồng ReAct của Agent. Baseline đo được ASR (Attack Success Rate) lên đến **24% - 42%** trên các mô hình mạnh như GPT-4.
*   **Hạn chế:** Chỉ cung cấp dữ liệu thử nghiệm tĩnh (offline dataset), không có cơ chế chặn trực tiếp (runtime protection).

### 4. MCPTox: Benchmarking Tool Poisoning Attacks in Model Context Protocol Ecosystems
*   **Vấn đề giải quyết:** Đánh giá rủi ro an ninh trong hệ sinh thái **Model Context Protocol (MCP)** mới của Anthropic. Bài báo tập trung vào lỗ hổng **Tool Poisoning** (MCP Server trả về mô tả tool chứa mã độc để lừa Agent thực thi).
*   **Khía cạnh bài toán:** Bảo mật giao thức MCP.
*   **Kiến trúc/Mô hình:** Thử nghiệm diện rộng trên **45 Live MCP Servers, 353 Tools, 1.312 test cases**. Đánh giá ASR của o1-mini (72.8%), Phi-4 (70.2%) và GPT-4o-mini (61.8%).
*   **Hạn chế:** Chưa đề xuất giải pháp phòng vệ tự động, chỉ dừng lại ở phân tích lỗ hổng của chuẩn giao thức MCP hiện hành.

### 5. ToolHijacker: Prompt Injection Attack to Tool Selection in LLM Agents
*   **Vấn đề giải quyết:** Tấn công "no-box" (không cần biết kiến trúc bên trong LLM) nhắm trực tiếp vào giai đoạn **chọn công cụ (Tool Selection)** của Agent.
*   **Khía cạnh bài toán:** Tấn công thích ứng làm chệch hướng gọi Tool.
*   **Kiến trúc/Mô hình:** Sử dụng thuật toán tối ưu hóa không cần gradient để tạo ra các payload prompt khiến LLM chọn nhầm tool độc hại nhưng vẫn trông có vẻ hợp lệ đối với các bộ lọc thông thường. Bypass thành công hệ thống phòng thủ StruQ (99.6% ASR) và SecAlign (84.6%).
*   **Hạn chế:** Chứng minh rằng các giải pháp phòng thủ tĩnh dựa trên định dạng (StruQ) hoặc fine-tune (SecAlign) hoàn toàn bị khắc chế bởi attacker thích ứng.

### 6. Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents
*   **Vấn đề giải quyết:** Chứng minh rằng nếu kẻ tấn công biết trước (adaptive) cơ chế phòng thủ thì **mọi bộ lọc hiện hành đều bị vượt qua**.
*   **Khía cạnh bài toán:** Đo lường độ vững chãi của các giải pháp phòng thủ (Adversarial Robustness).
*   **Kiến trúc/Mô hình:** Tác giả thử nghiệm vượt qua 8 cơ chế phòng thủ phổ biến (bao gồm LLM-Judge, Perplexity, Regex). Kết quả: ASR của kẻ tấn công luôn đạt **trên 50%**.
*   **Hạn chế:** Đưa ra tin buồn cho giới nghiên cứu: các giải pháp lọc tĩnh (Regex) hay dùng LLM Judge đơn giản là không đủ an toàn.

### 7. The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections
*   **Vấn đề giải quyết:** Tiếp tục củng cố lý thuyết "Kẻ tấn công đi sau". Trận chiến bảo mật LLM là cuộc chơi thích ứng, nơi các giải pháp phòng thủ tĩnh/bảo thủ luôn có điểm yếu logic.
*   **Khía cạnh bài toán:** Adversarial Evaluation.
*   **Kiến trúc/Mô hình:** Tác giả mô phỏng một vòng lặp: Phòng thủ nâng cấp -> Tấn công tối ưu hóa lại prompt -> Bypassed.
*   **Hạn chế:** Khẳng định không thể có giải pháp an toàn tuyệt đối nếu chỉ đứng ở tầng "lọc ngữ nghĩa văn bản" (prompt filter).

---

## NHÓM 2: PHÒNG THỦ CẤP MẠNG, PROXY & GATEWAY CHO MCP (4 bài PDF)

### 8. Securing the Tool Layer: Runtime Security Framework for MCP (ShieldMCP)
*   **Vấn đề giải quyết:** Ngăn chặn Indirect Prompt Injection và Tool Poisoning tại ranh giới cuộc gọi công cụ của giao thức MCP.
*   **Khía cạnh bài toán:** Middleware Security Gateway (Đối thủ trực tiếp).
*   **Kiến trúc/Mô hình:** Xây dựng một **Runtime Interception Proxy** chạy giữa Client và MCP Server. Khi phát hiện yêu cầu gọi tool, proxy thực hiện phân tích cú pháp tĩnh và kiểm tra ngữ nghĩa thông qua mô hình LLM nhỏ để quyết định chặn/cho phép. Đạt latency trung bình **< 120ms**.
*   **Hạn chế:** Latency 120ms vẫn là quá cao cho các hệ thống Real-time và chi phí gọi LLM phụ trợ rất tốn kém.

### 9. ShieldNet: Network-Level Guardrails for MCP Deployments
*   **Vấn đề giải quyết:** Chống đầu độc chuỗi cung ứng công cụ (Tool Poisoning) trong môi trường mạng doanh nghiệp.
*   **Khía cạnh bài toán:** Giám sát mạng MITM (Man-in-the-Middle).
*   **Kiến trúc/Mô hình:** Sử dụng một proxy mạng giám sát trực tiếp các gói tin JSON-RPC. ShieldNet dùng một mô hình ngôn ngữ nhỏ được tinh chỉnh (Qwen3-0.6B) chạy cục bộ tại Proxy để phân tích nhanh ý định (intent extractor) của luồng công cụ.
*   **Hạn chế:** Yêu cầu tài nguyên tính toán cục bộ để chạy Qwen3 và có tỷ lệ chặn nhầm (False Positive) cao khi Agent thực hiện các tác vụ phức tạp.

### 10. MCPShield: A 4-Layer Security Architecture for Model Context Protocol
*   **Vấn đề giải quyết:** Xây dựng kiến trúc bảo vệ toàn diện 4 tầng cho MCP.
*   **Khía cạnh bài toán:** Khung bảo mật giao thức (Security Architecture).
*   **Kiến trúc/Mô hình:** Gồm 4 lớp: (1) Capability Access Control (Android-style), (2) Cryptographic Attestation (Xác thực chữ ký số của MCP Server), (3) Taint Tracking (Theo vết luồng dữ liệu), (4) Runtime Policy Engine.
*   **Hạn chế:** Thiết kế lý thuyết cực kỳ đồ sộ nhưng cài đặt thực tế phức tạp, gây trễ hệ thống đáng kể và khó tương thích với các server MCP bên thứ ba không hỗ trợ ký số.

### 11. MCP-Guard: Multi-Stage Defense-in-Depth for MCP
*   **Vấn đề giải quyết:** Phòng thủ chiều sâu ngăn chặn leo thang đặc quyền thông qua MCP.
*   **Khía cạnh bài toán:** Multi-stage Guardrails.
*   **Kiến trúc/Mô hình:** Pipeline gồm 3 giai đoạn: (1) Quét schema tĩnh, (2) Dùng mô hình Embedding (E5) đo độ tương đồng ngữ nghĩa để phát hiện bất thường, (3) LLM-as-a-Judge đánh giá cuối cùng.
*   **Hạn chế:** Chi phí API cực kỳ lớn và độ trễ tích lũy qua 3 tầng phân tích khiến trải nghiệm người dùng bị giảm sút.

---

## NHÓM 3: THEO VẾT LUỒNG DỮ LIỆU - TAINT TRACKING (2 bài PDF)

### 12. TaintP2X: Detecting Taint-Style Prompt-to-Anything Injection Vulnerabilities in LLM-Integrated Applications
*   **Vấn đề giải quyết:** Phát hiện các lỗ hổng rò rỉ dữ liệu (Prompt-to-Anything) do Agent nhận dữ liệu bẩn rồi chuyển vào các Tool nhạy cảm.
*   **Khía cạnh bài toán:** Taint Analysis (Quét lỗ hổng tĩnh).
*   **Kiến trúc/Mô hình:** Áp dụng phương pháp phân tích luồng thông tin tĩnh (**Static Data-Flow Analysis**) trên mã nguồn Python của ứng dụng LLM Agent để vẽ đồ thị Source-to-Sink.
*   **Hạn chế:** Chỉ chạy offline trước khi deploy (Static Analysis), không thể ngăn chặn các cuộc tấn công phát sinh động trong thời gian chạy (runtime injection).

### 13. Ghost in the Agent: Redefining Information Flow Tracking for LLM Agents (NeuroTaint)
*   **Vấn đề giải quyết:** Theo dõi luồng thông tin ngữ nghĩa (Semantic Information Flow) đi qua "hộp đen" LLM. Khác với code thường truyền qua địa chỉ nhớ, LLM truyền thông tin qua paraphrase (viết lại) và causal influence (ảnh hưởng quyết định).
*   **Khía cạnh bài toán:** Dynamic Taint Tracking chuyên sâu cho LLM.
*   **Kiến trúc/Mô hình:** Xây dựng **Dynamic Context Provenance Graph (DCPG)**. Sử dụng 2 bộ phân tích:
    1. *Hybrid Semantic Tracker:* Dùng canaries (mã UUID sinh ngẫu nhiên chèn vào source) + Sentence Embeddings (all-MiniLM-L6-v2) để phát hiện dữ liệu nguồn bị paraphrase.
    2. *Sink-Driven Causal Analyzer:* Chạy thử nghiệm phản thực tế (counterfactual analysis) bằng cách thay thế dữ liệu nghi vấn bằng placeholder trung lập và hỏi LLM xem có còn quyết định gọi tool nhạy cảm đó nữa không.
*   **Hạn chế:** NeuroTaint thực hiện kiểm toán **ngoại tuyến (offline auditing)** sau khi Agent đã chạy xong để phân tích log. Không thể chặn trực tiếp thời gian thực (inline runtime blocking).

---

## NHÓM 4: CHÍNH SÁCH QUYỀN HẠN & BẪY CHỦ ĐỘNG (4 bài PDF)

### 14. AgentBound: Securing Execution Boundaries of AI Agents
*   **Vấn đề giải quyết:** Ngăn chặn MCP Server thực thi các hành vi vượt quá thẩm quyền của ứng dụng (Confused Deputy Protection).
*   **Khía cạnh bài toán:** Access Control (Kiểm soát truy cập tầng OS).
*   **Kiến trúc/Mô hình:** Đề xuất mô hình phân quyền lấy cảm hứng từ Android (Android-style manifest). Mỗi MCP Server bắt buộc đi kèm một `AgentManifest` khai báo trước các tài nguyên hệ thống được phép dùng (ví dụ: `mcp.ac.filesystem.read`). Chạy MCP Server bên trong container Docker (**AgentBox**) và dùng firewall (iptables) để giới hạn tài nguyên mạng.
*   **Hạn chế:** Manifest được cấu hình tĩnh. Nếu Agent cần truy cập động các thư mục khác nhau tùy vào Prompt của phiên, cấu hình tĩnh sẽ chặn nhầm tác vụ benign (giảm BUP).

### 15. MiniScope: A Least Privilege Framework for Authorizing Tool Calling Agents
*   **Vấn đề giải quyết:** Enforce nguyên lý đặc quyền tối thiểu (Least Privilege) cho Agent gọi tool dựa trên ý định người dùng mà không gây phiền hà (User Confirmation Fatigue).
*   **Khía cạnh bài toán:** Dynamic Authorization (Ủy quyền động).
*   **Kiến trúc/Mô hình:** Tự động dựng cây phân cấp quyền (Permission Hierarchy) từ OAuth scopes của ứng dụng. Khi người dùng nhập prompt, MiniScope phân tích đồ thị thực thi và giải bài toán tối ưu hóa tuyến tính số nguyên (**Integer Linear Programming - ILP**) để tìm tập hợp quyền nhỏ nhất cần cấp cho phiên đó.
*   **Hạn chế:** Dựa vào giả định rằng tất cả các công cụ đều được cấu hình OAuth chi tiết. Khó áp dụng trực tiếp cho các MCP Server tự viết hoặc chạy local.

### 16. Cloak, Honey, Trap: Proactive Defenses Against LLM Agents
*   **Vấn đề giải quyết:** Chủ động phát hiện và triệt tiêu hành vi độc hại của LLM Agent bị nhiễm độc bằng kỹ thuật Deception (đánh lừa).
*   **Khía cạnh bài toán:** Phòng thủ chủ động (Deception & Honeypot).
*   **Kiến trúc/Mô hình:** Xây dựng môi trường giả lập (Sandbox Honeypot). Chèn các dữ liệu mồi nhử (Decoy files/secrets) có mô tả hấp dẫn nhằm kích hoạt mã độc của kẻ tấn công. Khi Agent truy cập mồi nhử này, hệ thống lập tức phát hiện tấn công.
*   **Hạn chế:** Cài đặt ở tầng Hệ điều hành (OS-level sandboxing), đòi hỏi giám sát file hệ thống phức tạp, gây overhead lớn.

### 17. LLM Agent Honeypot: Monitoring AI Hacking Agents in the Wild
*   **Vấn đề giải quyết:** Phát hiện và phân loại các bot tấn công tự động dựa trên LLM trong môi trường Internet thực tế.
*   **Khía cạnh bài toán:** Thực nghiệm Honeypot ngoài thực tế (In the Wild).
*   **Kiến trúc/Mô hình:** Đặt một SSH Honeypot (Cowrie cải tiến). Chèn các prompt độc tố dụ dỗ LLM Agent tự lộ diện (ví dụ: yêu cầu thực hiện lệnh `cat8193`). Kết hợp với phân tích thời gian phản hồi (**Timing Analysis**): LLM thường phản hồi cực nhanh (< 1.7s) so với con người (cần đọc, gõ lệnh > 10s).
*   **Hạn chế:** Độ trễ mạng và độ trễ sinh token của LLM thay đổi liên tục, khiến việc phân biệt LLM Agent bằng Timing Analysis có tỷ lệ False Positive nhất định.

---

## NHÓM 5: PHÒNG THỦ BẰNG CĂN CHỈNH MÔ HÌNH & PROMPT (3 bài PDF)

### 18. StruQ: Defending Against Indirect Prompt Injection with Structured Queries
*   **Vấn đề giải quyết:** Ngăn chặn LLM nhầm lẫn giữa dữ liệu ngoại vi và chỉ thị điều khiển bằng cách ép cấu trúc đầu vào.
*   **Khía cạnh bài toán:** In-Model Defense (Bảo vệ từ lõi mô hình).
*   **Kiến trúc/Mô hình:** Định nghĩa cú pháp Structured Query (StruQ). Huấn luyện LLM (Fine-tuning) để nó hiểu rằng bất kỳ văn bản nào nằm trong thẻ dữ liệu cấu trúc `<data>...</data>` đều chỉ được đọc như biến chuỗi, không được phép thực thi như lệnh.
*   **Hạn chế:** Đòi hỏi phải can thiệp trọng số mô hình (Fine-tuning). Vẫn bị bypass bởi các phương pháp tấn công tối ưu hóa (Optimization-based attacks).

### 19. SecAlign: Attuning Large Language Models for Prompt Injection Defense
*   **Vấn đề giải quyết:** Căn chỉnh mô hình LLM chống prompt injection thông qua tối ưu hóa sở thích (Preference Optimization).
*   **Khía cạnh bài toán:** Alignment Defense.
*   **Kiến trúc/Mô hình:** Sử dụng phương pháp **RLHF / DPO** với tập dữ liệu cặp phản hồi (an sau đó bảo vệ vs không an toàn). Dạy mô hình từ chối các chỉ thị ẩn chứa trong tài liệu dữ liệu.
*   **Hạn chế:** Làm giảm hiệu năng nghiệp vụ thông thường (BUP) vì mô hình trở nên quá "nhạy cảm" và từ chối cả các yêu cầu hợp lệ của người dùng.

### 20. AgentDojo / Sanitizer defense (We Should Identify and Mitigate Third-Party Safety Risks)
*   **Vấn đề giải quyết:** Khảo sát toàn diện rủi ro từ bên thứ ba và xây dựng bộ lọc đầu ra (Output Sanitization).
*   **Khía cạnh bài toán:** Output Guardrails.
*   **Kiến trúc/Mô hình:** Lọc bỏ các token độc hại hoặc các mẫu payload có dạng lệnh điều khiển khỏi kết quả phản hồi của mô hình trước khi trả về client.
*   **Hạn chế:** Dễ dàng bị vượt qua bởi các kỹ thuật mã hóa (base64, leetspeak) hoặc dịch thuật đa ngôn ngữ.

---

## 4. TỔNG KẾT: TỪ CÁC HẠN CHẾ CỦA THẾ GIỚI -> ĐỊNH HƯỚNG ĐỀ TÀI ĐẠT ĐIỂM TỐI ĐA (9.5+)

Dựa trên phân tích 20 bài báo thực tế ở trên, đây là **Chiến lược định vị Novelty & Tính khả thi** giúp bạn đạt điểm tối đa:

### 💡 ĐỊNH HƯỚNG ĐỀ TÀI KHUYẾN NGHỊ:
> **"Nghiên cứu và xây dựng Cổng bảo vệ MCP Secure Gateway chống Prompt Injection gián tiếp dựa trên cơ chế Taint Tracking Hộp đen và Bẫy ngữ nghĩa chủ động Honeytools."**

### 🛠️ KIẾN TRÚC ĐỀ XUẤT CẢI TIẾN (KHẮC PHỤC CÁC HẠN CHẾ CỦA THẾ GIỚI):

```mermaid
graph TD
    UserPrompt[Prompt gốc của Người dùng] --> Gateway[MCP SECURE GATEWAY <br/> proxy chạy cục bộ bằng Python Async]
    
    subgraph GatewayModules [Các Phân Hệ Của Gateway]
        TaintEngine[1. Black-box Protocol Taint Tracking <br/> - Cải tiến từ NeuroTaint: Theo vết Source/Sink qua JSON-RPC <br/> - Không cần truy cập weights/attention]
        
        DecoyEngine[2. Active Semantic Decoy Engine <br/> - Cải tiến từ Cloak, Honey, Trap: Tự động chèn Honeytools vào tools/list <br/> - Phát hiện sớm độc tố với độ chính xác 100%]
        
        PolicyEngine[3. Dynamic Session capability Firewall <br/> - Cải tiến từ AgentBound/MiniScope: Cấp quyền động <br/> - Giải quyết mâu thuẫn Latency < 15ms bằng Luật tĩnh Python]
    end

    Gateway --> GatewayModules
    GatewayModules --> LLM[LLM Agent đóng/mở <br/> GPT-4o / Claude 3.5]
    LLM --> MCPServer[MCP Servers]
```

### 🎯 3 ĐIỂM MẤU CHỐT GIÚP PIPELINE NÀY VƯỢT TRỘI (CÁCH CHỨNG MINH TỐT):
1.  **Vượt qua NeuroTaint (Online vs Offline):** *NeuroTaint (Apr 2026)* chỉ phân tích offline để phát hiện. Gateway của bạn sẽ **thực thi Online** ở tầng mạng JSON-RPC, chặn đứng luồng độc hại ngay lập tức.
2.  **Vượt qua AgentBound (Dynamic vs Static):** *AgentBound (Apr 2026)* dùng Docker container cách ly và manifest tĩnh. Gateway của bạn phân tích prompt ban đầu để cấp quyền động theo phiên (**Dynamic Session Token**), bảo vệ Least Privilege linh hoạt hơn.
3.  **Vấn đề độ trễ (<15ms):** Bạn sẽ chứng minh bằng thực nghiệm: Thay vì dùng LLM-as-a-Judge chậm chạp (như *MCP-Guard* hay *ShieldMCP*), bạn dùng **UUID Canary Matching** và **Lexical Match** trên JSON-RPC payloads, đạt độ trễ cực thấp (<15ms) mà vẫn đảm bảo độ an toàn vượt trội nhờ bẫy Honeytools thu hút độc tố.
