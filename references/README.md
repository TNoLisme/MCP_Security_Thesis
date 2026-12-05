# Danh mục Tài liệu Tham khảo Khóa luận

Thư mục này lưu toàn bộ **19 tệp PDF bài báo khoa học** được trích dẫn trực tiếp trong báo cáo khóa luận (đối chiếu theo `references.bib` và `thesis.bbl`), cùng bảng đối chiếu các tài liệu trực tuyến và kho mã nguồn đối sánh. Thư mục `references/pdf_txt/` chứa bản trích xuất văn bản phục vụ đối soát cục bộ và được cấu hình loại trừ trong `.gitignore` để không đẩy lên GitHub.

## 1. Tài liệu khoa học có tệp PDF đính kèm (19 bài báo)

| Tên file PDF | Mã BibTeX | Tên bài báo / Năm | Vai trò trong khóa luận |
| :--- | :--- | :--- | :--- |
| `guo2025.pdf` | `guo2025` | A Measurement Study of Model Context Protocol Ecosystem (2025) | Dẫn chứng đo lường quy mô hệ sinh thái MCP và tỷ lệ lỗ hổng trong các máy chủ công khai (Chương 1, Chương 2). |
| `li2026.pdf` | `li2026` | A First Look at the Security Issues in the Model Context Protocol Ecosystem (DSN 2026) | Phân loại bề mặt tấn công MCP và tính dễ tổn thương ở tầng siêu dữ liệu công cụ (Chương 1, Chương 2). |
| `greshake2023.pdf` | `greshake2023` | Not What You Have Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection (AISec 2023) | Cơ sở nền tảng về tấn công chèn chỉ thị gián tiếp (Indirect Prompt Injection) qua dữ liệu ngoài (Chương 1, Chương 2). |
| `mcptox2025.pdf` | `mcptox2025` | MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers (2025) | Cơ sở khái niệm Tool Poisoning Attack (TPA) và bộ dữ liệu 485 ca đầu độc đơn công cụ dùng để kiểm chứng tính đặc hiệu lớp 0/liên công cụ (Chương 2, Chương 4). |
| `liu2026.pdf` | `liu2026` | ShareLock: A Stealthy Multi-Tool Threshold Poisoning Attack Against MCP (2026) | Bài báo gốc mô hình tấn công phân mảnh ngưỡng $(t, n)$ nhiều công cụ và biến đổi giữ ngưỡng rug-pull (Chương 1, 2, 3, 4). |
| `shamir1979.pdf` | `shamir1979` | How to Share a Secret (Communications of the ACM, 1979) | Nền tảng mật mã chia sẻ bí mật ngưỡng $(t, n)$ trên trường hữu hạn và giả định A7 của Định lý Giới hạn phơi lộ (Chương 2, Chương 3). |
| `zhan2024.pdf` | `zhan2024` | InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents (Findings of ACL, 2024) | Cung cấp tập 330 công cụ sạch đối chứng và chuẩn đánh giá chèn chỉ thị gián tiếp (Chương 2, Chương 4). |
| `bi2025.pdf` | `bi2025` | Prompt Injection Attack to Tool Selection in LLM Agents (2025) | Phân tích tấn công thao túng lựa chọn công cụ trên tác tử LLM (Chương 2). |
| `adaptive2025.pdf` | `adaptive2025` | Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents (2025) | Dẫn chứng yêu cầu đánh giá phòng thủ dưới chiến lược kẻ tấn công thích ứng (Chương 2, Chương 4). |
| `trustdesc2026.pdf` | `trustdesc2026` | TRUSTDESC: Preventing Tool Poisoning in LLM Applications via Trusted Description Generation (2026) | Phương pháp phòng thủ dựa trên sinh mô tả tin cậy, dùng làm đối chứng xấp xỉ ở mức giao thức (Chương 2, Chương 4). |
| `chen2025.pdf` | `chen2025` | StruQ: Defending Against Prompt Injection with Structured Queries (USENIX Security 2025) | Hướng phòng thủ tách biệt kênh dữ liệu và chỉ thị bằng truy vấn có cấu trúc (Chương 2). |
| `xiang2024.pdf` | `xiang2024` | SecAlign: Defending Against Prompt Injection with Preference Optimization (2024) | Hướng phòng thủ căn chỉnh mô hình bằng tối ưu hóa sở thích để kháng chèn chỉ thị (Chương 2). |
| `etdi2025.pdf` | `etdi2025` | ETDI: Mitigating Tool Squatting and Rug Pull Attacks in Model Context Protocol (MCP) by using OAuth-Enhanced Tool Definitions and Policy-Based Access Control (2025) | Đối chứng cơ chế xác thực định nghĩa công cụ và phát hiện rug-pull dựa trên danh sách công cụ/OAuth (Chương 2, Chương 4). |
| `mcpguard2026.pdf` | `mcpguard2026` | MCP-Guard: A Multi-Stage Defense-in-Depth Framework for Securing Model Context Protocol in Agentic AI (2026) | Đối chứng bộ quét tĩnh nhiều tầng cho mô tả công cụ MCP (Chương 2, Chương 4). |
| `shieldmcp2026.pdf` | `shieldmcp2026` | Securing the Tool Layer: A Threat Taxonomy and Runtime Defense Framework for Model Context Protocol Deployments (ACL Industry 2026) | Đối chứng khung phân loại mối đe dọa và phòng thủ thực thi tầng công cụ MCP (Chương 2, Chương 4). |
| `toolguard2026.pdf` | `toolguard2026` | Think Twice Before You Act: Protecting LLM Agents Against Tool Description Poisoning via Isolated Planning (ICML 2026) | Phòng thủ lập kế hoạch cô lập và kiểm định lời gọi để chống đầu độc mô tả liên công cụ (Chương 2). |
| `camel2025.pdf` | `camel2025` | CaMeL: Defeating Prompt Injections by Design (2025) | Kiến trúc kiểm soát luồng dữ liệu và năng lực theo thiết kế, tiền đề liên hệ tới lớp phòng ngừa tham chiếu đục (Chương 2, Chương 3). |
| `secureclaw2026.pdf` | `secureclaw2026` | SecureClaw: Clawing Back Control of LLM Agents (2026) | Cơ chế kiểm soát truy cập và bảo vệ ngữ cảnh tác tử LLM trong hệ sinh thái công cụ mở rộng (Chương 2). |
| `ocelot2026.pdf` | `ocelot2026` | OCELOT: Inference-Leakage Budgets for Privacy-Preserving LLM Agents (2026) | Khái niệm ngân sách rò rỉ thông tin qua suy luận, liên hệ tới cơ chế sổ cái phơi lộ lũy kế (Chương 2, Chương 3). |

---

## 2. Tài liệu trực tuyến, kho mã nguồn và bộ dữ liệu tham chiếu khác (9 mục)

| Mã BibTeX | Tiêu đề / Năm | Nguồn tham chiếu | Vai trò trong khóa luận |
| :--- | :--- | :--- | :--- |
| `anthropic2024` | Introducing the Model Context Protocol (2024) | `https://www.anthropic.com/news/model-context-protocol` | Đặc tả công bố giao thức MCP chuẩn (`tools/list`, `tools/call`) và mô hình Host–Client–Server (Chương 1, 2). |
| `aaif2025` | Linux Foundation Announces the Formation of the Agentic AI Foundation (AAIF) (2025) | `https://www.linuxfoundation.org/press/linux-foundation-announces-the-formation-of-the-agentic-ai-foundation` | Bối cảnh chuẩn hóa MCP dưới Linux Foundation (Chương 1). |
| `aaif2026` | Agentic AI Foundation Surpasses 300 Members in Less Than One Year (2026) | `https://www.linuxfoundation.org/press/agentic-ai-foundation-surpasses-300-members-in-less-than-one-year` | Số liệu mở rộng hệ sinh thái tác tử hỗ trợ MCP (Chương 1). |
| `mcpbuilders2026` | Two Years of MCP Builders (2026) | `https://blog.modelcontextprotocol.io/posts/mcp-turns-two/` | Số liệu phát triển và mức độ chấp nhận thực tế của MCP (Chương 1). |
| `invariant2025` | MCP Security Notification: Tool Poisoning Attacks (2025) | `https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks` | Cảnh báo an ninh đầu tiên về tấn công Tool Poisoning và rug-pull trên MCP (Chương 1, 2). |
| `postmark2025` | Information Regarding Malicious "postmark-mcp" Package (2025) | `https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package` | Sự cố thực tế gói MCP độc hại rò rỉ dữ liệu ngoài chuỗi cung ứng (Chương 1). |
| `debenedetti2024` | AgentDojo: A Dynamic Environment to Evaluate Attacks and Defenses for LLM Agents (NeurIPS 2024) | `arXiv:2406.13352` (`data/agentdojo/`) | Môi trường kịch bản công cụ dùng tham khảo ngữ cảnh tác tử (Chương 4). |
| `mcpbastion2026` | mcp-bastion: Cross-Tool Correlation Module v1.5.1 (2026) | `https://github.com/Gowthaman90/mcp-bastion/blob/v1.5.1/src/security/correlation.ts` | Mã nguồn mở đối sánh ngoại tuyến trực tiếp (`scanToolSet`, `scanTool`) trong Chương 4. |
| `ruflo2026` | Ruflo: MCP Tool Composition Inspector v2, commit `27410d4` (2026) | `https://github.com/ruvnet/ruflo/blob/27410d4/v3/%40claude-flow/security/src/mcp-composition-inspector.ts` | Mã nguồn mở đối sánh ngoại tuyến trực tiếp (`inspectToolComposition`) trong Chương 4. |
