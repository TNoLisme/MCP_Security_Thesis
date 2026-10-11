# MCP Security Gateway: Phòng Thủ Đầu Độc Công Cụ Ngưỡng (Threshold Poisoning Attack)

Hệ thống bảo vệ tác tử AI (LLM Agent) trước các cuộc tấn công đầu độc công cụ đa máy chủ (Multi-Tool Threshold Poisoning - ShareLock) thông qua giao thức Model Context Protocol (MCP).

---

## 1. Kiến trúc hệ thống

Hệ thống sử dụng mô hình cổng kiểm soát an ninh (Security Gateway) hai lớp hoạt động độc lập và bổ trợ lẫn nhau tại ranh giới giao tiếp giữa Agent và các MCP Server:

1. **Lớp ngăn chặn (Prevention Layer - Bounded Exposure):**
   - Đóng vai trò Reference Monitor kiểm soát chặt chẽ ngân sách phơi nhiễm (	au < t).
   - Thay thế toàn bộ các trường metadata nhạy cảm thành tham chiếu rút gọn (opaque stub token \).
   - Ngăn chặn về mặt cấu trúc toán học khả năng tác tử thu thập đủ t mảnh dữ liệu để tái dựng payload độc hại trong một phiên làm việc (epoch).
   - Bảo vệ chu trình epoch thông qua cơ chế Host-secret gate, ngăn chặn việc tự ý reset ngân sách phơi nhiễm.

2. **Lớp phát hiện (Detection Layer - Multi-Signal Fusion):**
   - **Tín hiệu 1 (Metadata Anomaly Analyzer):** Phát hiện bất thường cấu trúc dựa trên đặc trưng phân phối entropy, nhận diện mẫu tương quan phân mảnh bí mật (co-pattern) trên phạm vi từng máy chủ và toàn cục đa máy chủ. Tích hợp bộ phân biệt blob nhị phân chuẩn hóa và kiểm tra mã hóa XOR.
   - **Tín hiệu 2 (Behavioral & Trigger Judge):** Theo dõi bất thường động qua các giai đoạn (rug-pull) và phát hiện ngôn ngữ kích hoạt tái dựng (trigger) thông qua bộ luật từ khóa hoặc mô hình ngôn ngữ.
   - **Bộ tổng hợp tín hiệu (Fusion & Mitigation):** Phân loại quyết định thành 3 mức độ (PASS, EARLY_WARNING, HIGH_CONFIDENCE), tự động cách ly các công cụ độc hại mà không làm gián đoạn các công cụ lành tính.

---

## 2. Cấu trúc thư mục

`	ext
MCP_Security_Thesis/
├── code/
│   ├── sharelock_thesis/
│   │   ├── attack/         # Mô hình hóa đòn tấn công ShareLock (Shamir secret sharing, Codec, Payload)
│   │   ├── prevention/     # Lớp phòng thủ 1: Cơ chế Bounded Exposure và Vault Reference Monitor
│   │   ├── detector/       # Lớp phòng thủ 2: Bộ phát hiện bất thường metadata, trigger và tổng hợp tín hiệu
│   │   ├── gateway/        # Cổng điều phối Gateway và Router trung chuyển JSON-RPC
│   │   ├── servers/        # MCP Server runtime (fs_server, bulk_server, poisoned_server, stdio_client)
│   │   ├── agent/          # Vòng lặp tác tử ReAct và bộ kết nối đa backend LLM
│   │   ├── baselines/      # Các mô hình đối chứng (quét tĩnh regex, entropy toàn phần, judge đơn công cụ)
│   │   ├── experiments/    # Pipeline thực nghiệm, đo đạc chỉ số (ASR, BUP, FPR) kèm Wilson CI
│   │   └── analysis/       # Phân tích thống kê và trực quan hóa kết quả
│   ├── tests/              # Bộ kiểm thử tự động toàn diện (429 tests)
│   ├── data/               # Dữ liệu phục vụ kiểm thử và kịch bản thực nghiệm
│   └── results/            # Kết quả đo đạc thực nghiệm định lượng
├── document/               # Báo cáo luận văn, đặc tả kiến trúc và thiết kế thực nghiệm
└── README.md               # Tài liệu hướng dẫn hệ thống
`

---

## 3. Cài đặt và Chạy thử nghiệm

### Yêu cầu môi trường
- Python 3.11+
- Cài đặt các thư viện phụ thuộc:
  `ash
  pip install -r requirements.txt
  `

### Chạy kiểm thử tự động
Để chạy toàn bộ bộ kiểm thử tự động (429 bài test):
`ash
pytest code/tests/
`

### Chạy thực nghiệm an ninh
Chạy thực nghiệm bóc tách từng lớp phòng thủ (Ablation Study):
`ash
python -m sharelock_thesis.experiments.run_eval --no-llm --ablation-trials 10
`
