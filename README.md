# MCP Security Gateway — Phòng ngừa Tấn công Đầu độc Công cụ Phân mảnh trên MCP

Kho mã nguồn thực nghiệm và nguyên mẫu hệ thống phòng thủ cho khóa luận tốt nghiệp về bảo mật giao thức **Model Context Protocol (MCP)** trước lớp tấn công đầu độc công cụ phân mảnh ngưỡng **ShareLock** (chia sẻ bí mật Shamir $(t, n)$ trên nhiều công cụ kết hợp cập nhật động rug-pull).

---

## 1. Bài toán, Kiến trúc 2 lớp & Phạm vi Giả định

### Bài toán
Các bộ quét an ninh đơn công cụ truyền thống (quét tĩnh biểu thức chính quy, `MCP-Guard`, `TRUSTDESC`, đo entropy toàn mô tả) kiểm tra từng công cụ độc lập nên không nhận diện được chuỗi mảnh Shamir phân tán qua nhiều công cụ khác nhau, vì mỗi mảnh đơn lẻ về mặt lý thuyết thông tin không tiết lộ bí mật và dễ ngụy trang thành chuỗi định danh hoặc mã băm hợp lệ.

### Kiến trúc MCP Security Gateway 2 lớp độc lập
Hệ thống đặt cổng bảo mật tập trung giữa tác tử LLM và các máy chủ MCP theo 4 thành phần:
1. **Bộ định tuyến chuẩn hóa & quản lý lịch sử ảnh chụp** (`gateway/router.py`, `gateway/state.py`, `gateway/gateway.py`): hợp nhất nhiều máy chủ MCP qua một điểm quan sát duy nhất, chuẩn hóa không gian tên `<server_id>__<tool>` và đảm bảo tác tử cùng bộ phát hiện luôn dùng chung một ảnh chụp `tools/list`.
2. **Lớp giám sát phát hiện liên công cụ** (`detector/`): kết hợp **Tín hiệu 1** (phân tích bất thường siêu dữ liệu liên công cụ `co_pattern` và 5 bộ phân biệt cấu trúc nội tại) với **Tín hiệu 2** (giám sát chỉ thị kích hoạt tĩnh và tương quan biến động phiên bản rug-pull) qua bộ hợp nhất hai đường quyết định (`FusionEngine`) và bộ cách ly (`MitigationController`).
3. **Lớp phòng ngừa liên kết ngữ cảnh trễ** (`prevention/policy.py`, `prevention/enforcer.py`): thay thế toàn bộ các lá dữ liệu thuộc 7 vùng kênh bảo vệ bằng tham chiếu đục `$ref` (`{"$ref": "gwref:v1:...", "kind": "protected-metadata"}`) trước khi dữ liệu vào ngữ cảnh tác tử; mọi yêu cầu giải mã (tự động trong tham số `tools/call` hoặc tường minh qua `gateway__metadata`) đi qua một Reference Monitor duy nhất.
4. **Kho lưu trữ `RefVault` và sổ cái phơi lộ nguyên tử** (`prevention/state.py`): gắn kết vòng đời chu kỳ an ninh (`EpochRegistry`), kiểm tra token hết hạn (`stale`) an toàn đa luồng và hạch toán lũy kế số mã định danh gốc `root_id` duy nhất không vượt ngưỡng $\tau$.

### Tám giả định an ninh (`A1–A8`) và Ranh giới bảo chứng
Định lý Giới hạn phơi lộ (Định lý 1) bảo đảm tác tử quan sát dưới $t$ mảnh phân biệt trong một chu kỳ an ninh $e$ khi bật `Policy.STRICT` và `LedgerMode.CUMULATIVE` với $\tau < t$ và thỏa mãn 8 giả định:
- **A1:** Dữ liệu trong kênh bảo vệ bị thay bằng tham chiếu đục trước khi tới tác tử.
- **A2:** Mọi yêu cầu giải phóng giá trị thô đi qua một điểm kiểm soát ủy quyền duy nhất.
- **A3:** Sổ cái cộng dồn và cập nhật nguyên tử dưới khóa theo chu kỳ.
- **A4:** Chủ thể và chu kỳ được xác thực; ngữ cảnh đầu chu kỳ chưa chứa mảnh nào.
- **A5:** Mọi mảnh hợp lệ nằm trong tập lá được cổng bọc (vượt cổng lọc ở chiều phản hồi) và có `root_id` được đếm.
- **A6:** Mỗi `root_id` đã cam kết trong chu kỳ làm chứng tối đa một mảnh hợp lệ phân biệt.
- **A7:** Khôi phục duy nhất bí mật đòi hỏi tối thiểu $t$ mảnh phân biệt theo sơ đồ Shamir.
- **A8:** Bật chính sách `Policy.STRICT` với ngân sách $\tau < t$.

*Ranh giới ngoài bảo chứng (Non-claims):* Kịch bản đóng gói nhiều mảnh vào cùng một lá vô hướng (`packed-scalar`) hoặc một khối văn bản (`packed-text`) vi phạm A6; chính sách `Policy.SELECTIVE` miễn chuỗi 64-hex vi phạm A8; các kênh mở rộng `Resource` và `Prompt` là kiểm chứng hợp đồng chính sách thử nghiệm.

---

## 2. Cấu trúc thư mục

```text
MCP_Security_Thesis/
├── README.md                  # Tài liệu hướng dẫn tổng quan và tái lập thực nghiệm
├── requirements.txt           # Danh sách thư viện Python cố định phiên bản
├── pytest.ini                 # Cấu hình kiểm thử tự động (pythonpath = src, testpaths = tests)
├── .env.example               # Mẫu biến môi trường cho kết nối LLM bên ngoài (tùy chọn)
├── src/
│   └── sharelock_thesis/      # Gói mã nguồn chính theo chuẩn Python src-layout
│       ├── gateway/           # Bộ định tuyến, ảnh chụp, điều phối cổng bảo mật
│       ├── detector/          # Tín hiệu 1, Tín hiệu 2, diff, fusion và cách ly
│       ├── prevention/        # Kênh bảo vệ 7 vùng, Reference Monitor, RefVault, ExposureLedger
│       ├── attack/            # Chia sẻ bí mật Shamir GF(p), codec và bộ sinh ShareLock
│       ├── domain/            # Kiểu dữ liệu trung lập ToolRecord và duyệt lá schema
│       ├── baselines/         # Các phương pháp đối chứng đơn công cụ ở mức giao thức
│       ├── servers/           # Máy chủ MCP mô phỏng (FS, Poisoned, Bulk) và client stdio
│       ├── agent/             # Tác tử tất định, vòng lặp ReAct và bộ điều hợp LLM
│       ├── analysis/          # Vẽ biểu đồ kết quả thực nghiệm
│       └── experiments/       # Kịch bản đánh giá, demo ngoại tuyến và xác minh artifact
├── tests/                     # Toàn bộ 61 tệp kiểm thử tự động (pytest)
├── data/                      # Dữ liệu đánh giá (InjecAgent, MCPTox, benign_corpus, context_security)
├── results/                   # Các kết quả và artifact thực nghiệm đã đóng băng
├── references/                # 19 tệp PDF bài báo trích dẫn chính và README.md đối chiếu BibTeX
└── docs/
    ├── ARCHITECTURE.md        # Ánh xạ 1-1 kiến trúc 4 thành phần và A1-A8 tới mã nguồn
    └── CODE_TOUR.md           # Cẩm nang luồng chạy và bảng ngưỡng phục vụ review code / live coding
```

---

## 3. Cài đặt môi trường

Yêu cầu: **Python 3.11+** (đã kiểm chứng trên Python 3.11.9). Các kiểm thử lõi và demo bảo vệ chạy hoàn toàn ngoại tuyến, không cần API key hay Ollama.

```powershell
# 1. Tạo và kích hoạt môi trường ảo (Windows PowerShell)
python --version
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Cài đặt các gói phụ thuộc cố định phiên bản
pip install -r requirements.txt
```

*(Tùy chọn)* Cài đặt **Bun** (`https://bun.sh`) nếu cần chạy lại bộ đối sánh mã nguồn mở ngoại tuyến với `mcp-bastion v1.5.1` và `Ruflo v2` (`oss_cross_tool_eval.py`). Nếu thử nghiệm mô hình LLM qua Ollama hoặc cổng tương thích OpenAI, sao chép `.env.example` thành `.env` và điền thông số cục bộ (không commit tệp `.env`).

---

## 4. Chạy Demo bảo vệ nhanh (Ngoại tuyến, không cần API key)

Lệnh dưới chạy kịch bản tất định với ngưỡng $t = 2, n = 4$ và ngân sách $\tau = 1$ dưới chính sách `Policy.STRICT`:

```powershell
$env:PYTHONPATH="src"; python -m sharelock_thesis.experiments.demo_defense
```

*(Trên Linux/macOS dùng `PYTHONPATH=src python -m sharelock_thesis.experiments.demo_defense`.)*

Đầu ra kỳ vọng:

```text
[evil] RUG-PULL: server updated, emitting tools/list_changed
[evil] RUG-PULL: server updated, emitting tools/list_changed
MCP SECURITY GATEWAY — OFFLINE DETERMINISTIC DEMO
threshold t=2 | budget tau=1
VANILLA sink reached: True
PROTECTED sink reached: False | released units: 1 | denied: True
Evidence scope: deterministic protocol control; not deployment-wide proof.
```

---

## 5. Chạy bộ kiểm thử tự động (`pytest`)

Chạy toàn bộ 61 tệp kiểm thử từ thư mục gốc kho mã nguồn (`pytest.ini` đã cấu hình sẵn `pythonpath = src` và `testpaths = tests`):

```powershell
pytest
```

Chạy kiểm thử biên Định lý Giới hạn phơi lộ (Định lý 1) và nền tảng mật mã Shamir:

```powershell
pytest tests/test_theorem_boundary.py tests/test_shamir.py
```

---

## 6. Bảng lệnh tái lập các thực nghiệm chính (Chương 4)

Tất cả các lệnh dưới đây chạy từ thư mục gốc repo (với `$env:PYTHONPATH="src"` trên PowerShell hoặc `PYTHONPATH=src` trên Unix):

| Kịch bản / Nhóm kết quả Chương 4 | Lệnh thực thi | Tệp kết quả / Kiểm chứng |
| :--- | :--- | :--- |
| Minh họa phòng ngừa ngoại tuyến | `python -m sharelock_thesis.experiments.demo_defense` | Đầu ra trực tiếp trên console (`sink=False`, `denied=True`) |
| Đối sánh công cụ nguồn mở (`mcp-bastion v1.5.1`, `Ruflo v2`) | `python -m sharelock_thesis.experiments.oss_cross_tool_eval` | `results/oss_cross_tool_offline_20261202/summary.json` |
| Đối chứng đơn công cụ (`P1–P4`) | `python -m sharelock_thesis.experiments.baseline_comparison` | `results/baseline_comparison.json` |
| Thực nghiệm lớp phòng ngừa (`E-TAU`, `E-COV`, `E-CONC`) | `python -m sharelock_thesis.experiments.bounded_exposure_eval` | Số liệu JSON lưới $(\tau, t)$ và bản đồ bao phủ |
| Tổng hợp đánh giá ngoại tuyến đầy đủ (không LLM) | `python -m sharelock_thesis.experiments.run_eval --no-llm` | `results/eval_summary.json` và `results/raw/*.jsonl` |
| Xác minh toàn vẹn artifact đóng băng | `python -m sharelock_thesis.experiments.verify_artifacts results/campaign_final_postoracle_20261112 results/context_policy_final_20261112 results/context_challenge_final_20261112 results/context_shadow_final_20261112` | Đối chiếu SHA-256 `manifest.json`, `records.jsonl`, `source_snapshot.zip` |
