# MCP Security Gateway

Prototype nghiên cứu phòng ngừa tấn công đầu độc công cụ phân mảnh trong Model Context Protocol (MCP), dựa trên mô hình tấn công ShareLock và cơ chế bounded exposure.

## Phạm vi

Gateway có hai lớp:

- **Detection:** phân tích cấu trúc metadata, trigger và thay đổi danh sách công cụ. Kết quả là tín hiệu heuristic; không bảo đảm phát hiện mọi tấn công.
- **Prevention:** thay dữ liệu thuộc kênh được bảo vệ bằng tham chiếu đục và kiểm soát số release unit qua vault, ledger và epoch.

Bảo chứng bounded exposure chỉ áp dụng trong một epoch với policy STRICT, `tau < t`, complete mediation và giả định mỗi unit chứa tối đa một share. Packed scalar/text, các kênh ngoài coverage và thông tin được giữ qua nhiều epoch cần được phân tích riêng. Jev chỉ dùng cho đánh giá shadow, không nằm trong Gateway hot path.

Prototype được đánh giá chủ yếu bằng backend in-process. Không coi đây là hệ thống đã được nghiệm thu production; latency qua stdio/mạng và xác thực trusted host ở tầng mạng còn hạn chế.

## Cấu trúc repository

```text
MCP_Security_Thesis/
├── code/
│   ├── sharelock_thesis/
│   │   ├── attack/         # Bộ sinh tấn công và Shamir/codec
│   │   ├── detector/       # Phân tích metadata, trigger và fusion
│   │   ├── prevention/     # Vault, ledger và epoch
│   │   ├── gateway/        # Điều phối và router
│   │   ├── servers/        # Máy chủ MCP mô phỏng và transport
│   │   ├── agent/          # Agent tất định, ReAct và backend adapters
│   │   ├── baselines/      # Các baseline xấp xỉ
│   │   └── experiments/    # Harness, metrics và demo
│   ├── tests/
│   ├── data/               # Dataset và nguồn phục vụ thực nghiệm
│   ├── results/            # Các bản ghi kết quả đã lưu
│   └── requirements.txt
├── document/
│   ├── report_main.md      # Tài liệu nguồn
│   └── report_thesis.md    # Bản thảo gửi GVHD góp ý
└── README.md
```

Mã nguồn hiện nằm ở `code/`, không phải `/src`. Bài báo và tài liệu tham khảo cần được kiểm kê riêng trước khi chốt cấu trúc theo yêu cầu Bộ môn; không coi dataset trong `code/data/` là thư mục tài liệu tham khảo. Ghi nguồn, phiên bản và giấy phép cho phần tái sử dụng.

## Cài đặt

Các lệnh dưới dùng PowerShell, bắt đầu từ root repository. Cần Python tương thích với dependencies trong `code/requirements.txt`. Phiên bản pin cần được kiểm lại khi cài trên môi trường mới; chưa có kết quả cài sạch được xác nhận trong đợt biên tập tài liệu.

```powershell
python --version
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r code/requirements.txt
```

Không cần Ollama hoặc API key để chạy bộ kiểm thử với `--no-llm`. Nếu thử LLM, sử dụng cấu hình/môi trường riêng; không hardcode, in hoặc commit credentials.

## Kiểm thử

Chọn các test liên quan khi sửa code. Ví dụ nhóm demo và prevention:

```powershell
.\.venv\Scripts\python.exe -m pytest code/tests/test_demo_defense.py code/tests/test_theorem_boundary.py code/tests/test_prevention_result.py code/tests/test_epoch_auth.py --no-llm -rs
```

Khi cần nghiệm thu toàn bộ suite, thay danh sách file bằng `code/tests --no-llm -rs`. Ghi lại commit, command, kết quả pass/fail và lý do skip. README không cố định tổng số test hoặc tuyên bố test hiện tại đã pass; các snapshot cũ không thay thế một lần kiểm tra mới.

## Demo ngoại tuyến

```powershell
Set-Location code
..\.venv\Scripts\python.exe -m sharelock_thesis.experiments.demo_defense
```

Demo sử dụng đối thủ tất định và máy chủ mô phỏng, không phải LLM live. Cần rà lại oracle trước khi dùng làm bằng chứng: shares hiện được sinh trước khi thay payload marker, và nhánh protected chọn handle theo thứ tự field. Output `sink=False` hoặc một counter release không tự chứng minh đã cấp đúng một share. Xem ghi chú trong `document/report_thesis.md`; không quảng bá demo này như bảo đảm an toàn tuyệt đối.

## Thực nghiệm

Chạy từ thư mục `code/`:

```powershell
..\.venv\Scripts\python.exe -m sharelock_thesis.experiments.run_eval --no-llm --ablation-trials 10
..\.venv\Scripts\python.exe -m sharelock_thesis.experiments.baseline_comparison
```

Các lệnh ghi vào `results/eval_summary.json` và `results/baseline_comparison.json`. Bảo toàn kết quả cũ trước khi chạy lại. Gắn manifest gồm commit, dữ liệu, seed, policy, budget, epoch, môi trường và lỗi; không ghép kết quả từ protocol khác nhau.

- C6 MuseSpark có kết quả thăm dò với vanilla sink `0/10`; không kết luận causal defense efficacy.
- Jev JSON có tám lượt trên cùng một câu trigger và bốn mô tả lành; không phải benchmark tám kiểu tấn công.
- BUP phụ thuộc workload; ASR và utility từ các protocol khác nhau không dùng để tính NRP.
- Resource/Prompt routes và chính sách approval đã có trong prototype. Chúng là extension exploratory, chưa mở rộng theorem ShareLock; xem `document/report_main.md` và các mục limitations.

## Báo cáo và tái lập

`document/report_main.md` là nguồn tham khảo. `document/report_thesis.md` là bản làm việc gửi GVHD để góp ý về nội dung và tiến độ, chưa phải bản nộp cuối. Bản nộp cuối cần template LaTeX chính thức, BibTeX và PDF; giữ nguyên style/font theo quy định Bộ môn.

Sinh viên cần xác nhận đóng góp cá nhân, khai báo đúng phạm vi AI hỗ trợ, kiểm tra trích dẫn và thực hiện kiểm tra trùng lặp theo công cụ Khoa chỉ định. Lịch sử push/commit GitHub cần thể hiện tiến độ thực tế ít nhất hai tháng; không tạo commit hồi tố hoặc sửa ngày để thay thế lịch sử thiếu.
