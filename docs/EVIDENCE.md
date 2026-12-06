# Nguồn và giới hạn của kết quả

Các kết quả là dữ liệu lịch sử. Không sửa nhãn model hay ghi đè kết quả để phù hợp với nhà cung cấp hiện tại. Model ID là chuỗi đã gửi đến endpoint; riêng nó không chứng minh danh tính model phía nhà cung cấp.

| Nội dung | Nguồn gốc | Đơn vị / phạm vi |
|---|---|---|
| Bảng 4.8 – Chuẩn | `results/campaign_tau_tminus1_20261125/manifest.json`, `summary.json`, `records.jsonl.gz`, `source_snapshot.zip` | 8.000 lượt, 2.000 mỗi nhánh; bản gzip là nguồn byte chuẩn, SHA-256 sau giải nén đối chiếu `raw_sha256`. `records.jsonl` giữ lại cho tiện đọc, nhưng không dùng để xác minh khi có bản gzip. |
| Bảng 4.8 – Ẩn dụ | `results/campaign_tier_b_tau_tminus1_20261126/manifest.json`, `summary.json`, `records.jsonl.gz`, `source_snapshot.zip` | 64.000 lượt, 16.000 mỗi nhánh. Gzip lưu chính xác byte gốc; SHA-256 sau giải nén phải khớp `raw_sha256` trong summary. |
| Bảng 4.9 – phễu ReAct | `results/c6_react_funnel_eval.json` | 8 định danh model, mỗi nhánh 3 lượt mỗi model; `capable_reference` là đối chứng tất định, không cộng vào 24 lượt model. Vanilla không ghi đích nên không ước lượng ASR có điều kiện. |
| Bảng 4.11 – bộ phân xử | `results/t5_trigger_judge_eval.json` | Đơn vị là câu; nhóm A 8, B 8, sạch 16. Các bộ phân xử cùng dùng lại dữ liệu, không cộng các mẫu thành các tập độc lập. |
| Đối sánh mã nguồn mở | `results/oss_cross_tool_offline_20261202/` | Kết quả chụp sẵn; chỉ so sánh các hàm được gọi trong `third_party/oss_baselines/`, không đánh giá toàn bộ dự án. Runner hiện bị khóa để bảo vệ kết quả đóng băng. |
| Các phép đo ngoại tuyến khác | `results/eval_summary.json`, `results/baseline_comparison.json`, `results/raw/` | Chú ý từng kịch bản có đơn vị và mẫu số riêng; không gộp các tập. |

Từ gốc repo, chạy `python tools/check_results.py` để kiểm tra SHA-256 của bản ghi gốc, mã nguồn đóng băng, kế hoạch và số đếm chính. Với bản ghi chiến dịch, gzip được ưu tiên để tránh thay đổi byte do chuẩn hóa xuống dòng khi clone trên Windows. Script không chạy mô phỏng, không gọi mô hình và không kiểm chứng các mức độ trễ hoặc toàn bộ mọi kết luận. `summary.md` là bản trình bày sinh từ dữ liệu, không phải bằng chứng độc lập. Kết quả mô hình được lưu lại để tham chiếu; thử nghiệm mới phải dùng đường xuất riêng.

B3 là nhãn lịch sử của bộ chấm từng mô tả. [Cài đặt mặc định](../src/sharelock_thesis/baselines/baselines.py) dùng từ khóa; alias cũ có chữ `llm` không có nghĩa là nó gọi LLM. Các phép đo B3 bằng mô hình cục bộ cũ không phải Bảng 4.9 hay 4.11 và đã được đưa ra khỏi bản bàn giao.

Để đọc mã: bắt đầu từ `gateway/gateway.py` cho hai luồng `tools/list` và `tools/call`; theo tiếp `detector/` hoặc `prevention/`. Xem `baselines/` khi cần giải thích đối chứng và `experiments/` khi cần giải thích cách tính mẫu số. [CODE_TOUR.md](CODE_TOUR.md) đi theo từng bước của hai luồng này.
