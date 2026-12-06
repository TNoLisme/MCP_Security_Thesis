# Sơ đồ file mã nguồn

Tài liệu này chỉ ra vai trò và điểm bắt đầu để trình bày mã trong buổi bảo vệ. Khi giải thích, đi theo luồng xử lý thay vì cố học thuộc tên từng file.

## Luồng phòng thủ

| Thành phần | File tiêu biểu | Nhiệm vụ |
|---|---|---|
| Cổng MCP | `src/sharelock_thesis/gateway/gateway.py` | Điểm điều phối `tools/list` và `tools/call`; ghép phát hiện, cách ly và phòng ngừa. |
| Định tuyến và trạng thái | `gateway/router.py`, `gateway/state.py`, `detector/diff.py` | Chọn máy chủ đích, lưu ảnh chụp công cụ và theo dõi thay đổi giữa các phiên bản. |
| Phát hiện metadata | `detector/signal1_metadata.py` | Tìm dấu hiệu bất thường và quan hệ giữa mô tả công cụ trên cùng ảnh chụp. |
| Phát hiện kích hoạt | `detector/signal2_trigger.py` | Theo dõi chỉ thị kích hoạt và đối chiếu thay đổi công cụ qua thời gian. |
| Kết hợp quyết định | `detector/fusion.py`, `detector/mitigation.py` | Hợp nhất tín hiệu thành mức quyết định và chọn công cụ cần cách ly. |
| Phòng ngừa phơi lộ | `prevention/enforcer.py`, `prevention/policy.py` | Bọc giá trị nhạy cảm bằng tham chiếu và áp dụng giới hạn giải phóng theo chu kỳ. |
| Lưu tham chiếu và ngân sách | `prevention/state.py` | Kiểm tra chủ sở hữu/thời hạn tham chiếu và đếm các giá trị đã giải phóng. |

## Đối chứng và đánh giá

| Thành phần | File tiêu biểu | Nhiệm vụ |
|---|---|---|
| Chuẩn dữ liệu | `experiments/records.py`, `experiments/dataset_loaders.py` | Đọc/ghi bản ghi và nạp các bộ dữ liệu đánh giá. |
| Chỉ số | `experiments/metrics.py`, `experiments/aggregate.py` | Tính tỷ lệ, khoảng tin cậy và tổng hợp theo đơn vị/mẫu số đã khai báo. |
| Thực thi mô phỏng | `experiments/runner.py`, `experiments/campaign_eval.py` | Chạy các ca mô phỏng nội bộ và tạo hồ sơ chiến dịch. Không chạy lại nếu mục tiêu chỉ là kiểm chứng dữ liệu lịch sử. |
| Kiểm chứng kết quả | `experiments/verify_artifacts.py`, `tools/check_results.py` | Đọc dữ liệu đã lưu, đối chiếu hash/kế hoạch/tổng hợp; không khởi chạy mô phỏng hay gọi LLM. |
| Đối chứng cơ sở | `baselines/`, `experiments/baseline_comparison.py` | Cài đặt các phương pháp đối sánh dùng trong báo cáo; xem README và `docs/EVIDENCE.md` để biết giới hạn từng tập. |
| Bộ phân xử ngôn ngữ | `agent/llm_backends.py`, `experiments/run_t5_llm_eval.py` | Tích hợp API ngoài theo cấu hình; chỉ hoạt động khi người dùng tự cấp endpoint và khóa. Không cần cho kiểm thử offline. |

## Nguồn đối sánh bên thứ ba

Kết quả đối sánh mã nguồn mở trong `results/oss_cross_tool_offline_20261202/` là dữ liệu đã lưu. Các mô-đun đối sánh được gọi trực tiếp bởi `experiments/run_oss_cross_tool.ts` hiện được lưu gọn tại `third_party/oss_baselines/` kèm giấy phép và nguồn gốc để đọc đối chiếu trực tiếp sau khi clone. Runner `experiments/oss_cross_tool_eval.py` vẫn giữ khóa bảo vệ để tránh ghi đè lên thư mục bằng chứng đã đóng băng.

## Lệnh kiểm tra an toàn

Từ thư mục repo: `python tools/check_results.py`. Lệnh chỉ xác nhận một số hash, số lượt và tổng hợp chính; nó không chứng minh lại danh tính model, độ trễ hay mọi kết luận trong báo cáo.
