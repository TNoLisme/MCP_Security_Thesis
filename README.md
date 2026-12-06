# MCP Security Gateway

Kho mã nguồn và dữ liệu thực nghiệm cho khóa luận tốt nghiệp:

> **Đề xuất giải pháp phòng ngừa tấn công đầu độc công cụ phân mảnh trong hệ sinh thái Model Context Protocol**  
> Ngành Khoa học máy tính, Trường Đại học Công nghệ, ĐHQGHN (2026)

## Khái quát về khóa luận

**Bài toán:** Giao thức Model Context Protocol (MCP) cho phép tác tử kết nối với nhiều máy chủ công cụ ngoài. Khi kẻ tấn công chia nhỏ một chỉ thị độc hại theo sơ đồ ngưỡng $(t, n)$ (như Shamir trong ShareLock) và đặt rải rác vào siêu dữ liệu của nhiều công cụ — hoặc thay đổi mô tả sau khi đã kết nối (*rug-pull*) — việc kiểm tra từng công cụ riêng lẻ dễ bỏ sót mối liên kết giữa các mảnh.

**Hướng giải quyết:** Khóa luận xây dựng **MCP Security Gateway** tại biên giao thức giữa ứng dụng chủ và các máy chủ MCP, tách thành hai lớp hoạt động bổ trợ:

- **Lớp phát hiện:** Kết hợp dấu hiệu bất thường trên siêu dữ liệu liên công cụ (Tín hiệu 1) với dấu hiệu chỉ thị kích hoạt và lịch sử thay đổi phiên bản (Tín hiệu 2) để cảnh báo sớm hoặc cách ly công cụ nghi ngờ.
- **Lớp phòng ngừa (liên kết ngữ cảnh trễ):** Thay thế các giá trị được bảo vệ bằng tham chiếu đục trước khi đưa vào ngữ cảnh tác tử, kể cả khi lớp phát hiện bỏ sót. Việc giải phóng giá trị gốc phải đi qua một điểm ủy quyền duy nhất, kiểm tra ngân sách $\tau$ và cập nhật sổ cái lũy kế theo chu kỳ. Theo Định lý Giới hạn phơi lộ (với chính sách `STRICT`, chế độ `CUMULATIVE` và $\tau < t$), tác tử quan sát tối đa $\tau$ mảnh hợp lệ phân biệt qua các tuyến được kiểm soát, không đủ để tái dựng bí mật.

**Kết quả chính trên nguyên mẫu:**
- Trên C-ShareLock ($61$ cấu hình), lớp phát hiện cách ly và đưa số công cụ mang mảnh còn lại dưới ngưỡng tái dựng $t$.
- Khi tắt lớp phát hiện trên C-LedgerGrid, cả $51$ ô cấu hình với $\tau < t$ đều không vượt hạn mức sổ cái.
- Trên phép thử tác vụ kết hợp ($t=2, n=3, \tau=2$, $40$ lượt mỗi nhánh), khi bổ sung lớp phát hiện, số lượt hoàn thành tác vụ hợp lệ tăng từ $0$ lên $40$ trong thiết lập đo; kết quả này chưa chứng minh cần cả hai lớp.
- *Lưu ý phạm vi:* Các số liệu phản ánh hành vi của nguyên mẫu trong các cấu hình đã đo, chưa xác lập hiệu quả khi triển khai thực tế.

![Sơ đồ kiến trúc MCP Security Gateway](docs/gateway-architecture.png)

[Sơ đồ bản PDF trong Chương 3](report/figures/c3_gateway_architecture.pdf) · [Giải thích kiến trúc](docs/ARCHITECTURE.md)

## 1. Cài đặt môi trường

Cài Git và Python 3.11. Demo được kiểm tra trên Windows với Python 3.11.9. Lần đầu cài thư viện cần mạng; sau đó demo không cần mạng, Docker hay khóa API.

```sh
git clone https://github.com/TNoLisme/MCP_Security_Thesis.git
cd MCP_Security_Thesis
```

Nếu đã tải mã nguồn, mở terminal tại thư mục chứa file README này. Chọn lệnh theo hệ điều hành và chạy các bước sau trong cùng terminal.

**Windows (PowerShell)**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:PYTHONPATH = "src"
```

Nếu PowerShell không cho chạy `Activate.ps1`, không cần đổi chính sách hệ thống. Đặt `PYTHONPATH` như trên và dùng `.\.venv\Scripts\python.exe` thay cho `python` ở lệnh cài thư viện và các lệnh bên dưới.

**Linux / macOS (Bash hoặc Zsh)**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export PYTHONPATH=src
```

`PYTHONPATH` giúp Python tìm gói `sharelock_thesis` trong `src/`. Nếu mở terminal mới, hãy kích hoạt lại môi trường và đặt lại biến này.

## 2. Chạy demo

[Demo](src/sharelock_thesis/experiments/demo_benign.py) dùng các công cụ mẫu trong bộ nhớ, không gọi LLM và không ghi vào `results/`. Demo chỉ bật lớp phòng ngừa để dễ thấy ngân sách ảnh hưởng thế nào đến một tác vụ hợp lệ.

```sh
python -m sharelock_thesis.experiments.demo_benign --tau 1
python -m sharelock_thesis.experiments.demo_benign --tau 2
```

Ở đây `tau` là số giá trị gốc được phép giải phóng trong một chu kỳ. Kết quả của các tác vụ mẫu:

| Tác vụ | `tau=1` | `tau=2` |
|---|---|---|
| `no_metadata`: không cần giá trị được bảo vệ | Hoàn thành | Hoàn thành |
| `strict_join_2`: cần hai giá trị được bảo vệ | Chỉ nhận một giá trị, yêu cầu tiếp theo bị từ chối | Nhận đủ hai giá trị, tác vụ hoàn thành |
| `strict_join_3`: cần ba giá trị được bảo vệ | Bị từ chối sau một giá trị | Bị từ chối sau hai giá trị |
| `selective_canonical`: trường hợp được miễn trừ | Hoàn thành | Hoàn thành |
| `strict_canonical`: trường hợp STRICT hợp lệ | Hoàn thành sau một giá trị | Hoàn thành sau một giá trị |

`completed` cho biết tác vụ có hoàn thành không; `denied` cho biết có yêu cầu bị từ chối không. `released` là số giá trị gốc khác nhau đã được giải phóng. Đây là ví dụ về cách cổng áp dụng ngân sách, không phải phép đo hiệu quả của lớp phát hiện.

## 3. Chạy kiểm thử và đối chiếu số liệu

Chạy bộ test cho các tác vụ mẫu và kiểm tra hồ sơ thực nghiệm:

```sh
python -m pytest tests/test_benign_and_demo.py tests/test_eval_protocol_and_artifacts.py
```

Nếu chỉ muốn đối chiếu kết quả đã lưu, có thể dùng lệnh dưới đây ngay sau khi clone, không cần cài thư viện:

```sh
python tools/check_results.py
```

Lệnh này đọc dữ liệu có sẵn và đối chiếu mã băm cùng số đếm chính của các Bảng 4.8, 4.9 và 4.11. Nó không chạy lại thực nghiệm hay đo lại độ trễ. [Danh mục bằng chứng](docs/EVIDENCE.md) ghi rõ từng bảng lấy số liệu từ đâu.

API LLM ngoài là tùy chọn và không cần cho các lệnh trên. Nếu dùng API trong phần nghiên cứu riêng, sao chép [`.env.example`](.env.example) thành `.env` rồi điền URL, khóa và định danh model do nhà cung cấp cấp. Không đưa `.env` lên Git.

## Đọc mã và báo cáo

- [Mã cổng](src/sharelock_thesis/gateway/gateway.py) là điểm bắt đầu cho `tools/list` và `tools/call`. [Hướng dẫn đọc code](docs/CODE_TOUR.md) và [sơ đồ file](docs/FILE_GUIDE.md) giải thích các phần còn lại.
- [Báo cáo PDF](report/thesis.pdf) · [Nguồn LaTeX và sơ đồ](report/README.md) · [Tài liệu tham khảo](references/README.md).
