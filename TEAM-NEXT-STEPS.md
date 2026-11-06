# Phân công bước tiếp theo

Tài liệu này dùng chung cho nhóm 3 người. Phạm vi là `mshta.exe` và `rundll32.exe` trong Windows VM; chỉ dùng marker vô hại.

## Trạng thái cần biết

- Lab đã sẵn sàng với Sysmon Event ID 1/3 và ba snapshot.
- Pilot hiện có 16 run đủ điều kiện: `TP=9`, `TN=4`, `FP=0`, `FN=3`.
- Chưa chốt sửa rule và chưa có kết quả Logistic Regression chính thức.
- Không dùng pilot hiện tại để tuyên bố hiệu năng tổng quát.

## Phân công song song

### Thành viên 1 — Thu dữ liệu

- Thu benign runs cho `mshta.exe` và `rundll32.exe`.
- Ưu tiên `rundll32` với `pcwutl.dll`, `url.dll` và parent hợp lệ.
- Mỗi lần chạy dùng `run_id` mới, một scenario duy nhất.
- Kiểm tra process tree, telemetry và journal trước khi xác nhận nhãn.

**Bàn giao:** raw artifact giữ cục bộ, journal đã kiểm tra, danh sách scenario/variant và ghi chú hành động thực tế.

### Thành viên 2 — Rule và đánh giá

- Phân tích ba FN: `ART-M10`, `ART-R09` và `M02-03`.
- Đối chiếu từng FN với command line, parent-child và network telemetry.
- Chạy evaluator theo `run_id`; không đếm alert như mẫu độc lập.
- Chỉ sửa rule sau khi đã có benign evidence và thêm unit test.

**Bàn giao:** bảng TP/TN/FP/FN trước-sau, nguyên nhân từng FN và quyết định giữ/mở rộng rule.

### Thành viên 3 — Feature và Logistic Regression

- Chuẩn bị bảng feature từ Sysmon EID 1/3 theo `wiki/methods/feature-engineering.md`.
- Kiểm tra missing value và loại feature gây leakage như `run_id`, `scenario_id`, tên marker.
- Xây pipeline Logistic Regression trên dữ liệu hiện có để kiểm tra kỹ thuật.
- Chỉ báo cáo metric chính thức sau khi Thành viên 1 hoàn tất dataset mới.

**Bàn giao:** feature schema, script/pipeline tái lập, cách chia theo scenario và bảng so sánh rule/ML.

## Điểm đồng bộ

Sau khi thu xong benign controls, cả nhóm thống nhất một phiên bản dataset và feature schema. Từ thời điểm đó không tự ý đổi nhãn, scenario hoặc rule mà không ghi vào log.

## Quy tắc chung

- Đọc `README.md`, `CONTRIBUTING.md` và `wiki/project/current-status.md` trước khi làm.
- Không commit raw telemetry, journal có thông tin cá nhân, VM image hoặc file tạm.
- Chạy trước khi commit:

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile detector/*.py tools/*.py
```
