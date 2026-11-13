# 09 — Việc cần làm tiếp theo

Không làm tất cả cùng lúc. Hoàn thành từng mốc rồi mới đi tiếp.

## Mốc 1 — Dựng môi trường quan sát

- [ ] Tạo Windows 10/11 VM.
- [ ] Chọn mạng cô lập phù hợp và kiểm tra không dùng dữ liệu thật.
- [ ] Tạo snapshot `01-clean-windows`.
- [ ] Cài Sysmon với cấu hình ghi Event ID 1.
- [ ] Tạo snapshot `02-sysmon-installed`.
- [ ] Mở Notepad bình thường.
- [ ] Tìm Event ID 1 của Notepad.
- [ ] Giải thích được `Image`, `CommandLine`, `ParentImage`, `ProcessGuid`, `ParentProcessGuid`.

**Điều kiện qua mốc:** chụp màn hình hoặc xuất một event và tự giải thích được “chương trình nào chạy, ai gọi, với tham số gì”.

## Mốc 2 — Chốt schema và nhật ký chạy

- [ ] Tạo bảng scenario với `scenario_id`, binary, label, mục tiêu, expected telemetry, trạng thái.
- [ ] Tạo `run_id` riêng cho từng lượt.
- [ ] Lưu EVTX/JSON gốc và không chỉnh sửa.
- [ ] Quy định cách ghi `success`, `blocked`, `failed`, `telemetry_missing`.

## Mốc 3 — Thu benign trước

- [ ] Thiết kế ≥3 cách dùng benign có giải thích rõ.
- [ ] Chạy lặp có thay đổi nhỏ hợp lý.
- [ ] Kiểm tra process tree và telemetry đầy đủ.

Thu benign trước giúp hiểu normal behavior và tránh viết rule “thấy mshta/rundll32 là báo động”.

## Mốc 4 — Mô phỏng an toàn

- [ ] Thiết kế ≥3 marker scenario/biến thể có kiểm soát.
- [ ] Chỉ dùng marker vô hại trong VM.
- [ ] Thay đổi có chủ đích: argument, parent, path hoặc chuỗi execution.
- [ ] Xuất log trước rollback.

Chi tiết lệnh PoC chỉ viết sau khi lab và quy trình an toàn đã được kiểm tra.

## Mốc 5 — Detector và đánh giá

- [ ] Viết rule baseline theo binary + argument + parent/child.
- [ ] Freeze tập test theo scenario trước khi tune.
- [ ] Trích feature và train Logistic Regression.
- [ ] So sánh rule với ML trên cùng tập test.
- [ ] Tính TP/FP/TN/FN, Precision, Recall, F1, FPR.
- [ ] Phân tích từng FP/FN và đề xuất cải thiện.

## Việc cần làm ngay bây giờ

Chỉ làm **Mốc 1**. Chưa cần viết PoC, chưa cần tải model và chưa cần train machine learning.

