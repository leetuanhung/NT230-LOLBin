# 00 — Đề bài gốc

Nguồn: nội dung đề bài do người học cung cấp trong cuộc trò chuyện. Khối dưới giữ nguyên câu chữ, ký hiệu và cách viết của nội dung đó; không phải nhận định đã kiểm chứng hay kết quả thực nghiệm.

```text
Cơ bản–TB	LOLBins Abuse Detection: lạm dụng binary hợp pháp	Mô phỏng gọi mshta/rundll32/regsvr32/certutil với marker vô hại.	Đổi binary proxy, tham số, parent process và đường dẫn; không tải payload thật.	Phát hiện binary–argument–parent process bất thường và chuỗi execution.	Chọn 2 LOLBins; tạo benign admin scenario và marker scenario; thu process/network telemetry. 	≥3 benign + ≥3 PoC/biến thể; Precision, Recall, F1, FPR; có log/telemetry và hướng dẫn tái lập.	Chỉ VM có snapshot/rollback; không payload phá hoại, C2 Internet, credential theft, exfiltration, persistence ngoài phạm vi hoặc phát tán mẫu.	T1218	BẮT BUỘC PHẦN THU THẬP DATASET:\
Dataset LOLBin execution: process tree, command line, parent-child; ứng dụng rule/ML detector.\
\
```

## Thông tin người học xác nhận thêm

- Bắt đầu học từ nền tảng.
- Thời gian còn lại: từ bốn tuần trở lên.
- Giảng viên cho phép chọn rule hoặc ML.
- Chưa có máy ảo Windows để thực hành.

## Lưu ý khi diễn giải

Giữ nguyên đề bài không có nghĩa mọi binary đều thuộc cùng một mã ATT&CK cho mọi hành vi. Xem [kiến thức nền tảng](01-khao-sat-nghien-cuu.md) để phân biệt mapping theo hành vi. Số kịch bản mở rộng trong [lộ trình](03-lo-trinh-trien-khai.md) là đề xuất học tập, không phải yêu cầu bổ sung của giảng viên.
