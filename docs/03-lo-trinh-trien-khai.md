# 03 — Lộ trình học và triển khai

**Việc dự kiến làm:** lộ trình này là đề xuất cho người mới, có ít nhất bốn tuần và được chọn rule hoặc ML. Không phải lịch triển khai đã hoàn thành.

| Tuần | Học và chuẩn bị | Mốc tự kiểm tra |
|---|---|---|
| 1 | Process, command line, cây cha–con; tìm hiểu VM, snapshot và Sysmon | Giải thích được một sự kiện; biết kiểm tra việc thu log |
| 2 | Thiết kế tình huống benign/mô phỏng và cách ghi nhãn; chuẩn bị thu dataset | Mỗi lần chạy có log gốc, nhật ký và trạng thái rõ ràng |
| 3 | Thiết kế rule baseline, thử trên phần dữ liệu phát triển | Giải thích được cảnh báo, báo nhầm và bỏ sót |
| 4 | Huấn luyện Logistic Regression, giữ tập test theo scenario; so sánh rule và ML | Có TP/FP/TN/FN, Precision, Recall, F1, FPR và phân tích lỗi |

## Trước khi dựng VM

- Kiểm tra yêu cầu hệ điều hành và phần mềm ảo hóa theo tài liệu nhà cung cấp tại thời điểm cài.
- Dự trù RAM và dung lượng thực cho VM, log và snapshot.
- Đọc [nguyên tắc an toàn](../SAFETY.md); kiểm tra cách cô lập mạng và rollback trước thí nghiệm.
- Chưa thực hành mô phỏng cho đến khi đọc được process event và xác nhận collector hoạt động.

## Phạm vi đề xuất

Chọn `mshta` và `rundll32`; học rule trước rồi dùng supervised Logistic Regression làm detector thứ hai. Isolation Forest là so sánh tùy chọn nếu còn thời gian.

Đề bài yêu cầu ít nhất ba benign và ba PoC/biến thể. Có thể lên kế hoạch ba benign và ba mô phỏng cho mỗi binary, tổng 12 tình huống, mỗi tình huống năm lần chạy. Đây là mục tiêu pilot đề xuất, không phải ngưỡng thống kê hay yêu cầu bổ sung của môn.

Không chia train/test ngẫu nhiên theo từng dòng log. Các lượt lặp của cùng một scenario/variant phải nằm cùng một phía; ưu tiên GroupKFold hoặc leave-one-scenario-out. Chọn tình huống khác nhau về ngữ cảnh/hành vi, không chỉ đổi tên marker.

## Khi nào nên đi tiếp?

1. Chỉ mở rộng tình huống sau khi một lần thu thử có đủ các trường cần thiết.
2. Chỉ đánh giá khi đã biết mỗi nhãn đến từ đâu và đang đếm theo đơn vị nào.
3. Chỉ viết kết luận hiệu quả sau khi có log và kết quả thực tế.

Bước đầu tiên: học [kiến thức nền tảng](01-khao-sat-nghien-cuu.md), rồi tự giải thích lại một cây process đơn giản. Tài liệu này không cung cấp script chạy tự động.
