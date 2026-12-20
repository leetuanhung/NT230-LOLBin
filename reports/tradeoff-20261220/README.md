# Đánh đổi giữa lượng telemetry và khả năng phát hiện

Bản 26 rule chạy lại trên 67 file log tấn công công khai đã gán nhãn, mỗi lần bỏ bớt loại sự kiện. **Đây là phân tích sau, trên dữ liệu đã biết**, chỉ dùng để so sánh các mức với nhau, không phải kết quả Recall mới.

| Event ID | Tỷ lệ bản ghi | File có cảnh báo | File có từ 2 rule trở lên |
|---|---:|---:|---:|
| 1 | 7,7% | 62/67 | 31 |
| 1, 3 | 29,8% | 62/67 | 32 |
| 1, 3, 7, 11 | 100% | 62/67 | 37 |

Trên bộ này, Event 3, 7 và 11 không giúp bắt thêm file nào, nhưng tăng số file có nhiều bằng chứng độc lập. Tỷ lệ bản ghi phụ thuộc cấu hình Sysmon của từng tác giả log.

Tám biến thể có kiểm soát: cả tám vẫn được phát hiện (R1 với rundll32, M2 mức high với mshta).

Chạy lại: `python3 tools/measure_tradeoff.py --output <file mới>`. Số liệu: [evaluation.json](evaluation.json).
