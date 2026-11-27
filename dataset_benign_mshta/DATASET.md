# Bộ log đối chứng benign Mshta

Bộ đánh giá dùng 15 capture Sysmon từ Windows VM. Mỗi capture có một tiến trình Mshta mục tiêu. Các sự kiện nền được giữ làm ngữ cảnh. Tiến trình mục tiêu được xác định bằng Computer và ProcessGuid trong [manifest đánh giá](../evaluation/baseline-76-v1/manifest.json).

| Lượt | Chức năng của HTA |
|---|---|
| BEN-M01-01 | Xem tên hệ điều hành |
| BEN-M02-01 | Xem danh sách dịch vụ |
| BEN-M03-01 | Xem tên tài khoản cục bộ |
| BEN-M04-01 | Nhập và lưu dữ liệu TSV |
| BEN-M05-01 | Chọn máy in PDF |
| BEN-M06-01 | Xem log mẫu |
| BEN-M07-01 | Tô sáng từ khóa |
| BEN-M08-01 | Đếm bản ghi Application log |
| BEN-M09-01 | Tạo nút giao diện động |
| BEN-M10-01 | In văn bản ra PDF |
| BEN-M11-01 | Xuất bảng sang Excel |
| BEN-M12-01 | Đổi tên tệp mẫu |
| BEN-M-URL01-01 | Mở HTA tạo nút động qua HTTP loopback |
| BEN-M-URL02-01 | Mở HTA xem tên hệ điều hành qua HTTP loopback |
| BEN-M-URL03-01 | Mở HTA qua HTTP loopback và đọc văn bản mẫu |

Sau khi chỉnh M1, **12 lượt cục bộ là TN** và **3 lượt HTTP loopback vẫn là FP** vì URL trong dòng lệnh. Hai lượt URL đầu tái dùng chức năng đã thử cục bộ. Cả ba dùng cùng môi trường loopback, nên FPR 20% chỉ mô tả bộ đối chứng này. [Log JSONL](logs/) · [Kết quả đánh giá](../docs/12-ket-qua-danh-gia-rule.md)
