# Thêm Event ID 22 làm bằng chứng

Từ ngày 22/12/2026, detector đọc Sysmon Event ID 22 và ghi tên miền vào `evidence.dns_queries` của cảnh báo đã có. Event này không tạo cảnh báo và không đổi mức độ.

**Đây là kiểm tra hồi quy trên dữ liệu đã biết, không phải kết quả Recall hay báo nhầm mới.**

| Kiểm tra trên 1.372 file log | Kết quả |
|---|---:|
| File có cảnh báo hoặc mức độ khác bản 26 rule đã khóa | **0** |
| File có kết quả luồng khác ngoại tuyến | **0** |
| Bản ghi Event ID 22 đã đọc | 17.620 |
| Cảnh báo có thêm tên miền | 54/453, ở 14 file |

Ví dụ: ở EX2-S016, `mshta` truy vấn một tên miền ngoài nhưng log không có Event ID 3 của nó. Cảnh báo M2 giờ ghi được tên miền đó.

## Vì sao chưa có rule DNS riêng

- Trong 1.372 file, mọi bản ghi Event ID 22 đều đến từ log tấn công công khai. Các bộ log lành tính dùng để đánh giá không có bản ghi nào, nên **chưa đo được báo nhầm**.
- Các file tấn công có tên miền đều đã được rule khác phát hiện, nên chưa thấy lợi ích về Recall.

## Chạy thử trong Windows VM

Ngày 22/12/2026, Sysmon 15.22 nhận [cấu hình mới](../../tools/sysmon-lab-config.xml) (`Configuration file validated`). Năm ca vô hại dùng tên miền `.test` trỏ về chính VM, không ra Internet.

| Ca | Tiến trình có Event ID 22 | Cảnh báo | Tên miền trong cảnh báo |
|---|---|---|---|
| N1. `mshta` mở HTA từ URL | `mshta.exe` | M1 `medium` | `n1.lab-dns.test` |
| N2. HTA cài sẵn đọc trang nội bộ (lành tính) | `mshta.exe` | Không | Không áp dụng |
| N3. HTA hỏi DNS rồi chạy `cmd` | `mshta.exe` | M2 `high` | `n3.lab-dns.test`, lấy từ tiến trình cha |
| N4. `rundll32` mở ClickOnce từ URL | Không có | R9 `medium` | Không có |
| N5. `rundll32` kết nối máy in (lành tính) | `spoolsv.exe` | Không | Không áp dụng |

- Cảnh báo và mức độ của cả năm ca giống bản 26 rule đã khóa.
- `watch-sysmon.ps1` chạy trong VM bằng Windows PowerShell 5.1. Đầu ra của nó, đưa qua phần xử lý lô của `live.py` trên máy phát triển, cho kết quả trùng với chế độ offline.
- Ở N5, dịch vụ in truy vấn DNS thay cho `rundll32`. Vì vậy Event ID 22 có thể không gắn với `rundll32` dù hành vi của nó gây ra truy vấn.
- Ở N4, máy chủ web của lab không nhận yêu cầu nào, nên ca này chưa thử được DNS của ClickOnce.

Đây là kiểm tra chức năng thu log. Năm ca không đủ để tính Recall hay báo nhầm. Log gốc chỉ giữ cục bộ vì có tên máy.

## Giới hạn

- **Chưa chạy trọn `live.py` trong VM**, vì VM không có Python và PowerShell 7. Chưa có ca `rundll32` nào có tên miền trong cảnh báo ở VM; bằng chứng này mới có từ log công khai.
- Tên miền cho biết tiến trình đã hỏi DNS, không chứng minh có kết nối hay tải nội dung.
- Mỗi cảnh báo giữ tối đa 20 tên miền.

## Chạy lại

Cần log gốc, chỉ giữ cục bộ. Bản so sánh nằm ở [detector-26-rules](../../evaluation/detector-26-rules/README.md). Số liệu: [evaluation.json](evaluation.json).

```bash
python3 tools/compare_dns_evidence.py --output <file mới>
```
