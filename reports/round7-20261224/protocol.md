# Vòng 7: chấm bản r8 trên log Windows của SL300, quy trình chốt trước

Viết ngày 24/12/2026, **trước khi tải log nào**. Detector là [bản r8](../../evaluation/detector-27-rules-r8/README.md). Mã băm của detector, quy trình, danh sách file và công cụ được khóa ngay trước khi tải.

Nguồn là [The AInception Dataset](https://zenodo.org/records/17659656) (CC BY 4.0), phần SL300: mô phỏng một sở chỉ huy dùng Windows, mỗi biến thể có 5 ngày bình thường và 1 ngày bị tấn công.

## Câu hỏi

1. r8 báo nhầm bao nhiêu trên những ngày bình thường, tính theo mẫu lệnh và theo máy-ngày?
2. r8 bắt được bao nhiêu mẫu lệnh lạm dụng trong ngày tấn công?
3. Có `mshta` lành tính nào không, và có bị báo không?
4. Năm thay đổi từ r4 đến r8 làm kết quả khác bản r3 ở đâu?

Câu nào dữ liệu không chứa thì ghi "chưa đo được".

## Dữ liệu

1. Chỉ 228 file trong `selection.json`, tổng 1.602.597.394 byte nén (1,60 GB), mở ra 24,4 GB. Lấy riêng từng file từ tám zip (tổng 111 GB) bằng HTTP Range.
2. Vị trí, dung lượng và CRC-32 của từng file được ghim trước, lấy từ mục lục của zip. File nào không khớp thì dừng. MD5 của cả zip không kiểm được, vì không tải cả zip.

| Phần | Biến thể | Máy mỗi biến thể | Nén |
|---|---|---:|---:|
| 5 ngày bình thường | 2, 5, 7, 10 | 26 | 1.303 MB |
| Ngày tấn công | 2, 5, 7, 10 | 26 | 252 MB |
| Ngày tấn công, chỉ máy bị nhắm tới | 4, 6, 8, 9 | 3 (`dc`, `media`, `apps`) | 48 MB |
| Nhật ký công cụ tấn công | cả tám | – | 0,1 MB |

3. **Vì sao chọn bốn biến thể này:** tám biến thể chỉ dùng bốn lịch ngày thường (A: 2; B: 4, 5, 6; C: 7, 8, 9; D: 10). Mỗi lịch lấy một. Lịch B lấy 5 vì tài liệu ghi là đầy đủ nhất, lịch C lấy số nhỏ nhất.
4. 26 máy gồm 20 máy trạm Windows 10 và 6 máy chủ Windows Server. Bỏ máy `mail` vì riêng nó nặng 240–350 MB mỗi biến thể. Bỏ `suricata` và các máy Linux.
5. Giữ Event ID 1, 3, 7, 11, 22 của Sysmon thuộc `mshta`, `rundll32` và tiến trình con trực tiếp. Bỏ sự kiện trùng hệt.
6. Bộ đọc chỉ được sửa nếu nó không đọc được file, và chỉ trước khi gán nhãn. Mọi lần sửa được ghi trong báo cáo.
7. Nếu những ngày bình thường không có tiến trình `mshta` hay `rundll32` nào thì dừng và ghi "không đo được".

## Nhãn

8. Gán theo **mẫu lệnh** trong từng phần, cùng cách gộp với [vòng 5](../round5-20261224/protocol.md) (`pattern()` trong `tools/round5.py`). Đọc các dòng lệnh trong mỗi mẫu trước khi gán. Tiến trình khác phần còn lại được gán riêng.
9. Tiêu chí:
   - `abuse`: chỉ trong ngày tấn công, và phải có bằng chứng ở mức tiến trình: tiến trình cha, nguồn gốc file, hoặc khớp máy và thời điểm của một hành động trong nhật ký tấn công.
   - `benign`: Windows, phần mềm hoặc người quản trị gọi theo chức năng bình thường.
   - `unclear`: không đủ căn cứ.
10. Nhãn `malicious` của tác giả chỉ là bằng chứng phụ, vì tài liệu ghi đó là nhãn thô.
11. Khóa `labels.json` **trước** khi chạy detector. Không xem cảnh báo nào trước lúc đó.

## Chấm

12. Chấm **một lần**, kèm bản r3 trên cùng dữ liệu, vì r3 là bản cuối cùng được đo cả hai mục tiêu trên nhiều nguồn. Không sửa rule, không đổi nhãn sau đó. Kết quả được ghi dù tốt hay xấu.
13. Cảnh báo M2 và R11 tính cho tiến trình đã tạo tiến trình con. Mức `low` không phải cảnh báo.
14. **Số chính về báo nhầm, chỉ tính trên ngày bình thường:** một mẫu lệnh bị báo khi **bất kỳ** tiến trình `benign` nào của nó có cảnh báo, gộp cả bốn biến thể.
15. **Số chính về phát hiện:** một mẫu lệnh được bắt khi **mọi** tiến trình `abuse` của nó có cảnh báo, gộp cả tám biến thể.
16. Số phụ: theo tiến trình, số tiến trình bị báo trên mỗi máy-ngày, số biến thể có ít nhất một cảnh báo đúng, riêng các mẫu lệnh chưa gặp ở vòng trước, và báo nhầm trong ngày tấn công.
17. Mục tiêu là phát hiện ≥ 85% và báo nhầm ≤ 10%. Chỉ ghi "đạt" khi cận của khoảng Wilson 95% đạt ngưỡng, tức cần ít nhất 35 mẫu lành không mẫu nào bị báo, và ít nhất 22 mẫu tấn công đều được bắt.
18. Không tính Precision hay F1.

## Giới hạn biết trước

- **Người dùng do script giả lập.** Tác giả cũng đã xóa các sự kiện do công cụ giả lập tạo ra.
- **Máy của bốn biến thể được dựng giống nhau**, nên không phải 104 máy độc lập. Các mẫu lệnh cũng không độc lập, khoảng Wilson chỉ là gần đúng.
- **Ngày tấn công có thể rất ít `rundll32` hoặc `mshta`.** Tài liệu mô tả PsExec, WMI, một lỗ hổng của ActiveMQ và công cụ xóa dữ liệu, không nhắc tới hai binary này.
- **Có thể không đo được M7 và R12.** Tài liệu ghi Sysmon dùng cấu hình SwiftOnSecurity; bản công khai của cấu hình này không ghi Event ID 7.
- Máy trạm là Windows 10 bản 1709, đã cũ.
- Người gán nhãn biết rule.

## Đã thấy trước khi khóa

- Tài liệu PDF của bộ dữ liệu, gồm một bản ghi Windows mẫu (Event ID 4688) và một mục mẫu trong nhật ký tấn công (`nmap`).
- Mục lục của tám zip SL300: tên file, dung lượng, CRC-32.
- `readme.md` của biến thể 2, 4, 5, 7, 10; phiên bản hệ điều hành trong tài liệu hạ tầng của 10 máy.
- **Chưa mở** log của máy nào, nhật ký tấn công hay cảnh báo có sẵn trong bộ dữ liệu. Chưa biết có bao nhiêu tiến trình `mshta` và `rundll32`.
