# Recall trên log tấn công công khai: quy trình chốt trước

Viết ngày 19/12/2026, **trước khi tải hay đọc nội dung** bất kỳ file nào trong danh sách. Detector là bản 21 rule đã đóng băng tại `reports/heldout3-20261219/freeze.txt`.

1. **Chọn file** theo tên và mô tả: log Sysmon có `mshta`, `hta`, `rundll32`, `comsvcs`, `ordinal` hoặc nằm trong thư mục T1218.005/T1218.011. Danh sách: `selection.json` (29 file, ghim theo commit).
2. **Loại trước:** file của Cisco EVM, Security, System, PowerShell (không phải Sysmon); ba file Splunk 18–33 MB, trong đó hai file chứa các Atomic test trùng với tập phát triển.
3. **Đơn vị** là một file. Nhãn là tấn công theo tác giả bộ dữ liệu.
4. **Hợp lệ** khi file có Event ID 1 của `mshta.exe` hoặc `rundll32.exe`. File không có thì bị loại và liệt kê.
5. **TP** khi có cảnh báo trên một tiến trình `mshta`/`rundll32` hoặc hậu duệ nối bằng GUID. Ngược lại là **FN**.
6. Mọi FN được giữ và phân tích. Không sửa rule trước khi ghi kết quả; sửa sau đó thì bộ này thành dữ liệu phát triển.
7. Báo cáo Recall kèm khoảng Wilson 95%, tách theo binary và theo nguồn. Bộ này không có ca lành tính nên không tính Precision hay FPR.

**Giới hạn biết trước:** kỹ thuật trong các bộ này là công khai, và rule được viết có tham khảo MITRE, LOLBAS. Đây là dữ liệu của máy và tác giả khác, không phải kỹ thuật chưa từng biết.
