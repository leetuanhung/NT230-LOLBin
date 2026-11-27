# Hai ca kiểm thử detector theo luồng trong Windows VM

Chạy từ thư mục gốc của bản clone Git với Python 3.10 trở lên. Hai ca dùng chung logic rule và xử lý luồng.

## 1. Quan sát cảnh báo với log xen kẽ

Trong PowerShell A, chạy detector và chờ `[READY]`:

```powershell
python -X utf8 -m detector.stream --follow demo-feed.jsonl
```

Trong PowerShell B, phát dữ liệu vào cùng tệp:

```powershell
python -X utf8 tools/test_dataset_mixed_stream.py --send demo-feed.jsonl
```

Script dựng 120 tiến trình lành tính từ dữ liệu đã có trong Git và xen vào 5 chuỗi Sysmon mô phỏng. Cửa sổ A hiển thị từng cảnh báo. Khi chạy lại, dùng tên tệp mới ở cả hai cửa sổ.

**Kết quả đã quan sát trong VM:** 9 cảnh báo, gồm 6 lần khớp rule trên 5 chuỗi mô phỏng và 3 cảnh báo nhầm M1 đã biết trên HTA lành tính qua HTTP loopback. Detector tiếp nhận 132 bản ghi gốc, xử lý 11 bản ghi đến lệch thứ tự và nhận diện 8 bản ghi lặp mà không phát cảnh báo trùng. Đây là phép phát lại dữ liệu.

## 2. Đọc bù sự kiện Notepad sau khi bật lại detector

Trong VM, cần PowerShell 7.6 trở lên, Sysmon đang ghi Event ID 1 và tài khoản có quyền đọc kênh Sysmon. Ở PowerShell A, chạy:

```powershell
python -X utf8 -m detector.live --state notepad-resume.sqlite
```

1. Chờ `Reading the local Sysmon channel.` rồi nhấn Ctrl+C. Ghi lại `cursor.id` và `stats.accepted` bằng lệnh trạng thái bên dưới.
2. Mở rồi đóng Notepad trong lúc detector dừng. Ghi lại thời điểm mở.
3. Chạy lại detector với **cùng tệp SQLite**. Khi nó đang chạy, dùng PowerShell B để kiểm tra trạng thái.

```powershell
python -X utf8 -m detector.live --state notepad-resume.sqlite --status
```

Đối chiếu `RecordId` của Event ID 1 cho `notepad.exe` trong Sysmon với hai giá trị `cursor.id`. Ca đạt khi sự kiện Notepad phát sinh lúc detector dừng và nằm sau bookmark cũ, đến hoặc trước vị trí đã đọc sau khi mở lại. Notepad là đối chứng lành tính nên lượt này kiểm tra khả năng đọc bù.

**Kết quả đã quan sát trong VM:** bookmark trước khi dừng là `20077`. Notepad có `RecordId=20081` lúc 15:38:15 ngày 27/11/2026 theo giờ VM. Sau khi bật lại, bookmark tiến lên `20275` và `accepted` tăng từ 115 lên 312.
