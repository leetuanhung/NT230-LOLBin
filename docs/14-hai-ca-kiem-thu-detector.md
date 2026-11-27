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

### Lượt quay Alert Demo

Dùng tên JSONL mới ở cả hai cửa sổ. Ví dụ, chạy `python -X utf8 -m detector.stream --follow demo-video-clean.jsonl` ở PowerShell A. Sau khi hiện `[READY]`, chạy ở PowerShell B:

```powershell
python -X utf8 tools/test_dataset_mixed_stream.py --send demo-video-clean.jsonl --exclude-loopback-benign --interval-ms 150
```

Tùy chọn này bỏ ba ca HTA loopback khỏi đầu vào của lượt quay. Script giữ **117 tiến trình lành tính**, trong đó 31 tiến trình có thời điểm khởi chạy nằm trong khoảng diễn ra các chuỗi mô phỏng. M1 vẫn khớp chuỗi Mshta nhận URL mô phỏng. Rule detector giữ nguyên.

| Lượt replay | Tiến trình benign | Chuỗi mô phỏng được phát hiện | Cảnh báo đúng | Cảnh báo nhầm | Tổng cảnh báo |
|---|---:|---:|---:|---:|---:|
| Đầy đủ | 120 | 5/5 | 6 | 3 | 9 |
| Lượt quay | 117 | 5/5 | 6 | 0 | 6 |

Khi kiểm tra lại lệnh quay, detector in `[DONE] 6 alert/upsert`. Sáu cảnh báo gồm M1, M2, M3, M4, R1 và R2. Detector nhận 124 bản ghi riêng biệt, ghi nhận 11 bản ghi đến lệch thứ tự và nhận diện 8 bản ghi gửi lặp. Kết quả 0 cảnh báo nhầm áp dụng cho đầu vào đã chọn của lượt quay.

## 2. Phát cảnh báo sau khi bật lại detector (kịch bản quay số 5)

Video Detector ON OFF ghi lại việc bộ đọc tiếp tục xử lý log của kênh Sysmon thật. Trong VM, cần PowerShell 7.6 trở lên, Sysmon đang ghi Event ID 1 và tài khoản có quyền đọc kênh Sysmon. Chạy từ thư mục detector:

```powershell
python -X utf8 -m detector.live --state detector-on-off.sqlite
```

1. Chờ `Reading the local Sysmon channel.`, rồi nhấn Ctrl+C.
2. Dùng lệnh trạng thái bên dưới để xem vị trí đọc đã lưu. Trong thời gian detector dừng, Sysmon tiếp tục ghi sự kiện của lượt thử.
3. Bật lại detector bằng đúng lệnh trên với cùng tệp SQLite. Khi quay lượt mới từ đầu, dùng tên SQLite mới cho cả hai lần bật.

```powershell
python -X utf8 -m detector.live --state detector-on-off.sqlite --status
```

**Kết quả quan sát trong VM ngày 27/11/2026.** Khi detector dừng, `--status` trả về `cursor.id=22903`, `accepted=72` và thời điểm bookmark `13:16:10.0129259 UTC`. Các lần xem trạng thái trong lúc dừng đều đọc cùng checkpoint. Sau khi bật lại, detector in `action=upsert`, `rule_id=M2`, `level=high` cho sự kiện lúc `13:16:40.064 UTC`.

Bằng chứng của M2 ghi tiến trình cha `mshta.exe`, tiến trình con `cmd.exe` có đối số `/c calc.exe`, và `relationship=verified_guid`. Detector đã ghép tiến trình con với bản ghi cha bằng GUID. Output ghi nhận lần phát cảnh báo khi bật lại. Số Atomic test cụ thể chưa được xác nhận từ dòng lệnh của tiến trình cha.

[Đối chiếu các lượt kiểm chứng live trước đó](13-detector-theo-luong.md#kiểm-chứng-trong-vm-d05)

### Đối chứng Notepad đã thực hiện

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
