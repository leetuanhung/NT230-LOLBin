# 13 — Detector theo luồng và kiểm thử log nhiễu

## Cách giữ ngữ cảnh

Detector offline và detector theo luồng dùng chung hàm đánh giá từng tiến trình. Chế độ luồng lập chỉ mục theo `(Computer, ProcessGuid)` và ghép bản ghi cha hoặc kết nối mạng khi dữ kiện đến. M2 có thể cập nhật từ `medium` lên `high` dưới cùng một `alert_id` nếu bản ghi cha đến sau. Nếu bản ghi cha cho thấy cha là chương trình khác, detector thu hồi cảnh báo tạm.

R2 áp dụng cửa sổ 60 giây dựa trên `UtcTime` trong log. Mặc định, bộ xử lý giữ dữ kiện tiến trình một giờ và chấp nhận sự kiện chậm tối đa 10 giây so với sự kiện mới nhất đã nhận. Bộ đệm giới hạn 50.000 bản ghi. Trạng thái quá hạn được loại khi thời gian sự kiện tiến lên. Thống kê ghi số bản ghi trùng, quá trễ và bị loại do giới hạn bộ đệm. Cảnh báo đầu ra là JSONL với `alert_id`, thao tác `upsert` hoặc `retract`, và bằng chứng.

## Chạy lại thí nghiệm

Từ thư mục gốc repo trên máy phân tích:

```powershell
python tools/replay_rule_baseline.py
python tools/benchmark_stream.py
```

Bản clone có thể dùng `--public-only` để chạy các capture sẵn có. Để chạy đủ 76 capture, cung cấp log #14 nếu cần theo [hướng dẫn tái lập](12-ket-qua-danh-gia-rule.md#tái-lập-bảng-kết-quả-từ-repo). Công cụ benchmark vừa đối chiếu với bản offline trên cùng luồng, vừa tính kết quả theo nhãn kịch bản từ manifest. Capture nguồn được giữ nguyên. Các bản sao trong bộ nhớ được căn lại thời gian, đặt GUID nhất quán, rồi trộn có kiểm soát sự kiện đến muộn và sự kiện lặp.

| Log nền | Số sự kiện nhận | TP | FP | FN | TN | Cảnh báo trùng | RAM Python đỉnh |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Không thêm benign | 503 | 34 | 0 | 0 | 0 | 0 | 0,31 MiB |
| 42 capture benign | 2.042 | 34 | 3 | 0 | 39 | 0 | 1,06 MiB |
| Lặp bộ benign 4 lần | 6.657 | 34 | 12 | 0 | 156 | 0 | 4,15 MiB |

Mọi mức nhiễu trong lần đo đều khớp tập rule và mức cảnh báo cuối cùng của bản offline. Có một cập nhật cảnh báo khi tới đủ bằng chứng ở mức 42 capture benign. Mười hai FP ở mức tải cao là bốn bản sao của ba FP loopback đã biết. Replay đo thời gian xử lý một lô có phát cảnh báo trong Python, bao gồm chi phí đo bộ nhớ. Độ trễ từ Windows Event Log đến cảnh báo chưa được đo. Số RAM là bộ nhớ cấp phát phía Python trong đoạn replay, gồm cả dữ liệu đối chiếu cảnh báo. [Kết quả máy đọc được](../reports/stream-replay-2026-11-27.json)

## Chạy trực tiếp trong Windows VM

Cần Python 3.10+, PowerShell 7.6+, Sysmon đang ghi Event ID 1 và 3, và tài khoản có quyền đọc kênh Sysmon Operational. Chép repo vào VM, rồi chạy một tiến trình collector cho mỗi tệp trạng thái.

```powershell
python -m detector.live --state live-sysmon.sqlite
```

Lần đầu, collector bắt đầu sau sự kiện Sysmon mới nhất đang có. Chờ thông báo `Reading the local Sysmon channel.`, rồi mở và đóng Notepad bình thường. Trong cửa sổ khác, chạy lệnh sau trước và sau khi mở Notepad để kiểm tra số bản ghi đã nhận và vị trí đọc tăng lên. Một thao tác benign có thể chỉ làm tăng số đếm sự kiện.

```powershell
python -m detector.live --state live-sysmon.sqlite --status
python -m detector.live --state live-sysmon.sqlite --show-alerts
```

Dừng collector bằng Ctrl+C. Mở Notepad lần nữa trong lúc collector dừng, rồi chạy lại với cùng tệp trạng thái để kiểm tra đọc tiếp. Một giao dịch SQLite lưu bookmark, ngữ cảnh và phiên bản mới nhất của cảnh báo cùng nhau. Nếu bản ghi tại bookmark bị xóa hoặc thuộc lịch sử khác sau rollback, collector báo lỗi. Dùng tệp trạng thái mới cho phiên thu sau rollback. Khi cần kiểm chứng cảnh báo, dùng replay trên log đã có. [Microsoft .NET EventLogReader](https://learn.microsoft.com/en-us/dotnet/api/system.diagnostics.eventing.reader.eventlogreader.-ctor?view=netframework-4.8.1) · [Windows Event Log bookmarks](https://learn.microsoft.com/en-us/windows/win32/wes/bookmarking-events)

### Kiểm chứng trong VM D05

Ngày 27/11/2026, detector đang chạy đọc thêm 33 sự kiện Sysmon, với bookmark tiến từ `20034` đến `20067`. Sau khi dừng, bookmark lưu trong SQLite là `20077` và bộ đếm `accepted` là 115. Người vận hành mở Notepad trong thời gian dừng. Sysmon ghi Event ID 1 với `RecordId=20081` lúc 15:38:15 (giờ VM, UTC+7).

Lần khởi động lại đầu tiên gặp lỗi đọc JSON. Sau khi cập nhật cách truyền dữ liệu giữa PowerShell và Python, detector mở lại cùng tệp SQLite. Bookmark tiến đến `20275` và `accepted` tăng từ 115 lên 312. Bản ghi Notepad nằm giữa hai vị trí đọc, xác nhận bộ đọc đã đi qua đoạn log phát sinh khi dừng. Kiểm tra này chứng minh đường thu Sysmon và việc tiếp tục đọc. Kết quả cảnh báo dưới tải được đo riêng bằng replay.

Trong phép thử cảnh báo khi đọc bù, người vận hành mở HTA lành tính Dynamic Buttons qua HTTP loopback khi detector đang dừng. Sau khi bật lại với cùng tệp SQLite, detector phát `M1` mức `medium` với lý do `URL trong arguments`. Dòng lệnh trong cảnh báo chứa mã lượt `resume_demo=20261127-155022` và thời điểm sự kiện `2026-11-27 08:50:22.413` UTC. Mã lượt giúp đối chiếu cảnh báo với đúng lần thử. Đây là FP đã dự kiến của M1 và là bằng chứng đọc bù có thể phát cảnh báo.

Trong lượt quay Detector ON OFF, checkpoint lưu ở `22903` trước khi bật lại. Sau khi bật lại với cùng tệp SQLite, detector phát `M2` mức `high` cho chuỗi `mshta.exe → cmd.exe /c calc.exe` với `relationship=verified_guid`. [Quy trình và bằng chứng lượt quay](14-hai-ca-kiem-thu-detector.md#2-phát-cảnh-báo-sau-khi-bật-lại-detector-kịch-bản-quay-số-5)

### Hai script thử log nhiễu trong VM

Chạy từ thư mục gốc gói thử nghiệm bằng PowerShell. Hai script dùng cùng bộ xử lý luồng như detector trực tiếp.

```powershell
.\tools\test-interleaved-stream.ps1
.\tools\test-mixed-benign-stream.ps1
```

Script thứ nhất phát xen kẽ ba ca Sysmon mô phỏng, gồm bốn rule kỳ vọng `M1`, `M2`, `R1` và `R2`. Script thứ hai tạo 120 tiến trình CMD chỉ chạy lệnh chú thích `rem`. Nó thu các sự kiện Sysmon thật có mã riêng của lượt thử, rồi trộn chúng với cùng ba ca mô phỏng trong bộ xử lý luồng. Thử nghiệm chạy theo lô trong bộ nhớ và giữ nguyên cơ sở dữ liệu của detector trực tiếp. Các dòng lệnh trong bản ghi mô phỏng được xử lý như dữ liệu.

Mỗi script ghi một báo cáo JSON mới. Xem `passed`, `stream`, `matched_rule_counts`, `identical_alert_repeats` và `vm_benign_events_during_simulated_chains`. Report thứ hai phải có đủ 120 lượt benign mặc định và xác nhận có bản ghi benign nằm trong khoảng thời gian của các chuỗi mô phỏng. Dùng `-OutputPath` với tên mới khi chạy lại. Phần xử lý được xác minh trên máy phân tích với dữ liệu giả lập. Việc thu 120 tiến trình lành tính trong VM sẽ được xác minh khi chạy script thứ hai.

### Kịch bản hỗn hợp gộp

Theo yêu cầu cập nhật, kịch bản gộp là lựa chọn để chạy trong VM. Từ thư mục đã giải nén gói mới, chạy:

```powershell
python tools/test_dataset_mixed_stream.py
```

Gói gồm 15 tiến trình Mshta từ các lượt lành tính và 105 tiến trình Rundll32 từ bốn capture Nextron/SOCBED. Giữ ngữ cảnh cha/mạng liên quan khi có, căn thời gian thu và phát xen kẽ qua cùng bộ xử lý với năm chuỗi Sysmon mô phỏng. Báo cáo `trial-dataset-mixed.json` đếm **một đơn vị cho mỗi chuỗi mô phỏng hoặc mỗi tiến trình benign đã chọn**. Số đếm này phục vụ riêng kịch bản gộp. Script đọc dữ liệu đã chuẩn bị và chạy replay, nên kết quả đo khả năng tương quan khi log xen kẽ.

Lần xác minh trên máy phân tích cho kết quả **5/5 chuỗi được phát hiện**, `TP=5, FP=3, TN=117, FN=0`. Cả ba FP là các lượt HTTP loopback đã biết. 31 tiến trình lành tính nằm trong khoảng thời gian của các chuỗi mô phỏng. Tổng đầu vào gồm 132 bản ghi nguồn và 140 lượt nhận sau khi thêm bản ghi lặp. Dùng `--output <tên-mới>.json` nếu chạy lại.

### Demo alert bằng hai cửa sổ

Mở hai cửa sổ PowerShell tại cùng thư mục đã giải nén của gói demo. Cửa sổ detector chạy trước:

```powershell
python -X utf8 -m detector.stream --follow demo-feed.jsonl
```

Khi detector in `[READY]`, chạy ở cửa sổ phát dữ liệu:

```powershell
python -X utf8 tools/test_dataset_mixed_stream.py --send demo-feed.jsonl
```

Cửa sổ detector in từng dòng `[ALERT]` trong khi replay và in `[DONE]` khi nhận đủ luồng. Có 9 alert/upsert dự kiến, gồm 6 rule match trên 5 chuỗi mô phỏng và 3 alert M1 trên benign loopback. Mỗi lần chạy dùng một tên file mới ở cả hai cửa sổ. Tham số `--interval-ms` điều chỉnh tốc độ trình diễn. File JSONL là đường truyền cục bộ cho replay. Chế độ `detector.live` đọc Sysmon trực tiếp là phép thử riêng.

Lượt quay Alert Demo dùng `--exclude-loopback-benign` để bỏ ba ca loopback đã biết gây cảnh báo nhầm khỏi đầu vào. Kiểm tra lại chế độ này cho thấy **6 cảnh báo đúng trên 5/5 chuỗi** xen kẽ 117 tiến trình lành tính. [Lệnh và bảng đối chiếu hai lượt](14-hai-ca-kiem-thu-detector.md#lượt-quay-alert-demo)
