# Vòng 4: chấm bản r2 trên dữ liệu công khai chưa dùng

Bản r2 vẫn có 26 rule, đổi điều kiện của M8, M10, R15 và R16. Detector và danh sách dữ liệu được khóa trước khi tải; nhãn được khóa trước khi chấm. Chấm một lần, không sửa rule sau đó. [Quy trình](protocol.md) · [Hash](freeze.txt)

## Kết quả

| | Bản r2 | Bản 26 rule trước, cùng dữ liệu |
|---|---:|---:|
| Log tấn công bắt được | 2/2 (Wilson 95%: 34,2–100%) | 2/2 |
| Tiến trình lành trong sáu log Splunk bị báo | 0/31 | 0/31 |
| **Tiến trình lành trên bảy máy Nextron bị báo** | **66/94** | **66/94** |

**Vòng này không cho thấy bản r2 tốt hơn bản trước.** Bốn thay đổi của r2 không gặp tình huống nào trong dữ liệu mới.

## Phát hiện chính: R13 báo nhầm bộ cài MSI

- Cả 66 cảnh báo đều là R13, trên một máy (`win11-client-2023`), khi cài và gỡ Avira. Sáu máy còn lại không có cảnh báo nào.
- Bộ cài MSI viết bằng .NET dùng `rundll32` để giải nén DLL vào `C:\Windows\Installer\MSI*.tmp-\`. R13 coi đó là ghi file thực thi.
- R13 có từ bản 21 rule nhưng lỗi chưa lộ ra: bộ log Nextron dùng khi phát triển chỉ giữ Event ID 1 và 3, còn R13 cần Event ID 11.
- Kiểu cài đặt này phổ biến, nên R13 có thể gây nhiều báo nhầm trên máy thật.

## Dữ liệu

| Nguồn | Có gì |
|---|---|
| Splunk, 6 log trên 200 MB | 40 tiến trình `rundll32`, không có `mshta`. Hai file có lạm dụng: EX5-S002 (Exchange bị khai thác) và EX5-S004 (Trickbot) |
| Nextron, 7 máy, 25 giờ máy có log | 94 tiến trình `rundll32`, 87 dòng lệnh khác nhau tính theo từng máy, không có `mshta`. Có 5.173 sự kiện nạp DLL, 556 sự kiện tạo file, 1 truy vấn DNS |

## Giới hạn

- Hai ca tấn công không đủ để nói gì về Recall chung. EX5-S002 chỉ gồm lệnh `rundll32` không tham số, đã gặp ở dữ liệu trước.
- Báo nhầm của Mshta **chưa đo được**, vì cả hai nguồn không có `mshta`.
- 66 cảnh báo đến từ một phần mềm duy nhất, nên 66/94 không phải tỷ lệ báo nhầm chung.
- Dòng lệnh `rundll32` của bảy máy Nextron đã dùng khi phát triển. Phần mới là Event ID 7, 11 và 22.
- Người gán nhãn biết rule.

## Thay đổi sau khi khóa

`tools/nextron_baseline.py` được sửa sau khi tải, **trước khi có cảnh báo nào được xem**: bản đầu đọc cả vùng thừa sau bản ghi cuối của mỗi khối EVTX và dừng vì mốc thời gian sai. Hash ban đầu nằm ở [freeze-before-download.txt](freeze-before-download.txt). Bản sửa đọc trùng 28 file có sẵn cả `.evtx` lẫn `.log`. Detector, quy trình và danh sách file không đổi.

## Chạy lại

Cần detector đúng bản trong [detector-26-rules-r2](../../evaluation/detector-26-rules-r2/README.md) và log gốc, chỉ giữ cục bộ. Bước `extract` cần khoảng 8 GB trống; thư mục `evtx/` có thể xóa sau đó. Số liệu: [Splunk](evaluation.json), [Nextron](evaluation-nextron.json).

```bash
python3 tools/score_external_attacks.py raw/datasets/round4-20261224 --report reports/round4-20261224 --workers 3
```

```bash
python3 tools/nextron_baseline.py extract raw/datasets/nextron-v0.8.5
```

```bash
python3 tools/nextron_baseline.py score raw/datasets/nextron-v0.8.5
```
