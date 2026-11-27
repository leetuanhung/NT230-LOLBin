# LOLBin Abuse Detection

Đồ án phát hiện hành vi lạm dụng `mshta.exe` (T1218.005) và `rundll32.exe` (T1218.011) từ Sysmon Event ID 1/3 trong Windows VM.

Repository gồm detector theo rule có thể giải thích, công cụ thu và phân tích log, cùng bộ đánh giá theo kịch bản. Thực nghiệm dùng Windows VM có snapshot để phục hồi và marker vô hại. [Phạm vi an toàn](SAFETY.md)

## Trạng thái hiện tại

- Detector Python có chế độ offline và theo luồng cho Sysmon Event ID 1 (tạo tiến trình) và Event ID 3 (kết nối mạng). Cả hai dùng chung **12 rule** gồm M1–M5 và R1–R7, với bằng chứng đi kèm cảnh báo. [Chi tiết detector](detector/README.md)
- Bộ đánh giá gồm **26 PoC gốc, 8 biến thể và 42 capture benign**. R1 và M1 đã được điều chỉnh để giảm báo nhầm. Cả 55 unit test đạt.
- Phiên bản nộp dùng detector theo rule. Phần Logistic Regression được giữ trong tài liệu nghiên cứu.

| Binary | PoC phát hiện sau sửa | Biến thể phát hiện sau sửa | Lượt benign bị báo nhầm trước → sau sửa |
|---|---:|---:|---:|
| Rundll32 | 16/16 | 4/4 | 15/27 → **0/27** |
| Mshta | 10/10 | 4/4 | 15/15 → **3/15** |

Mỗi kịch bản mô phỏng được tính là phát hiện nếu có cảnh báo liên quan trên tiến trình mục tiêu hoặc trong chuỗi hậu duệ đã ghép bằng GUID. Các số liệu đến từ replay trên tập log phát triển. Xem bảng TP, FP, FN, TN, Precision, Recall, F1 và FPR trong [báo cáo đánh giá theo kịch bản](docs/12-ket-qua-danh-gia-rule.md). [Kết quả pilot](reports/pilot-evaluation.json) được giữ làm mốc lịch sử của pipeline.

[Kết quả từng PoC](docs/12-ket-qua-danh-gia-rule.md#kết-quả-từng-poc) · [Bảng 8 biến thể](docs/12-ket-qua-danh-gia-rule.md#biến-thể-đã-đánh-giá)

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `detector/` | Detector offline, detector theo luồng, bộ đọc Sysmon và evaluator theo `run_id` |
| `rules/` | Sigma tham khảo M1–M5, R1, R3–R7 và đặc tả tương quan R2 |
| `tools/` | Xuất Sysmon, review run và tự động hóa VM/Atomic |
| `tests/` | Unit tests cho detector/evaluator |
| `samples/` | Telemetry giả lập an toàn để kiểm thử |
| `docs/` | Phương pháp, kiến trúc, threat model và báo cáo đánh giá |
| `dataset_benign_rundll32/` | 27 capture đối chứng từ Nextron và SOCBED |
| `dataset_benign_mshta/` | 15 capture HTA lành tính thu trong VM |
| `evaluation/baseline-76-v1/` | Danh mục capture và phiên bản detector để tái lập bảng trước/sau |

## Chạy nhanh trên máy phân tích

Yêu cầu Python 3.10 trở lên; detector chỉ dùng Python standard library.

```bash
python3 -m unittest discover -s tests -v
python3 -m detector.detect --input samples/sysmon-synthetic.jsonl
```

Kiểm tra detector trên một file benign đã chia sẻ từ gốc repo:

```bash
python3 -m detector.detect --input dataset_benign_mshta/logs/BEN-M01-01-sysmon.jsonl
```

Chạy lại phép đánh giá trước và sau trên 75 capture có sẵn trong bản clone Git đầy đủ:

```bash
python3 tools/replay_rule_baseline.py --public-only
```

Để tái lập bảng 76 capture, cung cấp thêm `--recovered-capture` trỏ tới log Rundll32 #14 theo [hướng dẫn tái lập](docs/12-ket-qua-danh-gia-rule.md#tái-lập-bảng-kết-quả-từ-repo).

## Hai thí nghiệm trình diễn trong Windows VM

| Video | Thí nghiệm | Kết quả |
|---|---|---|
| `Alert Demo.mp4` | Phát lại log Sysmon của 117 tiến trình lành tính xen với 5 chuỗi mô phỏng. | Phát hiện **5/5 chuỗi**, với **6 cảnh báo đúng**. Lượt quay loại khỏi đầu vào 3 ca HTA loopback đã biết gây cảnh báo nhầm. |
| `Detector ON OFF.mp4` | Dừng bộ đọc Sysmon rồi bật lại với cùng tệp SQLite. | Sau khi bật lại, detector phát **M2 `high`** và xác minh bằng GUID rằng `mshta.exe` là tiến trình cha của `cmd.exe /c calc.exe`. |

Lượt Alert Demo đầy đủ có **120 tiến trình lành tính** và vẫn ghi nhận **3 cảnh báo nhầm M1**, tổng cộng 9 cảnh báo. [Cách chạy và bằng chứng hai ca kiểm thử](docs/14-hai-ca-kiem-thu-detector.md) · [Kết quả và giới hạn của chế độ luồng](docs/13-detector-theo-luong.md)

### Alert Demo

https://github.com/user-attachments/assets/079f94ba-3132-475f-9eec-3cb5d26007e5

[Mở video Alert Demo (MP4)](videos/Alert%20Demo.mp4)

### Detector ON OFF

https://github.com/user-attachments/assets/85eaf890-957b-4617-9809-e24356c7cc52

[Mở video Detector ON OFF (MP4)](videos/Detector%20ON%20OFF.mp4)

## Thu telemetry trong Windows VM

Trong VM, Sysmon phải đang chạy và PowerShell được mở với quyền phù hợp:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\tools\export-sysmon.ps1 `
  -OutputPath .\run-sysmon.jsonl `
  -StartTime (Get-Date).AddMinutes(-10)
```

Với host Linux/QEMU, đặt tên VM nếu khác mặc định rồi chạy một scenario đã định nghĩa:

```bash
export LOLBIN_VM='Win11-Malware'
python3 tools/vm_lab.py R01-01
```

Chạy đúng một Atomic test local-only trong allowlist:

```bash
python3 tools/atomic_vm_lab.py ART-R02 T1218.011-2
```

Mỗi `run_id` chỉ được dùng một lần. Công cụ tự chạy test, thu cửa sổ Sysmon riêng, cleanup, kéo artifact và đánh giá detector. Định nghĩa Atomic Red Team không bị sửa.

## Dữ liệu và quyền riêng tư

Repo chia sẻ log giả lập, hai tập benign JSONL và các artifact lab được chọn. Một số log và kết quả PoC đã được theo dõi từ các mốc trước. Giữ log mới, ảnh VM và tài liệu bên thứ ba cục bộ cho đến khi rà soát dữ liệu nhận dạng và quyền phân phối. Bộ đánh giá đầy đủ còn dùng một capture Rundll32 #14 được giữ cục bộ. [Hướng dẫn cộng tác](CONTRIBUTING.md) · [Giới hạn tái lập](docs/12-ket-qua-danh-gia-rule.md#phạm-vi-kiểm-chứng-và-tiến-độ)

Nguồn benign Rundll32 là NextronSystems/evtx-baseline (Apache-2.0) và fkie-cad/socbed-eval-acsac-2021 (MIT). Benign Mshta là các lượt nhóm tự thu trong VM, gồm 12 HTA mở cục bộ và 3 lượt qua HTTP loopback. [Nguồn và ghi công Rundll32](dataset_benign_rundll32/README.md) · [Danh mục và log benign Mshta](dataset_benign_mshta/DATASET.md)

## Đọc tiếp

- [Kết quả đánh giá theo kịch bản](docs/12-ket-qua-danh-gia-rule.md)
- [Phương pháp và kiến trúc](docs/02-phuong-phap-va-kien-truc.md)
- [Threat model](docs/06-threat-model.md)
- [Detector README](detector/README.md)
- [Quy trình thu log và đánh giá](docs/11-quy-trinh-thu-log-detect-evaluate.md)
- [Hướng dẫn cộng tác](CONTRIBUTING.md)
- [Ghi chú tổng quan đồ án](docs/10-ghi-chu-tong-quan-do-an.md)

