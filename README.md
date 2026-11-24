# LOLBin Abuse Detection

Đồ án phát hiện hành vi lạm dụng `mshta.exe` (T1218.005) và `rundll32.exe` (T1218.011) từ Sysmon Event ID 1/3 trong Windows VM.

Repository gồm detector theo rule có thể giải thích, công cụ thu và phân tích log, cùng bộ đánh giá theo kịch bản. Thực nghiệm dùng Windows VM có snapshot để phục hồi và marker vô hại. [Phạm vi an toàn](SAFETY.md)

## Trạng thái hiện tại

- Detector Python chạy ngoại tuyến trên Sysmon Event ID 1 (tạo tiến trình) và Event ID 3 (kết nối mạng). Có **12 rule** gồm M1–M5 và R1–R7. Kết quả ghi đặc trưng, rule khớp và bằng chứng từ log. [Chi tiết detector](detector/README.md)
- Bộ đánh giá gồm **34 kịch bản mô phỏng** và **42 lượt benign**. R1 và M1 đã được điều chỉnh để giảm báo nhầm. Cả 49 unit test đạt.
- Logistic Regression đang ở giai đoạn thiết kế. Kết quả dưới đây là của detector theo rule.

| Binary | Kịch bản mô phỏng phát hiện sau sửa | Lượt benign bị báo nhầm trước → sau sửa |
|---|---:|---:|
| Rundll32 | 20/20 (16 PoC và 4 biến thể) | 15/27 → **0/27** |
| Mshta | 14/14 (10 PoC và 4 biến thể) | 15/15 → **3/15** |

Mỗi kịch bản mô phỏng được tính là phát hiện nếu có cảnh báo liên quan trên tiến trình mục tiêu hoặc trong chuỗi hậu duệ đã ghép bằng GUID. Các số liệu đến từ replay trên tập log phát triển. Xem bảng TP, FP, FN, TN, Precision, Recall, F1 và FPR cùng giới hạn tái lập trong [báo cáo đánh giá theo kịch bản](docs/12-ket-qua-danh-gia-rule.md). [Kết quả pilot](reports/pilot-evaluation.json) được giữ làm mốc lịch sử của pipeline.

[Bảng 8 biến thể](docs/12-ket-qua-danh-gia-rule.md#biến-thể-đã-đánh-giá) mô tả thay đổi của từng lượt so với đối chứng và rule khớp trước, sau khi giảm FP.

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `detector/` | Detector offline và evaluator theo `run_id` |
| `rules/` | Sigma tham khảo M1–M5, R1, R3–R7 và đặc tả tương quan R2 |
| `tools/` | Xuất Sysmon, review run và tự động hóa VM/Atomic |
| `tests/` | Unit tests cho detector/evaluator |
| `samples/` | Telemetry giả lập an toàn để kiểm thử |
| `docs/` | Phương pháp, kiến trúc, threat model và báo cáo đánh giá |
| `dataset_benign_rundll32/` | 27 capture đối chứng từ Nextron và SOCBED |
| `dataset_benign_mshta/` | 15 capture HTA lành tính thu trong VM |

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

Nguồn benign Rundll32 là NextronSystems/evtx-baseline (Apache-2.0) và fkie-cad/socbed-eval-acsac-2021 (MIT). Benign Mshta là các lượt nhóm tự thu trong VM, gồm 12 HTA mở cục bộ và 3 lượt qua HTTP loopback. [Nguồn và ghi công Rundll32](dataset_benign_rundll32/README.md) · [Dataset benign Mshta](dataset_benign_mshta/logs/)

## Đọc tiếp

- [Kết quả đánh giá theo kịch bản](docs/12-ket-qua-danh-gia-rule.md)
- [Phương pháp và kiến trúc](docs/02-phuong-phap-va-kien-truc.md)
- [Threat model](docs/06-threat-model.md)
- [Detector README](detector/README.md)
- [Quy trình thu log và đánh giá](docs/11-quy-trinh-thu-log-detect-evaluate.md)
- [Hướng dẫn cộng tác](CONTRIBUTING.md)
- [Ghi chú tổng quan đồ án](docs/10-ghi-chu-tong-quan-do-an.md)

