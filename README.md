# Phát hiện lạm dụng LOLBins (`mshta.exe` & `rundll32.exe`)

## Đồ án này làm gì?

Trên Windows có sẵn hai công cụ hợp lệ là **`mshta.exe`** (kỹ thuật `T1218.005`) và **`rundll32.exe`** (kỹ thuật `T1218.011`). Kẻ tấn công thường mượn chính hai công cụ này để chạy mã độc nhằm né bị phát hiện (gọi là **LOLBins** — *Living off the Land Binaries*).

Đồ án xây dựng một **bộ phát hiện bằng Python gồm 27 rule có thể giải thích** (phiên bản hiện tại: **`r8`**), đọc nhật ký **Sysmon** (các sự kiện tạo tiến trình, kết nối mạng, nạp DLL, tạo file và truy vấn DNS) để phát hiện hành vi lạm dụng và chỉ ra bằng chứng cụ thể cho từng cảnh báo. Dấu hiệu yếu đứng một mình chỉ ghi ở mức `low` (không báo động) để giảm báo nhầm.

Thực nghiệm chỉ dùng Windows VM có snapshot và marker vô hại. Xem [phạm vi an toàn](SAFETY.md).

---

## Bắt đầu từ đâu?

| Bạn muốn… | Hãy mở |
|---|---|
| **Đọc khóa luận PDF hoàn chỉnh (dễ hiểu, không cần mở code)** | [thesis/khoa-luan-lolbin-r8.pdf](thesis/khoa-luan-lolbin-r8.pdf) *(mã LaTeX ở [thesis/](thesis/))* |
| **Hiểu đồ án bằng hình ảnh (không cần biết code)** | Bấm đúp [visualize/lolbin-visualize.html](visualize/lolbin-visualize.html) — không cần mạng hay server |
| **Xem kết quả tổng hợp mới nhất (`r8`)** | [reports/consolidated-r8-20261225/README.md](reports/consolidated-r8-20261225/README.md) |
| **Đọc báo cáo đồ án & lịch sử cải tiến** | [docs/15-bao-cao-do-an.md](docs/15-bao-cao-do-an.md) · [docs/16-cap-nhat-va-ket-qua-danh-gia.md](docs/16-cap-nhat-va-ket-qua-danh-gia.md) |
| **Xem danh sách 27 rule dễ hiểu** | [docs/17-danh-sach-27-rule.md](docs/17-danh-sach-27-rule.md) · [detector/README.md](detector/README.md) |
| **Duyệt báo cáo theo từng vòng đánh giá** | [reports/README.md](reports/README.md) |

---

## Kết quả hiện tại của bản `r8` (27 rule)

Để đánh giá trung thực, dữ liệu được tách rõ thành **dữ liệu mới độc lập** (chưa từng xem khi sửa rule `r8`) và **dữ liệu đã dùng khi viết/sửa rule** (dùng để kiểm tra hồi quy).

| Nhóm dữ liệu | Vai trò | Bắt được (`abuse`) | Báo nhầm (`benign`) | Báo cáo |
|---|---|---:|---:|---|
| **Vòng 7** — SL300 (220 máy Windows) | **Mới độc lập** | Chưa đo được *(0 mẫu)* | **0/8** mẫu *(0/357 tiến trình ngày thường)* | [Vòng 7](reports/round7-20261224/README.md) |
| **Vòng 8** — Gói 8B: Sysmon/EDR | **Mới độc lập** | **2/2** mẫu *(2/2 tiến trình)* | **2/9** mẫu *(4/26 tiến trình)* | [Vòng 8](reports/round8-20261225/README.md) |
| **Vòng 8** — Gói 8B: CAPEv2 *(cận dưới)* | **Mới độc lập** | **2/2** mẫu *(5/5 tiến trình)* | **0/5** mẫu *(0/86 tiến trình)* | [Vòng 8](reports/round8-20261225/README.md) |
| **Vòng 5–6** — Mẫu lệnh công khai | Đã dùng sửa rule | **16/22** mẫu *(433/460 tiến trình)* | **2/23** mẫu *(45/475 tiến trình)* | [Tổng hợp `r8`](reports/consolidated-r8-20261225/README.md) |
| **VM + Vòng 1–4** — Ca/file | Đã dùng sửa rule | **107/111** ca *(96,4%)* | **19/314** ca VM *(6,1%)*; **1/94** Nextron | [Tổng hợp `r8`](reports/consolidated-r8-20261225/README.md) |

**Giới hạn hiện tại cần lưu ý:**
- So với bản khóa `26-rules` v1 trên `2.445` dòng kết quả: `0` ca tấn công mất, `0` báo nhầm mới, `0` lệch giữa chế độ luồng và ngoại tuyến.
- Trên dữ liệu mới độc lập (Vòng 7–8), cỡ mẫu `abuse` còn nhỏ (`4/4`, Wilson 95%: `51,0–100%`) nên chưa đủ điều kiện thống kê để ghi "đạt" ngưỡng ≥ 85%.
- Vòng 8 làm lộ **2 ca báo nhầm mới**: `R6` với `rstrui.exe` (System Restore của Windows) và `R1` với bộ cài MSI ScreenConnect giải nén ra `AppData\Local\Temp\MSI*.tmp`.
- Chưa có dữ liệu `mshta` lành tính công khai (`0` tiến trình trong các vòng 4–8). Hai rule `M8` và `R9` chưa có ca tấn công thật nào trên toàn corpus.

*(Không tính Precision/F1 vì mẫu tấn công và mẫu lành lấy từ các nguồn khác nhau.)*

---

## Cấu trúc thư mục

Repository được chia thành 4 nhóm để dễ tìm:

### 1. Sản phẩm chính
| Thư mục | Nội dung |
|---|---|
| [`detector/`](detector/README.md) | Mã Python của bộ phát hiện offline và theo luồng (27 rule `M1–M10`, `R1–R17`) |
| [`rules/`](rules/README.md) | Bản đặc tả Sigma tham khảo của các rule và đặc tả tương quan `R2` |
| [`visualize/`](visualize/README.md) | Web tương tác (`lolbin-visualize.html`) và slide PowerPoint minh họa đồ án |

### 2. Tài liệu & Báo cáo
| Thư mục | Nội dung |
|---|---|
| [`docs/`](docs/README.md) | Báo cáo đồ án, danh sách 27 rule, lịch sử đánh giá và tài liệu nền |
| [`reports/`](reports/README.md) | Kết quả từng vòng đánh giá (Vòng 1–8), bảng tổng hợp `r8` và các mã băm khóa |

### 3. Dữ liệu mẫu & Kiểm thử
| Thư mục | Nội dung |
|---|---|
| [`samples/`](samples/README.md) | Log Sysmon giả lập an toàn để chạy thử ngay sau khi clone |
| [`dataset_benign_mshta/`](dataset_benign_mshta/DATASET.md) | 15 lượt HTA lành tính nhóm tự thu trong Windows VM |
| [`dataset_benign_rundll32/`](dataset_benign_rundll32/README.md) | 27 log đối chứng lành tính từ Nextron và SOCBED |
| `tests/` | 158 unit test tự động kiểm tra detector, evaluator và công cụ các vòng |

### 4. Công cụ & Kho lưu trữ kỹ thuật
| Thư mục | Nội dung |
|---|---|
| [`tools/`](tools/README.md) | Script chấm điểm (`scoreboard.py`), thu log VM, và công cụ cố định của Vòng 5–8 |
| [`evaluation/`](evaluation/README.md) | Các bản chụp detector đã khóa qua từng phiên bản (`21` → `27 rule r8`) |
| [`baseline-sigma/`](baseline-sigma/README.md) | Bộ rule Sigma công khai dùng để so sánh nền |
| [`coverage/`](coverage/README.md) | Ma trận đối chiếu độ phủ kỹ thuật với các bộ rule công khai |
| [`raw/`](raw/README.md) | Log thô tải về *(chỉ giữ cục bộ, không đưa lên Git)* |

---

## Chạy nhanh trên máy phân tích

Yêu cầu Python 3.10 trở lên; detector chỉ dùng Python standard library:

```bash
python3 -m unittest discover -s tests -q
python3 -m detector.detect --input samples/sysmon-synthetic.jsonl
python3 -m detector.detect --input dataset_benign_mshta/logs/BEN-M01-01-sysmon.jsonl
python3 -I tools/scoreboard.py
```

---

## Hai thí nghiệm trình diễn trong Windows VM

| Video | Thí nghiệm | Kết quả |
|---|---|---|
| `Alert Demo.mp4` | Phát lại log Sysmon của 117 tiến trình lành tính xen với 5 chuỗi mô phỏng. | Phát hiện **5/5 chuỗi**, với **6 cảnh báo đúng**. Lượt quay loại khỏi đầu vào 3 ca HTA loopback đã biết gây cảnh báo nhầm. |
| `Detector ON OFF.mp4` | Dừng bộ đọc Sysmon rồi bật lại với cùng tệp SQLite. | Sau khi bật lại, detector phát **M2 `high`** và xác minh bằng GUID rằng `mshta.exe` là tiến trình cha của `cmd.exe /c calc.exe`. |

Lượt Alert Demo đầy đủ có **120 tiến trình lành tính** và vẫn ghi nhận **3 cảnh báo nhầm M1**, tổng cộng 9 cảnh báo. [Cách chạy và bằng chứng hai ca kiểm thử](docs/14-hai-ca-kiem-thu-detector.md) · [Kết quả và giới hạn của chế độ luồng](docs/13-detector-theo-luong.md)

### Alert Demo

https://github.com/user-attachments/assets/079f94ba-3132-475f-9eec-3cb5d26007e5

### Detector ON OFF

https://github.com/user-attachments/assets/85eaf890-957b-4617-9809-e24356c7cc52

---

## Thu telemetry trong Windows VM

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\tools\export-sysmon.ps1 `
  -OutputPath .\run-sysmon.jsonl `
  -StartTime (Get-Date).AddMinutes(-10)
```

Trên host Linux/QEMU:

```bash
export LOLBIN_VM='Win11-Malware'
python3 tools/vm_lab.py R01-01
python3 tools/atomic_vm_lab.py ART-R02 T1218.011-2
```

---

## Dữ liệu, quyền riêng tư và ghi công

Repo chia sẻ log giả lập, hai tập benign JSONL đã ẩn danh và tài liệu tổng hợp. Log thô, ảnh VM và dữ liệu bên thứ ba (đặc biệt `raw/datasets/`) được giữ cục bộ để tránh lộ thông tin máy/tài khoản hoặc vi phạm giấy phép phân phối. Xem [CONTRIBUTING.md](CONTRIBUTING.md).

- Nguồn benign `rundll32`: NextronSystems/evtx-baseline (Apache-2.0) và fkie-cad/socbed-eval-acsac-2021 (MIT).
- Nguồn benign `mshta`: 15 lượt nhóm tự thu trong VM (12 HTA cục bộ, 3 qua HTTP loopback).
