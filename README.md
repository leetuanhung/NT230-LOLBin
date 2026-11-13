# LOLBin Abuse Detection

Đồ án phát hiện hành vi lạm dụng `mshta.exe` (T1218.005) và `rundll32.exe` (T1218.011) từ Sysmon Event ID 1/3 trong Windows VM.

Repository gồm rule baseline có thể giải thích, bộ đánh giá theo từng lượt thí nghiệm, công cụ tự động hóa QEMU/KVM và knowledge base Obsidian. Phạm vi thực hành chỉ dùng VM được kiểm soát, snapshot/rollback và marker vô hại; xem [SAFETY.md](SAFETY.md).

## Trạng thái hiện tại

- Sysmon v15.22 đã được xác minh với Event ID 1 và Event ID 3 trong Windows VM.
- Có ba snapshot lab: `01-clean-windows`, `02-sysmon-installed`, `03-scenario-ready`.
- Detector offline triển khai bốn rule giả thuyết M1, M2, R1, R2.
- 13 unit tests đang đạt.
- Pilot hiện có 16 run đủ điều kiện: `TP=9`, `TN=4`, `FP=0`, `FN=3`; Precision `1.0`, Recall `0.75`, F1 `0.8571`, FPR `0.0`.
- Đây là kết quả pilot có kiểm soát, không phải tuyên bố hiệu năng tổng quát trên môi trường doanh nghiệp.

Kết quả máy đọc được nằm tại [reports/pilot-evaluation.json](reports/pilot-evaluation.json); diễn giải và câu hỏi mở nằm tại [wiki/project/current-status.md](wiki/project/current-status.md).

## Cấu trúc

| Thư mục | Nội dung |
|---|---|
| `detector/` | Detector offline và evaluator theo `run_id` |
| `rules/` | Rule M1/M2/R1/R2 và đặc tả correlation |
| `tools/` | Xuất Sysmon, review run và tự động hóa VM/Atomic |
| `tests/` | Unit tests cho detector/evaluator |
| `samples/` | Telemetry giả lập an toàn để kiểm thử |
| `wiki/` | Knowledge base, nguồn, phương pháp và quyết định dự án |
| `docs/` | Tài liệu nền tảng, kiến trúc và threat model |
| `raw/catalog/` | Catalog/hash artifact gốc; raw telemetry không được công khai |
| `dataset_benign_rundll32/` | Telemetry `rundll32.exe` lành từ dataset đã công bố sẵn, dùng đo báo nhầm R1/R2 |

## Chạy nhanh trên máy phân tích

Yêu cầu Python 3.10 trở lên; detector chỉ dùng Python standard library.

```bash
python3 -m unittest discover -s tests -v
python3 -m detector.detect --input samples/sysmon-synthetic.jsonl
```

Tổng hợp lại các run cục bộ nếu bạn có `reports/runs/`:

```bash
python3 tools/summarize_runs.py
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

Raw Sysmon logs, execution logs, VM images, PDF và vendor snapshots không được đưa lên repository công khai. Chúng có thể chứa hostname, username, IP, đường dẫn máy cá nhân hoặc nội dung có giấy phép riêng. Repository chỉ chia sẻ synthetic sample, catalog/hash và metric tổng hợp.

Ngoại lệ là `dataset_benign_rundll32/`: toàn bộ event ở đó đến từ hai dataset đã công bố công khai (NextronSystems/evtx-baseline, Apache-2.0; fkie-cad/socbed-eval-acsac-2021, MIT), không phải log thu từ máy cá nhân hay VM của nhóm. Ghi công, giới hạn và cách tái tạo nằm ở [dataset_benign_rundll32/README.md](dataset_benign_rundll32/README.md).

## Đọc tiếp

- [Wiki Home](wiki/index.md)
- [Phương pháp và kiến trúc](docs/02-phuong-phap-va-kien-truc.md)
- [Threat model](docs/06-threat-model.md)
- [Detector README](detector/README.md)
- [Dataset hành vi bình thường của rundll32](dataset_benign_rundll32/README.md)
- [Hướng dẫn cộng tác](CONTRIBUTING.md)
- [Ghi chú tổng quan đồ án](docs/10-ghi-chu-tong-quan-do-an.md)

