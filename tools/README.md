# Hướng dẫn thư mục `tools/`

Chứa các script phụ trợ phục vụ thu thập log, đánh giá và tái lập. Nếu bạn chỉ muốn xem kết quả hoặc đọc code detector thì **không cần mở thư mục này**.

## 1. Chấm điểm & kiểm tra hồi quy (hay dùng nhất)

| File | Công dụng |
|---|---|
| `scoreboard.py` | Chấm và xuất bảng tổng hợp `r8` so với `26-rules` v1 trên toàn bộ mẫu cục bộ (VM + Vòng 1–8) |
| `replay_rule_baseline.py` | Tái lập bảng trước/sau trên 76 capture phát triển |
| `evaluate_current_detector.py` | Tiện ích tính khoảng Wilson 95% và đường dẫn tập dữ liệu |
| `compare_dns_evidence.py` | Kiểm chứng Event ID 22 chỉ bổ sung bằng chứng DNS |
| `measure_tradeoff.py` | Đo đánh đổi giữa lượng log Sysmon và số ca phát hiện |
| `benchmark_stream.py` · `test_dataset_mixed_stream.py` · `run_vm_stream_trial.py` | Kiểm thử độ trễ và độ khớp của chế độ luồng |

## 2. Thu thập log trên Windows VM

| File | Công dụng |
|---|---|
| `sysmon-lab-config.xml` | Cấu hình Sysmon mẫu cho Event ID 1, 3, 7, 11, 22 |
| `export-sysmon.ps1` · `watch-sysmon.ps1` · `capture-run.ps1` | Script PowerShell xuất và theo dõi log Sysmon trong VM |
| `vm_lab.py` · `atomic_vm_lab.py` | Tự động chạy kịch bản marker / Atomic Red Team local-only qua QEMU Guest Agent |
| `scenario_runner.py` · `review_run.py` · `summarize_runs.py` | Chạy kịch bản benign, rà soát và tổng hợp lượt thu VM |
| `benign-collector/` | Bộ công cụ thu thập và ẩn danh log benign |

## 3. Script cố định của từng vòng đánh giá công khai

**Không chỉnh sửa** vì mã băm SHA-256 của các file này nằm trong `freeze*.txt` tương ứng:

- `score_external_attacks.py` · `score_heldout.py` · `nextron_baseline.py` (Vòng 1–4 & held-out)
- `round5.py` · `round6.py` · `round7.py` · `round8.py` (tải, trích lọc, gom nhóm mẫu lệnh và chấm Vòng 5–8)
- `heldout3/` · `heldout4/` · `heldout5/` (danh sách kịch bản lành tính v3–v5 đã khóa)

Quay lại [trang chủ đồ án](../README.md).
