---
title: Trạng thái hiện tại của đồ án
type: project
status: active
updated: 2026-11-06
tags: [status, progress, artifacts, next-step]
sources: ["[[wiki/methods/rule-detector]]", "[[wiki/project/learning-progress]]", "[[wiki/project/windows-lab]]"]
---

# Trạng thái hiện tại của đồ án

## Đã có artifact kiểm chứng

- Detector Python offline cho M1, M2, R1, R2 tại `detector/detect.py`.
- Evaluator theo `run_id` tại `detector/evaluate.py`.
- Ba rule Sigma tham khảo và đặc tả correlation R2 trong `rules/`.
- Script PowerShell xuất Event ID 1/3 tại `tools/export-sysmon.ps1`.
- Dataset JSONL giả lập tại `samples/sysmon-synthetic.jsonl`.
- 13 unit tests đã chạy thành công trên máy phân tích, kiểm tra lại ngày 06/11/2026 sau khi thêm Atomic runner.
- Dữ liệu mẫu gồm 7 process events; detector tạo 4 alert như thiết kế mẫu.

## Đang chuẩn bị

- VM đã được tạo trên QEMU/KVM và đã tới menu boot ISO theo ảnh người dùng gửi trong chat.
- Kết quả PowerShell mới nhất ngày 06/11/2026 xác nhận Windows 10 Enterprise Evaluation, version 2009, display version 26H2, 64-bit; VM QEMU Q35 + ICH9 có 4 logical processors, khoảng 5.0 GiB RAM và volume C: khoảng 74 GB với khoảng 45 GB trống. OS build hiện báo `26300`, khác với ảnh trước báo `26100.1`; cần đối soát trước khi chốt hồ sơ. Network mode, TPM và Secure Boot vẫn chưa xác nhận; `Get-Tpm` không trả về giá trị. Snapshot `01-clean-windows` đã được tạo, VM ở trạng thái Shutoff.
- Sysmon đã cài thành công từ `Sysmon64.exe -accepteula -i`; `Sysmon64` và `SysmonDrv` đã khởi động, dịch vụ `Sysmon64` đang Running. Đã xác minh Event ID 1 thật từ provider `Microsoft-Windows-Sysmon`, gồm `Notepad.exe` và quan hệ parent `explorer.exe`. Sau khi bật cấu hình network tối thiểu, đã xác minh Event ID 3 thật với DNS nội bộ và HTTPS của Edge; event có `ProcessGuid`, thời gian, IP nguồn/đích và `Initiated`.
- Đã xác minh bằng `virsh snapshot-list`: snapshot `02-sysmon-installed` tồn tại, tạo lúc 2026-11-06 09:37:17 +0700, trạng thái `shutoff`; cùng với `01-clean-windows`, hai mốc rollback chính đã có.

## Dataset pilot đã có

- Đã có lượt benign thủ công `B01-01`, scenario tự xây và bốn lượt Atomic nguyên bản được tự động thu. Tổng hợp hiện có 16 run đủ điều kiện: `TP=9, TN=4, FP=0, FN=3`; Precision 1.0, Recall 0.75, F1 0.8571, FPR 0.0. Hai FN mới là `ART-M10` (`mshta → PowerShell`) và `ART-R09` (`rundll32 pcwutl.dll,LaunchApplication`); giữ nguyên để phản ánh khoảng trống rule. Metric chỉ mô tả pilot có kiểm soát, chưa phải kết quả tổng quát.
- QEMU Guest Agent đã hoạt động; `tools/vm_lab.py` tự chạy scenario vô hại, xuất và kéo telemetry, tạo journal/result/evaluation. `tools/summarize_runs.py` tổng hợp các run.
- `tools/atomic_vm_lab.py` chạy từng Atomic test local-only trong allowlist, không sửa định nghĩa nguồn; tự lưu execution log, Sysmon, metadata, cleanup, detector result và evaluation.

## Chưa có

- Logistic Regression đã train/evaluate.
- Xác nhận ba Sigma YAML qua pySigma/backend/SIEM.

## Bước kế tiếp

1. Phân tích ba FN theo feature/rule coverage trước khi quyết định mở rộng rule.
2. Thu thêm benign `rundll32` có `pcwutl.dll`, `url.dll` và các parent process hợp lệ để tránh sửa rule chỉ theo positive test.
3. Sau khi khóa feature schema mới xây supervised Logistic Regression và chia theo scenario, không chia ngẫu nhiên các biến thể gần trùng.

Liên quan: [[wiki/project/roadmap|roadmap]], [[wiki/project/safety|an toàn]], [[wiki/index|Wiki Home]].

