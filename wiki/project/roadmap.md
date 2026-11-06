---
title: Lộ trình thực hiện
type: project
status: active
updated: 2026-11-06
tags: [roadmap, checklist, project]
sources: ["[[docs/03-lo-trinh-trien-khai]]", "[[docs/09-viec-can-lam-tiep-theo]]"]
---

# Lộ trình thực hiện

## Trạng thái hiện tại — đã qua mốc dựng lab

VM Windows, Sysmon Event ID 1/3, ba snapshot và kênh QEMU Guest Agent đã được xác minh. Detector baseline đã chạy trên 16 run đủ điều kiện, với `TP=9`, `TN=4`, `FP=0`, `FN=3`. Đây vẫn là pilot có kiểm soát, chưa phải metric tổng quát.

- [x] Tạo Windows VM và ghi hồ sơ lab.
- [x] Kiểm tra snapshot, mạng lab và an toàn.
- [x] Tạo snapshot `01-clean-windows`, `02-sysmon-installed`, `03-scenario-ready`.
- [x] Cài Sysmon và xác minh Event ID 1/3.
- [x] Chạy benign và simulated-abuse runs có journal/evaluation.
- [x] Có detector rule baseline M1/M2/R1/R2.

## Sprint kế tiếp — dữ liệu và phân tích lỗi

1. Phân tích ba FN hiện có.
2. Thu thêm benign controls cho `mshta.exe` và `rundll32.exe`, nhất là `pcwutl.dll`, `url.dll` và các parent hợp lệ.
3. Hoàn thiện scenario table, run journal và bảng processed dataset.
4. Quyết định FN nào là khoảng trống rule và FN nào là giới hạn phạm vi.

## Sau khi dataset được khóa

5. Freeze feature schema, tránh leakage và chia dữ liệu theo scenario/variant.
6. Huấn luyện Logistic Regression.
7. So sánh rule baseline với Logistic Regression trên cùng tập test.
8. Phân tích FP/FN, tái lập từ snapshot và hoàn thiện báo cáo/demo.

[[wiki/overview|Tổng quan]] · [[wiki/index|Wiki Home]]

