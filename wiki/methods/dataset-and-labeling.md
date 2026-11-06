---
title: Dataset và gán nhãn
type: method
status: planned
updated: 2026-11-06
tags: [dataset, labeling, leakage]
sources: ["[[docs/02-phuong-phap-va-kien-truc]]", "[[docs/07-ho-so-trao-doi]]"]
---

# Dataset và gán nhãn

## Đơn vị dữ liệu

- `scenario_id`: một kiểu hành vi/hoàn cảnh.
- `variant_id`: biến thể có chủ đích của scenario.
- `run_id`: một lượt chạy cụ thể.
- process event/subtree: telemetry sinh ra trong lượt chạy.

Một scenario không phải một dòng. Lặp một scenario giúp kiểm tra tái lập nhưng không tạo ra nhiều hành vi độc lập.

Khi chấm rule baseline, một run có nhiều event hoặc nhiều alert vẫn chỉ có một outcome: alert hoặc không alert.

## Schema tối thiểu

Có thể dùng `tools/capture-run.ps1` trong Windows VM để ghi thời gian đầu/cuối và xuất EID 1/3 thành file riêng cho từng `run_id`; `tools/review_run.py` trên máy phân tích tóm tắt log và GUID ứng viên. Metadata do script tạo chỉ là khai báo ban đầu (`verification=pending_review`). Người vận hành phải đối chiếu hành động, thời gian và process liên quan trước khi xác nhận `run_status=success`, `telemetry_status=complete` trong journal. Xem [[wiki/methods/rule-detector|detector]] và [[wiki/index|Wiki Home]].

Quản lý thử nghiệm, process fields từ [[wiki/telemetry/sysmon|Sysmon]], network/DNS/module nếu có, trạng thái `success/blocked/failed/telemetry_missing`, marker evidence và đường dẫn log thô.

Journal tối thiểu cho evaluator hiện có: `run_id`, `Computer`, `label`, `process_guids`, `run_status`, `telemetry_status`. Nhãn phải đến từ thiết kế scenario và bằng chứng chạy, không lấy alert của detector làm ground truth. Detector chỉ đọc telemetry; evaluator mới đọc cả detector result và journal.

Run lỗi, thiếu telemetry, thiếu process result hoặc thiếu P0 fields phải được loại và báo riêng, không tự biến thành FN/TN.

## Chống leakage

Không random split theo row. Group theo scenario/variant bằng GroupKFold, leave-one-scenario-out hoặc giữ scenario chưa dùng để tune làm test cuối. Không đưa `run_id`, `scenario_id`, tên marker hay đường dẫn chứa chữ chỉ nhãn vào feature.

Nguồn ngoài như [[wiki/sources/atomic-red-team-amides-socbed|Atomic Red Team, AMIDES và SOCBED]] có vai trò khác nhau: Atomic cung cấp scenario template, AMIDES cung cấp benign command-line corpus phụ, SOCBED cung cấp log nền/iteration. Không trộn chúng với lab runs như cùng một phân phối; metric nội bộ và external sanity check phải báo riêng.

## Liên quan

[[wiki/methods/detection-strategy|Detection]] · [[wiki/methods/evaluation|Evaluation]] · [[wiki/project/roadmap|Roadmap]] · [[wiki/index|Wiki Home]]

