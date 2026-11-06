---
title: Lộ trình thực hiện
type: project
status: active
updated: 2026-11-06
tags: [roadmap, checklist, project]
sources: ["[[docs/03-lo-trinh-trien-khai]]", "[[docs/09-viec-can-lam-tiep-theo]]"]
---

# Lộ trình thực hiện

## Mốc hiện tại — quan sát một process

Tiến độ: VM QEMU/KVM đã tạo và tới menu boot ISO; Windows chưa được xác nhận cài xong. Prototype rule/evaluator đã được viết sớm và kiểm thử giả lập, nhưng không thay thế các bước lab bên dưới.

- [ ] Tạo Windows 10/11 VM.
- [ ] Ghi edition, version, OS build, CPU/RAM/disk và network mode vào [[wiki/project/windows-lab|hồ sơ lab]].
- [ ] Kiểm tra [[wiki/project/safety|mạng và snapshot]].
- [ ] Snapshot `01-clean-windows`.
- [ ] Cài [[wiki/telemetry/sysmon|Sysmon]] với Event ID 1.
- [ ] Snapshot `02-sysmon-installed`.
- [ ] Mở Notepad và tìm Event ID 1.
- [ ] Giải thích `Image`, `CommandLine`, `ParentImage`, `ProcessGuid`, `ParentProcessGuid`.

Chỉ khi qua mốc này mới chốt schema, thu benign, thiết kế marker scenario, viết rule và train model theo thứ tự.

## Các mốc sau

1. Schema + run journal.
2. Thu ≥3 benign scenarios.
3. Thu ≥3 safe marker variants.
4. Rule baseline.
5. Logistic Regression và [[wiki/methods/evaluation|evaluation]].
6. Error analysis, tái lập, báo cáo/demo.

[[wiki/overview|Tổng quan]] · [[wiki/index|Wiki Home]]

