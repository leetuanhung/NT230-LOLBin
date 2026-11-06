---
title: Microsoft Windows 11 cho lab
type: source-note
status: reviewed
updated: 2026-11-06
tags: [source, microsoft, windows-11, lab, vm]
sources: ["[[raw/vendor/microsoft/windows-11-enterprise-evaluation.html]]", "[[raw/vendor/microsoft/windows-11-26h2-release-health.md]]", "https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise", "https://learn.microsoft.com/en-us/windows/release-health/status-windows-11-26h2"]
---

# Microsoft Windows 11 cho lab

## Fact từ nguồn tại ngày tải

- Microsoft ghi Windows 11 26H2 đã available cho các thiết bị đủ điều kiện vào 28/10/2026.
- Evaluation Center cung cấp Windows 11 Enterprise 26H2 x64/Arm64 và bản evaluation đầy đủ 90 ngày, không cần product key.
- Khi evaluation hết hạn, Microsoft cảnh báo desktop đổi nền, có thông báo và máy có thể tắt mỗi giờ.

## Quyết định/tư vấn hiện tại

- Nếu có license: ưu tiên Windows 11 Pro 26H2 x64.
- Nếu lab ngắn hạn và không có license: Enterprise Evaluation 26H2 x64 là lựa chọn chính thức, nhưng phải theo dõi hạn 90 ngày.
- Dùng English (United States) để khớp tài liệu và giao diện demo; cấu hình đề xuất 2–4 vCPU, 6–8 GB RAM, 80 GB disk động, UEFI và virtual TPM 2.0.

## Trạng thái dự án

Người dùng đã tạo VM bằng Virtual Machine Manager trên QEMU/KVM và tới menu UEFI chọn boot device. Ảnh chỉ xuất hiện trong chat, chưa được ingest vào `raw/`; vì vậy chưa có artifact trong vault xác nhận Windows đã cài, edition/build hay snapshot.

Liên quan: [[wiki/project/windows-lab|Windows lab]], [[wiki/project/safety|an toàn]], [[wiki/project/roadmap|roadmap]], [[wiki/index|Wiki Home]].

