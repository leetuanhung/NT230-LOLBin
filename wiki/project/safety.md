---
title: An toàn lab
type: project
status: active
updated: 2026-11-04
tags: [safety, lab, vm]
sources: ["[[SAFETY]]", "[[docs/06-threat-model]]"]
---

# An toàn lab

## Bắt buộc

- Windows VM do người học kiểm soát, có snapshot và rollback đã kiểm tra.
- Marker vô hại; chỉ tác động tài nguyên test.
- Không payload phá hoại, C2 Internet, credential theft, exfiltration, persistence ngoài phạm vi hoặc phát tán mẫu.
- Kiểm tra adapter/routing; tên “host-only” không tự chứng minh cô lập.
- Xuất log trước rollback.

## Khi có bất thường

Dừng thí nghiệm, cô lập VM, ghi nhận hiện tượng và kiểm tra với người hướng dẫn. Không chuyển tệp lạ về máy chính.

An toàn là điều kiện của mọi bước trong [[wiki/project/roadmap|roadmap]], không phải phụ lục làm sau.

[[wiki/index|Wiki Home]]

