---
title: Câu hỏi còn mở
type: tracker
status: active
updated: 2026-11-06
tags: [questions, gaps, decisions]
sources: []
---

# Câu hỏi còn mở

## Cần quyết định sau khi dựng lab

- Hypervisor đã chốt QEMU/KVM qua Virtual Machine Manager; edition/version/build Windows vẫn cần xác nhận sau cài đặt.
- Sysmon config nào thu đủ Event ID 1 mà không tạo quá nhiều log?
- Có cần Event ID 7 cho `rundll32` trong phiên bản đầu không?
- R2 hiện yêu cầu IP công cộng; lab cô lập sẽ dùng đích nội bộ nào để kiểm chứng network correlation, và có cần rule lab riêng không?
- M02-03 cho thấy `mshta` tạo `notepad.exe` không khớp M2 vì Notepad chưa thuộc nhóm child theo dõi; cần quyết định đây là giới hạn chủ đích hay mở rộng rule sau khi có thêm benign evidence.
- Atomic `T1218.005-10` (`mshta → PowerShell`) và `T1218.011-9` (`pcwutl.dll,LaunchApplication`) đều cho FN: nên mở rộng M2/R1 hay tạo rule riêng sau khi thu benign đối chứng?
- Benign scenarios nào thực tế và tái lập được trên VM?
- Đơn vị đánh giá cuối là target execution hay process subtree?

## Chỉ quyết định sau pilot dataset

- Feature nào thực sự có dữ liệu ổn định?
- Có đủ số scenario để GroupKFold hay nên leave-one-scenario-out?
- Isolation Forest có thêm giá trị hay chỉ làm loãng phần chính?

Các câu hỏi đã giải quyết phải được chuyển vào trang phù hợp và ghi ở [[wiki/log|log]], không chỉ xóa khỏi danh sách.

[[wiki/index|Wiki Home]]

