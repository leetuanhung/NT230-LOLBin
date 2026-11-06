---
title: rundll32.exe
type: entity
status: active
updated: 2026-11-06
tags: [lolbin, rundll32, t1218]
sources: ["[[wiki/sources/mitre-t1218-mshta-rundll32]]", "[[wiki/sources/sigma-elastic-detection-rules]]", "[[raw/vendor/microsoft/rundll32.md]]", "[[docs/01-khao-sat-nghien-cuu]]"]
---

# rundll32.exe

`rundll32.exe` là Windows binary dùng để gọi một exported function trong DLL. MITRE ATT&CK ánh xạ hành vi proxy execution liên quan tới T1218.011.

## Cách hiểu cơ chế

Ý tưởng cú pháp là `rundll32 <đường-dẫn-DLL>,<tên-export> [đối-số]`. Tên binary không đủ để kết luận; phải hiểu DLL nào được nạp, từ đâu, export nào được gọi và ai khởi tạo process.

DLL target là thư viện được nạp; export là chức năng công khai được gọi. Export có thể dùng tên (`OpenPanel`) hoặc ordinal (`#2`). Ordinal là tín hiệu hunting, không tự chứng minh malicious.

## Tín hiệu cần quan sát

- DLL path nằm ở thư mục user-writable hoặc vị trí hiếm.
- DLL unsigned/untrusted hoặc hash chưa biết, nếu telemetry có trường này.
- Export/argument bất thường.
- Parent process và child/network tiếp theo.
- Module load được nối đúng process.

## Rule dự án

- R1 kiểm tra inline script, DLL/CPL/OCX ở `user_writable`/UNC và export ordinal.
- R2 nối EID 1 với EID 3 bằng `Computer + ProcessGuid`, yêu cầu `rundll32` không arguments, kết nối chủ động tới IP công cộng trong 60 giây.
- IP private như `10.0.0.5` không khớp biến thể R2 hiện tại.

## Quan hệ trong wiki

Là một [[wiki/concepts/lolbin|LOLBin]]. [[wiki/telemetry/sysmon|Event ID 1]] là nền tảng; Event ID 7 chỉ thêm khi có câu hỏi rõ và kiểm soát được dung lượng log.

[[wiki/index|Wiki Home]]

