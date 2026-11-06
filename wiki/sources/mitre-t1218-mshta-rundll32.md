---
title: MITRE ATT&CK T1218.005 và T1218.011
type: source-note
status: reviewed
updated: 2026-11-06
tags: [source, mitre, mshta, rundll32, t1218]
sources: ["[[raw/vendor/mitre/t1218.005-mshta.html]]", "[[raw/vendor/mitre/t1218.011-rundll32.html]]", "https://attack.mitre.org/techniques/T1218/005/", "https://attack.mitre.org/techniques/T1218/011/"]
---

# MITRE ATT&CK T1218.005 và T1218.011

## Fact từ nguồn

- `mshta.exe` chạy HTA và có thể thực thi nội dung script; ATT&CK ánh xạ lạm dụng này vào T1218.005.
- `rundll32.exe` gọi chức năng export trong DLL/CPL; ATT&CK ánh xạ lạm dụng này vào T1218.011.
- Với `rundll32`, export có thể được chỉ định bằng tên hoặc ordinal.
- Binary hợp lệ không làm mọi lượt chạy benign; command line, nguồn tệp, parent–child và hành vi sau đó cung cấp ngữ cảnh.

## Tổng hợp cho dự án

ATT&CK giải thích cơ chế và ví dụ threat behavior. Nó không đưa ra ngưỡng chính xác cho M1/M2/R1/R2. Các rule dự án là giả thuyết detection có thể giải thích, phải được kiểm chứng bằng benign và marker runs.

## Giới hạn

Procedure examples là mô tả lịch sử threat actor, không phải kịch bản để chạy trong lab. Đồ án chỉ dùng marker vô hại.

Liên quan: [[wiki/entities/mshta|mshta.exe]], [[wiki/entities/rundll32|rundll32.exe]], [[wiki/project/safety|an toàn lab]], [[wiki/index|Wiki Home]].

