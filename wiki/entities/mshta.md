---
title: mshta.exe
type: entity
status: active
updated: 2026-11-06
tags: [lolbin, mshta, t1218]
sources: ["[[wiki/sources/mitre-t1218-mshta-rundll32]]", "[[wiki/sources/sigma-elastic-detection-rules]]", "[[docs/01-khao-sat-nghien-cuu]]"]
---

# mshta.exe

`mshta.exe` là Windows binary dùng để chạy HTML Application (HTA), có thể chứa HTML và script. MITRE ATT&CK ánh xạ hành vi proxy execution liên quan tới T1218.005.

## Vì sao có thể bị lợi dụng?

Khả năng chạy HTA/script cho phép nội dung được thực thi dưới một binary hợp pháp. Điều này không có nghĩa mọi HTA là độc hại; nội dung, nguồn và chuỗi hành vi quyết định mức nghi ngờ.

## Tín hiệu cần quan sát

- URL hoặc đường dẫn local/user-writable trong command line.
- Kiểu extension và cách biểu diễn argument.
- Parent process bất thường hoặc cặp parent–child hiếm.
- Child process được sinh ra.
- DNS/network liên quan tới đúng `ProcessGuid`.

## Rule dự án

- M1 tạo feature từ `CommandLine`: URL, inline script và phân lớp HTA path (`user_writable`, `unc`, ...).
- M2 xem cặp parent–child; GUID xác minh instance cụ thể, còn `parent_child_pair` là derived feature.
- `user_writable` hiện là heuristic theo chuỗi đường dẫn, chưa kiểm tra ACL thật.

## Quan hệ trong wiki

Là một [[wiki/concepts/lolbin|LOLBin]], được quan sát bằng [[wiki/telemetry/sysmon|Sysmon]], đưa vào [[wiki/methods/dataset-and-labeling|dataset]] và đánh giá bằng [[wiki/methods/detection-strategy|chiến lược detection]].

[[wiki/index|Wiki Home]]

