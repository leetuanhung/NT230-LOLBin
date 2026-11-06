---
title: LOLBin
type: concept
status: active
updated: 2026-11-06
tags: [lolbin, windows, detection]
sources: ["[[docs/01-khao-sat-nghien-cuu]]", "[[wiki/sources/lolbin-classification-criteria]]", "https://attack.mitre.org/techniques/T1218/", "https://lolbas-project.github.io/"]
---

# LOLBin

LOLBins là các binary hợp pháp có chức năng mà attacker có thể lợi dụng. Việc một binary được ký hoặc có sẵn trong Windows không làm cho mọi lần chạy của nó trở thành benign.

## Tiêu chí phân loại

Theo [[wiki/sources/lolbin-classification-criteria|tiêu chí do người dùng cung cấp]], một LOLBin/LOLLib/LOLScript trong phạm vi này cần đồng thời: (1) là tệp được Microsoft ký hoặc có nguồn gốc Microsoft; (2) có chức năng bổ sung ngoài use case thông thường, trừ ngoại lệ application whitelisting bypass; và (3) có chức năng hữu ích cho APT hoặc red team.

Đây là tiêu chí phân loại ở cấp artifact, không phải rule kết luận một process execution là malicious. Detection vẫn phải dựa trên command line, parent–child, nguồn tệp, network và các tín hiệu liên quan.

## Nguyên tắc detection

Không kết luận từ tên process đơn lẻ. Cần kết hợp:

- binary và full command line;
- argument, URL, DLL/HTA path;
- parent, child và execution chain;
- chữ ký/hash và vùng user-writable;
- network, DNS hoặc module load;
- người dùng, host và scenario.

Do đó, `mshta.exe xuất hiện` chỉ là quan sát; `mshta với nguồn bất thường + parent hiếm + child/network liên quan` mới là giả thuyết detection mạnh hơn.

## Trong đồ án

Hai entity được chọn là [[wiki/entities/mshta|mshta.exe]] và [[wiki/entities/rundll32|rundll32.exe]]. Dataset và rule phải có benign controls để đo false positive.

[[wiki/index|Wiki Home]]

