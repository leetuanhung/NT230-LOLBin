---
title: Sysmon và telemetry
type: technical
status: active
updated: 2026-11-06
tags: [sysmon, telemetry, windows]
sources: ["[[wiki/sources/microsoft-sysmon]]", "[[docs/02-phuong-phap-va-kien-truc]]"]
---

# Sysmon và telemetry

Sysmon ghi nhận sự kiện hệ thống; nó không tự quyết định một lần chạy là benign hay malicious.

## Event ID trọng tâm

| ID | Dùng để trả lời |
|---:|---|
| 1 | Process nào chạy, command line gì, parent nào gọi, GUID nào liên kết? |
| 3 | Process có kết nối network nào? Microsoft ghi event này tắt mặc định do volume; phải bật và kiểm tra cấu hình. |
| 7 | Module/DLL nào được nạp? Có thể tạo nhiều log. |
| 22 | Process truy vấn DNS nào? |

## Trường lõi của Event ID 1

`UtcTime`, `Computer`, `Image`, `OriginalFileName`, `CommandLine`, `ProcessGuid`, `ParentProcessGuid`, `ParentImage`, `ParentCommandLine`, `User`, `Hashes`.

Dùng `Computer + ProcessGuid` để nối sự kiện trong dataset nhiều máy; PID có thể được tái sử dụng. Không thấy Event ID 3 không tự chứng minh “không có network” nếu sensor hoặc filter chưa được xác nhận.

## Trạng thái lab

Chưa có Event ID 1/3 thật trong vault. Bản Microsoft đã lưu dài hạn tại `raw/vendor/microsoft/`; xem [[wiki/sources/microsoft-sysmon|source note]].

## Vai trò trong đồ án

Telemetry gốc đi vào [[wiki/methods/dataset-and-labeling|dataset]], được biến thành feature cho [[wiki/methods/detection-strategy|detector]], nhưng phải giữ nguyên log thô để kiểm tra lại.

[[wiki/index|Wiki Home]]

