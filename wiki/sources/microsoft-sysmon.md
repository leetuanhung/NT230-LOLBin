---
title: Microsoft Sysmon — telemetry tiến trình và mạng
type: source-note
status: reviewed
updated: 2026-11-06
tags: [source, microsoft, sysmon, telemetry]
sources: ["[[raw/vendor/microsoft/sysmon-overview.md]]", "[[raw/vendor/microsoft/sysmon-events.md]]", "https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon", "https://learn.microsoft.com/en-us/windows/security/operating-system-security/sysmon/sysmon-events"]
---

# Microsoft Sysmon — telemetry tiến trình và mạng

## Fact từ nguồn

- Sysmon tạo telemetry mức thấp về hoạt động hệ thống; event là quan sát, không phải kết luận malicious.
- Event ID 1 ghi process creation, full command line, parent process và `ProcessGuid` để correlation.
- Event ID 3 ghi network connection gắn với process; Microsoft nêu event này bị tắt mặc định do dung lượng và nên bật có chọn lọc.
- Ý nghĩa tăng lên khi nhiều event được nối thành timeline thay vì đọc riêng lẻ.

## Quyết định dự án

1. Xác minh Event ID 1 trước bằng một process benign.
2. Bật và kiểm tra Event ID 3 trước khi thử R2.
3. Không xem việc thiếu Event ID 3 là bằng chứng “process không có network”.
4. Nối event bằng `Computer + ProcessGuid`; thời gian là điều kiện bổ sung.

## Giới hạn

Nguồn mô tả sensor và event schema, không cung cấp ground truth hay detector hoàn chỉnh. Dữ liệu thực tế còn phụ thuộc Sysmon config và filter của lab.

Liên quan: [[wiki/telemetry/sysmon|Sysmon]], [[wiki/methods/rule-detector|rule detector]], [[wiki/index|Wiki Home]].

