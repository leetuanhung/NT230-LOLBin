# R2 — rundll32 không arguments rồi có external network

Đây là đặc tả theo các thành phần `logsource`, `detection`, `falsepositives`, `level` của Sigma; bản chạy là Python correlation trong `detector/detect.py`.

## Logsource

- Windows Sysmon Event ID 1: ProcessCreate.
- Windows Sysmon Event ID 3: NetworkConnect (phải bật và xác minh cấu hình).

## Detection

1. EID 1 có `Image` hoặc `OriginalFileName` là `rundll32.exe`.
2. `CommandLine` chỉ chứa đường dẫn/tên executable, không có arguments.
3. EID 3 có cùng `Computer` và `ProcessGuid`, `Initiated=true`, `DestinationIp` là IP công cộng.
4. EID 3 xảy ra từ 0 đến 60 giây sau EID 1 theo `UtcTime`.

Kết quả giữ `rule_id=R2`, `match_reason`, process GUID, destination IP/port và thời gian network event. Việc không thấy EID 3 không chứng minh không có network nếu chưa xác nhận collector.

## False positives

Workflow hợp lệ nhưng hiếm của phần mềm, quản trị hoặc hỗ trợ có thể tạo cùng tín hiệu. Ngoại lệ chỉ được thêm sau khi kiểm chứng benign scenario trong lab.

## Level

`high` để ưu tiên điều tra, không phải kết luận malware.

## Nguồn

- [Microsoft Sysmon Event ID 1/3](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Elastic: Unusual Network Connection via RunDLL32](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_unusual_network_connection_via_rundll32)

