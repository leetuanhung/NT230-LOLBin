# Microsoft, Splunk và Elastic: trường log cho LOLBin

> **Ghi chú phạm vi (04/11/2026):** đây là research note cũ cho `mshta + regsvr32`. Đề tài hiện tại dùng `mshta + rundll32`; chỉ giữ file này để tham khảo cách đọc rule công khai và false positive.

## Những trường nào xuất hiện trong rule công khai cho mshta và regsvr32?

### Takeaway
Ba bộ quy tắc cùng bắt đầu từ process creation, đặc biệt tên/đường dẫn binary, command line và parent; các rule chất lượng hơn nối chuỗi child process và network bằng định danh tiến trình.

### Cited Findings
- Microsoft sample query dùng `DeviceProcessEvents`, lọc `InitiatingProcessFileName =~ 'mshta.exe'` và `InitiatingProcessCommandLine contains '<script>'`. Vì đây là các trường **initiating process** trên sự kiện child, ý nghĩa thực của truy vấn hẹp hơn câu văn mô tả “khi mshta chạy”; cần đọc query thay vì chỉ đọc mô tả. Kho truy vấn này đã lưu trữ, chỉ đọc từ 2023. — [Microsoft sample query](https://github.com/microsoft/Microsoft-365-Defender-Hunting-Queries/blob/master/Execution/detect-suspicious-mshta-usage.md); [DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)
- Splunk production `Detect MSHTA Url in Command Line` chọn `process_mshta` và `Processes.process` chứa `http://` hoặc `https://`; kết quả mang `parent_process_name`, `parent_process_guid`, `process_guid`, command line, `dest`, `user`, `process_path`, `original_file_name`. Nguồn dữ liệu được ghi rõ là Sysmon EID 1, Security 4688, CrowdStrike và Cisco NVM. — [Splunk MSHTA URL detection](https://github.com/splunk/security_content/blob/develop/detections/endpoint/detect_mshta_url_in_command_line.yml)
- Splunk `Suspicious MSHTA Spawn` chọn `mshta` với `parent_process_name` là `svchost.exe` hoặc `wmiprvse.exe` và giữ process/parent GUID, name, path, command line, host/user để điều tra. — [Splunk parent rule](https://github.com/splunk/security_content/blob/develop/detections/endpoint/suspicious_mshta_spawn.yml)
- Splunk production `Detect Regsvr32 Application Control Bypass` chọn `process_regsvr32` và `Processes.process=*scrobj*`; cũng giữ process/parent GUID, command line, user/host. Nguồn dữ liệu gồm Sysmon EID 1 và Windows Security 4688. — [Splunk regsvr32 rule](https://github.com/splunk/security_content/blob/develop/detections/endpoint/detect_regsvr32_application_control_bypass.yml)
- Elastic production `Suspicious Microsoft HTML Application Child Process` xét sự kiện process start mà `process.parent.name` là `mshta.exe`, có `process.command_line`, và child là shell/transfer/installer/configuration utility hoặc `.exe` từ user profile. Rule giữ `process.parent.command_line` để loại ngoại lệ HP cụ thể. — [Elastic rule](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_mshta_susp_child.toml)
- Elastic quy tắc Office → LOLBin là ví dụ thêm về tín hiệu parent: `process.parent.name` thuộc các ứng dụng Office và child `process.name` thuộc danh sách gồm `mshta.exe`, `regsvr32.exe`. Đây là context, không đủ tự nó để kết luận ác ý. — [Elastic Office child rule](https://github.com/elastic/detection-rules/blob/main/rules/windows/initial_access_suspicious_ms_office_child_process.toml)

### Inferences
- Cho lab Sysmon của nhóm, lõi EID 1 nên gồm `UtcTime`, `Computer`, `ProcessGuid`, `ParentProcessGuid`, `Image`, `OriginalFileName`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`. `ProcessId`/`ParentProcessId` là phụ trợ, vì GUID giúp nối chính xác hơn khi PID được tái sử dụng. `OriginalFileName` giúp phát hiện đổi tên binary nhưng không chứng minh file lành tính.
- Bắt đầu bằng 2–3 giả thuyết độc lập thay vì một rule quá rộng: (1) mshta + remote URL hoặc inline script; (2) regsvr32 + scriptlet/URL trong command line; (3) mshta tạo child process bất thường. Parent path và user là context để phân loại, không nên gắn nhãn độc hại chỉ vì một tên parent.

### Gaps
- Microsoft query nêu trên là bản cũ được lưu trữ; không nên trình bày như một quy tắc sản xuất hiện hành.
- `process_mshta`/`process_regsvr32` là macro Splunk; nếu triển khai ngoài Splunk phải xác minh chính xác macro và ánh xạ dữ liệu trước khi nói đã tái tạo y hệt.

## Có thể nối process và network vào cùng lần chạy bằng trường nào?

### Takeaway
Sysmon cho phép nối EID 1 process creation, EID 3 network và EID 7 module load qua `ProcessGuid`; network EID 3 và module load EID 7 cần kiểm tra cấu hình vì không mặc định có mọi sự kiện.

### Cited Findings
- Sysmon ghi full command line của current và parent, `ProcessGuid` để tương quan ngay cả khi PID được tái sử dụng, và nguồn process của network event. — [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Sysmon EID 3 là network connection, mặc định bị tắt; mỗi connection liên kết process qua `ProcessId` và `ProcessGuid`, chứa source/destination IP, port, hostnames. EID 7 ghi module load với hash/chữ ký nhưng mặc định tắt và có thể sinh log rất nhiều nếu bật tràn lan. — [Microsoft Sysmon event IDs](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- Elastic đề nghị nối child/parent theo `host.id` và `process.entity_id`/`process.parent.entity_id`; khi thiếu entity ID mới fallback host, PID và khoảng thời gian ngắn, coi kết quả không chắc chắn. Elastic cũng khuyên xem file, DNS và network event của cùng child. — [Elastic Mshta child rule](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_mshta_susp_child.toml)
- Microsoft Defender `DeviceNetworkEvents` tách riêng network telemetry và cung cấp `RemoteIP`, `RemotePort`, `RemoteUrl`, `InitiatingProcessFileName`; đây không phải các trường có sẵn trong một dòng `DeviceProcessEvents`. — [Microsoft DeviceNetworkEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table); [Microsoft DeviceProcessEvents schema](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table)

### Inferences
- Phương án lab khả thi: EID 1 là bắt buộc; EID 3 chỉ nếu muốn luật network/correlation và đã bật logging; EID 7 chỉ là nâng cao, nên lọc riêng `regsvr32` để tránh dung lượng log quá lớn. Tạo `run_id` của thí nghiệm để gắn nhãn từng lần chạy; không nhầm `run_id` với trường gốc Sysmon.
- Quy tắc network nên gắn EID 3 với EID 1 qua cùng host + `ProcessGuid`, rồi mới xem destination; không nên gán mọi network event trong cùng thời điểm cho LOLBin đó.

### Gaps
- Các quy tắc EDR dùng `entity_id` và ký số có enrichment riêng; Sysmon/EVTX thô không mặc nhiên có mọi field như `process.code_signature.trusted`.

## Dự án xử lý false positive như thế nào, và giới hạn gì khi chuyển sang lab?

### Takeaway
Các dự án không coi LOLBin tự thân là ác ý. Họ giữ context và ngoại lệ hẹp sau khi xác minh workflow, đồng thời ghi rõ trường hợp phần mềm hợp lệ có thể tạo cảnh báo.

### Cited Findings
- Splunk `Detect MSHTA Url in Command Line` ghi rõ ứng dụng hợp lệ có thể làm tương tự và cần lọc; rule `regsvr32` nêu false positive từ phần mềm bên thứ ba đăng ký DLL. — [Splunk MSHTA URL](https://github.com/splunk/security_content/blob/develop/detections/endpoint/detect_mshta_url_in_command_line.yml); [Splunk regsvr32](https://github.com/splunk/security_content/blob/develop/detections/endpoint/detect_regsvr32_application_control_bypass.yml)
- Elastic công khai loại ngoại lệ cụ thể của phần mềm HP: HTA printer portal sinh `cmd.exe` và `rundll32.exe`; ngoại lệ dùng kết hợp `process.command_line` của child và `process.parent.command_line` của mshta. Elastic khuyên xây ngoại lệ từ launcher, parent mshta, child command và nhóm host/user đã xác minh; tránh loại toàn bộ mshta hoặc chỉ theo tên process. — [Elastic Mshta child false positives](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_mshta_susp_child.toml)
- Microsoft sample query lưu ý mshta có sử dụng hợp lệ và cảnh báo cần điều tra thêm, không khẳng định hoạt động bị truy vấn là độc hại. — [Microsoft sample query](https://github.com/microsoft/Microsoft-365-Defender-Hunting-Queries/blob/master/Execution/detect-suspicious-mshta-usage.md)

### Inferences
- Lab nên lưu `rule_id`, các feature đã khớp, nguồn event và `ProcessGuid` trong mỗi alert để giải thích quyết định. Đo TP/FP trên cả benign và PoC trước/sau khi chỉnh rule; ngoại lệ chỉ áp dụng cho workflow benign đã thu và xác minh, không viết điều kiện kiểu `not ParentImage=cmd.exe` hoặc `not internal_url` quá rộng.
- Các rule production có tuning theo môi trường; không bê nguyên ngoại lệ HP vào VM nếu nhóm không có phần mềm HP. Dùng ngoại lệ đó làm ví dụ phương pháp, không phải rule lab.

### Gaps
- Những nguồn này không cung cấp FPR chung cho lab của nhóm; phải đo trên dataset tự thu và nói rõ kích thước mẫu nhỏ.
