# Trường log cho rule Sigma và MITRE

> **Ghi chú phạm vi (04/11/2026):** đây là research note cũ cho `mshta + regsvr32`. Đề tài hiện tại dùng `mshta + rundll32`; chỉ giữ file này để tham khảo phương pháp khảo sát rule, không dùng các điều kiện `regsvr32` làm detector hiện tại.

## SigmaHQ và MITRE dùng những trường nào cho mshta và regsvr32?

### Takeaway
Các rule nền tảng có thể bắt đầu từ sự kiện tạo tiến trình: `Image` hoặc `OriginalFileName`, `CommandLine`, `ParentImage`; sau đó tương quan network và chuỗi tiến trình để tăng độ chắc chắn.

### Cited Findings
- MITRE T1218.005 mô tả phát hiện `mshta.exe` qua tham số HTA/script local hoặc remote, rồi xem file creation, network retrieval, process spawning, parent lineage. — [MITRE Mshta](https://attack.mitre.org/techniques/T1218/005/)
- Sigma rule `proc_creation_win_mshta_http.yml` có `logsource` Windows `process_creation`; `selection_img` là `Image|endswith: \mshta.exe` **hoặc** `OriginalFileName: MSHTA.EXE`; `selection_cli` kiểm tra `CommandLine` chứa `http://`, `https://`, `ftp://`; điều kiện là cả hai selection. — [Sigma mshta HTTP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_http.yml)
- Sigma rule `proc_creation_win_mshta_susp_child_processes.yml` xem event của **tiến trình con**: `ParentImage|endswith: \mshta.exe` cùng `Image` hoặc `OriginalFileName` của child như `cmd.exe`, `powershell.exe`, `regsvr32.exe`; phần false positives nêu phần mềm máy in/HP. — [Sigma mshta child](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_susp_child_processes.yml)
- MITRE T1218.010 gợi ý quan sát đường dẫn scriptlet/DLL bất thường, cặp `/i` hoặc `/u` cùng tham chiếu tệp đáng ngờ, network do `regsvr32.exe` khởi tạo và DLL unsigned/untrusted; tương quan process creation → module load → network tùy trường hợp. — [MITRE Regsvr32](https://attack.mitre.org/techniques/T1218/010/)
- Sigma `proc_creation_win_regsvr32_network_pattern.yml` yêu cầu `Image` hoặc `OriginalFileName` của regsvr32, `CommandLine` chứa `/i` hay `-i`, và `http` hay `ftp`; rule ở trạng thái `test`, `level: medium`, falsepositives `Unknown`. — [Sigma regsvr32 HTTP/FTP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_regsvr32_network_pattern.yml)
- Sigma `proc_creation_win_regsvr32_susp_parent.yml` dùng `ParentImage` thuộc nhóm shell/script host và `Image` là regsvr32; chính rule cảnh báo script `.bat`, `.hta`, `.ps1`, `.vbs` hợp lệ cũng có thể gây false positive. — [Sigma regsvr32 parent](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_regsvr32_susp_parent.yml)
- Sigma `proc_creation_win_regsvr32_susp_child_process.yml` tìm `ParentImage` regsvr32 và `Image` child từ một danh sách; có filter riêng cho `werfault.exe` với command line cụ thể. — [Sigma regsvr32 child](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_regsvr32_susp_child_process.yml)
- Sigma `net_connection_win_regsvr32_network_activity.yml` thuộc `network_connection`, chọn `Initiated: true` và `Image|endswith: \regsvr32.exe`; đây chỉ là tín hiệu network, không đủ để xác quyết ác ý. — [Sigma regsvr32 network](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/network_connection/net_connection_win_regsvr32_network_activity.yml)
- Microsoft Sysmon ghi command line của process và parent, `ProcessGuid` để tương quan; Event ID 1 là process creation, EID 3 là TCP/UDP network connection với `ProcessGuid`/`ProcessId`, EID 7 là module load có hash/signature. — [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

### Inferences
- Bộ trường tối thiểu để thử ba kiểu rule trên: `EventID`, `UtcTime`, `Computer`, `Image`, `OriginalFileName`, `CommandLine`, `ParentImage`, `ProcessGuid`, `ParentProcessGuid`; nếu rule dựa network thì thêm EID 3 với `Image`, `ProcessGuid`, `Initiated`, `DestinationIp`, `DestinationPort`.
- `ParentImage` là tín hiệu ngữ cảnh; không nên dùng đơn độc để gán nhãn vì Sigma nêu false positives hợp lệ. `OriginalFileName` giúp đối chiếu tên gốc khi `Image` thay đổi, nhưng không phải bằng chứng độc hại.
- Để giải thích cảnh báo, lưu rule ID, feature khớp, và event ID/GUID liên quan. Có thể chọn 2–3 rule gốc làm baseline thay vì tự nghĩ chuỗi keyword.

### Gaps
- Các nguồn rule không công bố ngưỡng thời gian tương quan tối ưu hoặc FPR thực tế cho môi trường của nhóm; phải đo trên log benign do nhóm thu.
- Chưa xác minh bản rule `mshta` child và `regsvr32` child có regression sample riêng trong Sigma hiện tại; không nên mặc định coi `status: test` là đã chứng minh hiệu quả ngoài thực tế.

## Caveat nào quan trọng khi chọn feature và logsource?

### Takeaway
Không thể coi thiếu network/module event là bằng chứng không có hành vi: Sysmon EID 3 và EID 7 phụ thuộc cấu hình; đồng thời các tham số hợp lệ có thể giống một phần hành vi tấn công.

### Cited Findings
- Microsoft cho biết Sysmon Event ID 3 bị tắt mặc định và EID 7 cũng tắt mặc định, có thể phát sinh nhiều log khi bật rộng; cần cấu hình có chủ đích. — [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- `regsvr32` hợp lệ để đăng ký DLL; `/u`, `/s`, `/n`, `/i` đều là tùy chọn chính thức. Vì thế riêng `/i` hoặc `/u` không đủ kết luận malicious. — [Microsoft regsvr32](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/regsvr32)
- Sigma rule flag anomaly nhận diện `/i` không đi với `/n` là bất thường và nêu lỗi gõ của admin là false positive có thể có. — [Sigma regsvr32 flags anomaly](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_regsvr32_flags_anomaly.yml)
- Sigma mshta HTTP ghi `falsepositives: Unknown`, còn mshta child nêu ví dụ hợp lệ từ phần mềm máy in; vì vậy mức `high` trên rule không phải FPR đo tại môi trường nhóm. — [Sigma mshta HTTP](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_http.yml), [Sigma mshta child](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_susp_child_processes.yml)

### Inferences
- Trước khi tính recall/FPR cần bảng kiểm chất lượng log: các event cần có đã được bật và có xuất hiện trong ca kiểm thử chưa; nếu EID 3 chưa bật, đánh dấu network feature là `unavailable`, không gán `false`.
- Tách dữ liệu thô (`CommandLine`) khỏi feature suy ra (`has_url`, `parent_is_script_host`, `has_child_shell`, `has_network`, `dll_path_category`); giữ cả hai để giải thích và tái lập.

### Gaps
- Không thể gán mức độ đáng ngờ cố định cho parent process hoặc thư mục mà không có baseline môi trường; các rule Sigma chỉ là điểm khởi đầu.
