# Rule detector cho `mshta.exe` và `rundll32.exe`

Đây là bộ phát hiện **offline**: chỉ đọc log Sysmon và ghi kết quả. Nó không thực thi `CommandLine`, không tải nội dung từ URL và không dùng nhãn thí nghiệm để quyết định alert. Các rule là giả thuyết để kiểm chứng trên benign và marker scenarios trong VM, chưa phải detector đã được chứng minh trong môi trường thật.

## Chạy dữ liệu mẫu

Từ thư mục gốc dự án, cần Python 3.10+ và không cần thư viện ngoài:

```bash
python3 -m detector.detect --input samples/sysmon-synthetic.jsonl
python3 -m unittest discover -s tests -v
```

Mỗi dòng kết quả là một Event ID 1 với `features`, `alerts`, `status` và `missing_fields`. `status=no_match` chỉ có nghĩa không rule nào khớp trong dữ liệu đầu vào; đó không phải nhãn benign. `status=incomplete` nghĩa là event thiếu ít nhất một trường P0 và không tạo alert. Nếu event vừa thiếu trường vừa khớp rule, `status=alert` và `missing_fields` vẫn liệt kê phần thiếu. Một event có thể khớp nhiều rule.

Muốn ghi kết quả vào file mới:

```bash
python3 -m detector.detect --input samples/sysmon-synthetic.jsonl --output results.jsonl
```

Lệnh từ chối ghi đè `results.jsonl` nếu file đã tồn tại.

## Thu log thật trong Windows VM

Để giảm thao tác cho từng lượt, chép cả `tools/capture-run.ps1` và `tools/export-sysmon.ps1` vào cùng một thư mục trong VM. Ví dụ lượt benign mới:

```powershell
.\capture-run.ps1 -RunId B02-01 -Label benign -Description 'Mo Notepad va Edge binh thuong'
```

Script ghi thời điểm bắt đầu, chờ bạn hoàn tất hành động và nhấn Enter, rồi xuất hai file trên Desktop: `B02-01-sysmon.jsonl` và `B02-01-run.json`. `declared_label` là nhãn do người vận hành khai báo, còn `verification=pending_review`; script không tự xác nhận run thành công hoặc telemetry đầy đủ. Trong cửa sổ PowerShell chỉ cần cấp quyền chạy tạm thời bằng `Set-ExecutionPolicy -Scope Process Bypass` nếu chính sách chặn script.

Sau khi chuyển file Sysmon về máy phân tích, chạy `python3 -m tools.review_run <đường-dẫn-file-jsonl>` để xem số event, alert và GUID ứng viên. Đối chiếu thời gian/hành động thực tế rồi mới tạo journal và dùng `detector.evaluate`.

### Atomic Red Team qua Windows VM

`tools/atomic_vm_lab.py` chạy đúng một Atomic test cục bộ trong `Win11-Malware`, xuất Sysmon theo cửa sổ thời gian riêng, chạy cleanup, kéo artifact về `raw/runs/<run_id>/`, rồi tạo journal/result/evaluation trong `reports/runs/<run_id>/`. Script không sửa định nghĩa Atomic và từ chối test ngoài allowlist local-only.

Ví dụ:

```bash
python3 tools/atomic_vm_lab.py ART-R02 T1218.011-2
```

Mỗi `run_id` chỉ được dùng một lần. Không chạy nhiều Atomic test trong cùng một run vì sẽ làm mơ hồ ground truth.

Khi QEMU Guest Agent đã được cấu hình, toàn bộ lượt định sẵn có thể chạy từ máy phân tích bằng `python3 tools/vm_lab.py RUN_ID`. Công cụ đưa script vào Windows, chạy marker vô hại, kéo telemetry về `raw/runs/RUN_ID/`, tạo result/journal/evaluation trong `reports/runs/RUN_ID/`. Tổng hợp các run đã hoàn tất bằng `python3 tools/summarize_runs.py`.

Sau khi đã cài Sysmon và xác nhận Event ID 1/3 được thu, chạy PowerShell trong VM:

```powershell
.\tools\export-sysmon.ps1 -OutputPath .\sysmon-lab.jsonl -StartTime (Get-Date).AddHours(-1)
```

Chuyển **bản xuất** sang máy phân tích theo quy trình lab của bạn, rồi dùng `--input`. Script xuất Event ID 1 và 3, giữ các field gốc và thêm `EventID`, `UtcTime`, `Computer`; file đích phải chưa tồn tại. Đây là script chưa được chạy trên VM của bạn vì hiện chưa có log/VM thật trong dự án. Sysmon Event ID 3 mặc định tắt; phải kiểm tra cấu hình trước khi dùng rule R2. [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## Bốn rule trong Python

| Rule | Điều kiện | Raw fields chính | Nguồn tham khảo |
|---|---|---|---|
| M1 | `mshta` có URL, inline script, hoặc HTA ở vùng user-writable/UNC | `Image`, `OriginalFileName`, `CommandLine` | [MITRE T1218.005](https://attack.mitre.org/techniques/T1218/005/), [Sigma mshta URL](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_http.yml) |
| M2 | `mshta` tạo một child thuộc nhóm theo dõi hoặc child từ user profile | `Image`, `ParentImage`, `ParentProcessGuid`, `ProcessGuid`, `Computer` | [Sigma mshta child](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_susp_child_processes.yml), [Elastic](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_mshta_susp_child.toml), [Splunk](https://research.splunk.com/endpoint/4aa5d062-e893-11eb-9eb2-acde48001122/) |
| R1 | `rundll32` gọi inline script, DLL/CPL/OCX từ user-writable/UNC, hoặc export bằng ordinal | `Image`, `OriginalFileName`, `CommandLine`, `ParentImage` | [MITRE T1218.011](https://attack.mitre.org/techniques/T1218/011/), [Sigma ordinal hunt](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/process_creation/proc_creation_win_rundll32_by_ordinal.yml) |
| R2 | `rundll32` không có arguments và tạo kết nối đến IP công cộng trong 60 giây | EID 1 + EID 3: `Computer`, `ProcessGuid`, `UtcTime`, `DestinationIp`, `DestinationPort` | [Elastic rundll32 network correlation](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_unusual_network_connection_via_rundll32) |

R2 là **biến thể lab của ý tưởng correlation**, không sao chép nguyên EQL của Elastic. Event ID 1 và 3 được nối bằng `Computer + ProcessGuid`; chỉ tính kết nối có thời gian từ 0 đến 60 giây sau process start. IP loopback, private và IP tài liệu không được R2 xem là công cộng. Vì vậy traffic của marker trong mạng lab cô lập có thể không khớp R2; vẫn giữ log đó để chứng minh telemetry. Không có Event ID 3 trong đầu vào không chứng minh process không tạo kết nối.

## Sigma tham khảo

Các file [`rules/`](../rules/README.md) mô tả M1, M2 và R1 theo Sigma. Chúng là **subset gần đúng** của Python detector: M2 Sigma dựa trên `ParentImage` và danh sách child, còn Python có thể kiểm tra GUID hoặc nhận child từ user profile; R1 Sigma dùng so khớp chuỗi, còn Python trích đường dẫn và export. Không cộng gộp kết quả hai hệ như thể chúng là cùng một triển khai. R2 có [đặc tả tương quan](../rules/r2-rundll32-network.md) riêng; bản chạy chính xác ở đây là Python.

## Những gì alert không chứng minh

- URL nội bộ hoặc HTA từ thư mục người dùng có thể là workflow hợp lệ.
- `rundll32` gọi ordinal có thể là Control Panel hay công cụ quản trị hợp lệ.
- `OriginalFileName` giúp tìm bản đổi tên, nhưng field này không tự chứng minh tệp đáng tin.
- `target_path_class=user_writable` là phân loại theo chuỗi đường dẫn, không kiểm tra ACL thực tế; parser command line phiên bản đầu chưa giải quyết mọi cách đặt dấu nháy hoặc biến môi trường của Windows.
- `M2 relationship=parent_field_only` nghĩa là thiếu Event ID 1 của parent để xác nhận GUID.
- Tên marker, `run_id`, `scenario_id`, `label` không được đọc bởi rule. Nhãn cần lưu trong experiment journal riêng.

Kiểm tra false positive bằng benign scenario của chính lab trước khi thêm ngoại lệ. [Sigma mshta child](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_susp_child_processes.yml) ghi nhận phần mềm máy in/HP có thể sinh child tương tự; ngoại lệ của môi trường khác không nên sao chép vào lab của bạn.

## Đầu ra và bước tiếp theo

Dữ liệu mẫu trong `samples/` là JSONL **giả lập**, không phải log từ Windows VM và không đủ để báo Precision/Recall/F1/FPR. Khi có log thật, xác minh schema, thu ít nhất ba benign và ba marker scenarios, rồi phân tích TP/FP/TN/FN và các trường hợp thiếu telemetry. Đọc thêm [trang wiki về prototype](../wiki/methods/rule-detector.md).

Đánh giá theo **mỗi lượt chạy**, với journal JSONL riêng:

```json
{"run_id":"B01-01","Computer":"LAB-VM","label":"benign","process_guids":["{GUID-1}"],"run_status":"success","telemetry_status":"complete"}
```

Mỗi `run_id` liệt kê toàn bộ process GUID thuộc lượt chạy mục tiêu; một lượt có nhiều alert vẫn chỉ được đếm một lần. `label` là `benign` hoặc `simulated_abuse`; `run_status` và `telemetry_status` phải được xác minh từ nhật ký lab. Lượt lỗi, thiếu telemetry hoặc thiếu trường P0 được tách khỏi TP/FP/TN/FN. Chạy:

```bash
python3 -m detector.detect --input sysmon-lab.jsonl --output alerts.jsonl
python3 -m detector.evaluate --results alerts.jsonl --journal journal.jsonl
```

Nếu một mẫu số bằng 0, metric tương ứng là `null`. Evaluator không tự gán nhãn và không thể bù cho một journal sai. Ba file Sigma đã được kiểm tra cú pháp YAML, nhưng chưa được chạy qua pySigma/SIEM; phiên bản Python là bản thực thi đã kiểm thử ở đây. Script PowerShell cũng cần được kiểm tra trên Windows VM. Mọi kết quả hiện tại là kiểm thử giả lập, không phải kết quả đồ án.

