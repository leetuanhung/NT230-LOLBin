# Rule detector cho `mshta.exe` và `rundll32.exe`

Đây là bộ phát hiện **offline**: chỉ đọc log Sysmon và ghi kết quả. Nó không thực thi `CommandLine`, không tải nội dung từ URL và không dùng nhãn thí nghiệm để quyết định alert. Các rule là giả thuyết để kiểm chứng trên benign và marker scenarios trong VM, chưa phải detector đã được chứng minh trong môi trường thật.

Đã replay trước và sau khi điều chỉnh R1/M1 trên 76 capture đại diện. Xem [kết quả theo kịch bản và giới hạn](../docs/12-ket-qua-danh-gia-rule.md).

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

Chuyển bản xuất sang máy phân tích theo quy trình lab của bạn, rồi dùng `--input`. Script xuất Event ID 1 và 3, giữ các field gốc và thêm `EventID`, `UtcTime`, `Computer`; file đích phải chưa tồn tại. Script đã được dùng trong các pilot run của Windows VM. Sysmon Event ID 3 mặc định tắt; phải kiểm tra cấu hình trước khi dùng rule R2. [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

## Mười hai rule trong Python

| Rule | Điều kiện | Raw fields chính | Nguồn tham khảo |
|---|---|---|---|
| M1 | `mshta` có URL, `javascript:`/`vbscript:` inline hoặc HTA qua UNC | `Image`, `OriginalFileName`, `CommandLine` | [MITRE T1218.005](https://attack.mitre.org/techniques/T1218/005/), [Sigma mshta URL](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_http.yml) |
| M2 | `mshta` tạo một child thuộc nhóm theo dõi hoặc child từ user profile | `Image`, `ParentImage`, `ParentProcessGuid`, `ProcessGuid`, `Computer` | [Sigma mshta child](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_susp_child_processes.yml), [Elastic](https://github.com/elastic/detection-rules/blob/main/rules/windows/defense_evasion_mshta_susp_child.toml), [Splunk](https://research.splunk.com/endpoint/4aa5d062-e893-11eb-9eb2-acde48001122/) |
| M3 | About URI có HTML script tag, trong Mshta hoặc đúng cú pháp Rundll32/MSHTML/RunHTMLApplication | EID 1, parsed `html_*`; decode percent một lần cho HTML markers | [ATH source](https://github.com/redcanaryco/AtomicTestHarnesses/blob/master/Windows/TestHarnesses/T1218.005_Mshta/InvokeHTMLApplication.ps1) |
| M4 | First filesystem target khác `.hta` ở user/UNC, hoặc HTA có path tương đối | EID 1, parsed `mshta_source_*`; không đọc file/ACL | [Rule Sigma M4](../rules/m4-mshta-alternate-file-source.yml) |
| M5 | Mshta có first argument `-Embedding` hoặc `/Embedding` | EID 1, `mshta_com_activation`; không xác nhận remote DCOM | [Elastic DCOM reference](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/lateral_movement_dcom_hta) |
| R1 | `rundll32` gọi inline script hoặc module từ user-writable/UNC; module không bị giới hạn đuôi file | `Image`, `OriginalFileName`, `CommandLine`, `ParentImage` | [MITRE T1218.011](https://attack.mitre.org/techniques/T1218/011/), [Sigma ordinal hunt](https://github.com/SigmaHQ/sigma/blob/master/rules-threat-hunting/windows/process_creation/proc_creation_win_rundll32_by_ordinal.yml) |
| R2 | `rundll32` không có arguments và tạo kết nối đến IP công cộng trong 60 giây | EID 1 + EID 3: `Computer`, `ProcessGuid`, `UtcTime`, `DestinationIp`, `DestinationPort` | [Elastic rundll32 network correlation](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_unusual_network_connection_via_rundll32) |
| R3 | `rundll32` gọi đúng `pcwutl.dll/LaunchApplication` hoặc `zipfldr.dll/RouteTheCall`, có argument đích đầu tiên không rỗng và đọc được | `Image`, `OriginalFileName`, `CommandLine`, `ParentImage` | [Rule Sigma R3](../rules/r3-rundll32-executable-proxy.yml) |
| R4 | Đúng cặp API cài INF, đúng vị trí target và extension .inf | EID 1, module/export/arguments | [Rule Sigma R4](../rules/r4-rundll32-inf-proxy.yml) |
| R5 | url.dll OpenURL/FileProtocolHandler nhận local script/executable ở target đầu tiên | EID 1, target extension riêng | [Rule Sigma R5](../rules/r5-rundll32-file-proxy.yml) |
| R6 | shell32 Control_RunDLL/AsUser nhận target khác CPL, hoặc CPL ở user path/UNC | EID 1, target/path class riêng | [Rule Sigma R6](../rules/r6-rundll32-control-panel.yml) |
| R7 | desk.cpl InstallScreenSaver nhận target .scr | EID 1, target extension riêng | [Rule Sigma R7](../rules/r7-rundll32-screensaver.yml) |

Đường dẫn HTA cục bộ `user_writable` vẫn có trong `features.target_path` và `features.target_path_class`. Riêng đặc điểm này không tạo M1. `rundll_export_style=ordinal` cũng được giữ làm ngữ cảnh. Xem [feature và thay đổi rule](../docs/12-ket-qua-danh-gia-rule.md#feature-và-thay-đổi-rule).

R2 là **biến thể lab của ý tưởng correlation**, không sao chép nguyên EQL của Elastic. Event ID 1 và 3 được nối bằng `Computer + ProcessGuid`; chỉ tính kết nối có thời gian từ 0 đến 60 giây sau process start. IP loopback, private và IP tài liệu không được R2 xem là công cộng. Vì vậy traffic của marker trong mạng lab cô lập có thể không khớp R2; vẫn giữ log đó để chứng minh telemetry. Không có Event ID 3 trong đầu vào không chứng minh process không tạo kết nối.

## Sigma tham khảo

M3–M5 nằm trong `detector/mshta_rules.py`, gọi từ runtime chung. M3 có nhánh riêng nhận About/MSHTML của Mshta Atomic #7 dùng Rundll32. Feature `inline_script` biểu diễn `javascript:`/`vbscript:`. M3 dùng `html_inline_protocol`, `html_script_tag` và `html_host_kind` trong features/evidence.

Các YAML M3–M5 cần preprocessing bằng `detector.detect.features`, tương tự R4–R7; không phải selector raw Sysmon độc lập. Không tự nạp YAML khi chạy CLI. Khi chuyển source sang máy khác cần chép cả package `detector/`, bao gồm `mshta_rules.py`; runtime vẫn chỉ dùng standard library. PyYAML chỉ cần cho validator tham khảo.

Đợt chuẩn bị 16/11/2026: 46 unit tests đạt, 10 source-derived Mshta root fixtures có alert, thêm ba path controls. 17 frozen Rundll32 outputs giống hệt trước sửa; hồi quy 1.286 Rundll32 process records trong log/corpus có output không đổi. Đây là offline coverage và regression, chưa phải 10 PoC đã thành công trong VM hoặc FPR mới. [Báo cáo kiểm tra ngày 16/11](../reports/audits/mshta-rule-set-2026-11-16/release-validation/validation.json)

Các file [`rules/`](../rules/README.md) mô tả M1, M2 và R1 theo Sigma. Chúng là **subset gần đúng** của Python detector: M1 Sigma xét URL/inline script, còn Python xét thêm HTA qua UNC; M2 Sigma dựa trên `ParentImage` và danh sách child, còn Python có thể kiểm tra GUID hoặc nhận child từ user profile; R1 Sigma dùng so khớp chuỗi, còn Python trích đường dẫn và export. Không cộng gộp kết quả hai hệ như thể chúng là cùng một triển khai. R2 có [đặc tả tương quan](../rules/r2-rundll32-network.md) riêng; bản chạy chính xác ở đây là Python.

R3 có YAML tham khảo riêng. Python parse cặp module/export và token target; YAML dùng regex. Đã kiểm tra selector trên các fixture, chưa chạy qua Sigma backend. Cùng API trong workflow được phê duyệt vẫn có thể alert; không có whitelist theo tên Notepad/Calc, label hay parent.

Lệnh `python -m detector.detect` chạy các điều kiện trong Python, không nạp các YAML trong `rules/`. R1 Sigma dùng thêm regex để nhận cú pháp gọi module; phần phân loại user path vẫn tìm chuỗi trong toàn command line, khác với Python phân loại riêng module đã trích. Kiểm tra YAML/regex không thay thế việc chạy qua Sigma backend.

## Chuẩn bị hai PoC gốc — 14/11/2026

Đợt chuẩn bị ngày 14/11 tập trung vào Rundll32 Atomic #14 và Mshta Atomic #3 trước khi mở rộng sang các PoC và biến thể còn lại.

- R1 phân tích `module,export` từ đầu phần arguments, nhận tên module có đuôi khác như `.init` hoặc không có đuôi. Quote quanh module, khoảng trắng và arguments sau export được xử lý trong các trường hợp có test. Đây là heuristic đọc command line, không xác minh file có tồn tại, là PE hay đã được nạp.
- R1 cần inline script hoặc module ở `user_writable`/UNC. Ordinal vẫn có trong `rundll_export_style` và bổ sung lý do nếu R1 đã khớp. Riêng ordinal hoặc đuôi module không kích hoạt R1.
- Ở mốc này, Mshta #3 dự kiến có M1 trên tiến trình mở HTA trong Startup và M2 trên CMD con. Sau điều chỉnh M1 ngày 24/11, replay #3 giữ M2 làm cảnh báo liên quan.
- Trước cập nhật parser, baseline #14 có Hello nhưng không alert. Sau đó người dùng gửi replay cùng BASE-03 trong VMware với hai alert R1. Bước R3 tiếp theo hiện mới kiểm tra trên host, bundle cũ trong VM chưa có R3. Log dùng tìm/sửa lỗi thuộc development, không phải held-out test.

## Bổ sung R3 cho nhóm executable proxy — 14/11/2026

R3 phục vụ #9/#16 trong ma trận 16 test. Các feature mới gồm rundll_module_name, rundll_export_name, rundll_export_arguments, rundll_proxy_target, rundll_proxy_target_path_class và rundll_proxy_target_parse_status. Target của proxy được tách khỏi module; không expand environment của máy phân tích, không xác minh target tồn tại/là executable/đã chạy. Missing/unparsed target không tạo R3, còn thiếu raw P0 vẫn được ghi trong missing_fields theo hợp đồng cũ.

Ở mốc R3 trước mở rộng: 25 unit tests đạt. Replay cùng ART-R09/journal cũ đổi FN → TP bởi R3, 16 journal khác giữ nguyên outcome. Corpus benign 27 file không có R3 nhưng cũng không có đúng API pair, nên chưa đo được FPR cho R3. Không sửa metric pilot đã công bố. Ở mốc đó chưa có fresh VM run #9/#16 và nhóm rule còn lại chưa triển khai; trạng thái sau R4–R7 ở phần kế tiếp. [Audit R3](../reports/audits/rundll32-executable-proxy-2026-11-14/validation.json) · [Ma trận nguồn Atomic](../reports/audits/rundll32-16-test-matrix-2026-11-14.json)

## Hoàn tất rule source fixtures 16 test — 14/11/2026

Đã thêm R4–R7 cho các nhóm INF, URL/file handler, Control Panel và screen saver. Cùng 17 command fixtures của 16 test đều khớp rule dự kiến, gồm hai nhánh #8. 36 unit tests đạt; replay 17 journal cũ không đổi outcome so với R3. Corpus benign 27 file không có cặp API mới nên chưa đo FPR R4–R7, dù không có alert mới. Các kết quả ở phần R3 phía trên là mốc trước bước này.

Năm field mới là rundll_handler_kind, rundll_handler_target, rundll_handler_target_path_class, rundll_handler_target_extension và rundll_handler_target_parse_status. target_path vẫn giữ module đầu. [Kiểm tra selector R4–R7](../reports/audits/rundll32-rule-set-2026-11-14/selector-validation.json)

YAML R4–R7 yêu cầu JSON đã qua parser của detector, với fields features.*; raw Sysmon không có các field này. Harness đối chiếu 1.313 selector cases trên cùng parsed features, chưa chạy Sigma backend hoặc kiểm chứng độc lập parser. Python vẫn không nạp YAML. Chạy audit offline bằng `python -m tools.validate_rundll32_rules --output NEW_DIRECTORY`; PyYAML chỉ là dependency của công cụ audit.

Phần kiểm tra ngày 14/11 dùng fixture và replay. Đánh giá ngày 24/11 dùng capture VM đại diện. Rule cài INF/SCR hợp lệ có thể alert. Control_RunDLL document.txt nhận R6 vì target khác CPL; R1 vẫn không bị kích bởi target thứ hai.

## Những gì alert không chứng minh

M3 bổ sung ngày 16/11/2026: trong About host đã xác nhận, thử thêm một bản phân tích đổi token `%%HH` thành `%HH` rồi URL-decode một lần (HH là hai ký tự hex). Không đổi CommandLine/raw, không giải mã đệ quy. Alert dùng nhánh này ghi normalization `doubled_percent_tokens_then_single_percent_decode_html_markers`; đây là dấu hiệu cần xem xét, không chứng minh Windows hiểu hoặc thực thi cùng nội dung. Replay POC-M07-01 sau sửa được M3; kết quả no_match ban đầu giữ riêng. [Review lượt #7](../reports/runs/POC-M07-01/review-m3-percent-fix.json)

- URL nội bộ hoặc HTA từ thư mục người dùng có thể là workflow hợp lệ.
- `rundll32` gọi ordinal có thể là Control Panel hay công cụ quản trị hợp lệ.
- `OriginalFileName` giúp tìm bản đổi tên, nhưng field này không tự chứng minh tệp đáng tin.
- `target_path_class=user_writable` là phân loại theo chuỗi đường dẫn, không kiểm tra ACL thực tế; parser command line phiên bản đầu chưa giải quyết mọi cách đặt dấu nháy hoặc biến môi trường của Windows.
- `M2 relationship=parent_field_only` nghĩa là thiếu Event ID 1 của parent để xác nhận GUID.
- Tên marker, `run_id`, `scenario_id`, `label` không được đọc bởi rule. Nhãn cần lưu trong experiment journal riêng.

Kiểm tra false positive bằng benign scenario của chính lab trước khi thêm ngoại lệ. [Sigma mshta child](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mshta_susp_child_processes.yml) ghi nhận phần mềm máy in/HP có thể sinh child tương tự; ngoại lệ của môi trường khác không nên sao chép vào lab của bạn.

## Đầu ra và bước tiếp theo

Dữ liệu trong `samples/` là JSONL giả lập dùng cho unit test. [Kết quả pilot](../reports/pilot-evaluation.json) được tổng hợp từ một tập journal cũ. [Báo cáo theo kịch bản](../docs/12-ket-qua-danh-gia-rule.md) dùng các capture đại diện và tách metric khỏi số cảnh báo trên từng tiến trình.

Đánh giá theo **mỗi lượt chạy**, với journal JSONL riêng:

```json
{"run_id":"B01-01","Computer":"LAB-VM","label":"benign","process_guids":["{GUID-1}"],"run_status":"success","telemetry_status":"complete"}
```

Mỗi `run_id` liệt kê toàn bộ process GUID thuộc lượt chạy mục tiêu; một lượt có nhiều alert vẫn chỉ được đếm một lần. `label` là `benign` hoặc `simulated_abuse`; `run_status` và `telemetry_status` phải được xác minh từ nhật ký lab. Lượt lỗi, thiếu telemetry hoặc thiếu trường P0 được tách khỏi TP/FP/TN/FN. Chạy:

```bash
python3 -m detector.detect --input sysmon-lab.jsonl --output alerts.jsonl
python3 -m detector.evaluate --results alerts.jsonl --journal journal.jsonl
```

Nếu một mẫu số bằng 0, metric tương ứng là `null`. Evaluator dùng nhãn đã xác minh trong journal. Các file Sigma đã được kiểm tra cú pháp YAML và vẫn cần kiểm chứng trên backend SIEM trước khi dùng ở đó.

