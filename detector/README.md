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

<a id="mười-hai-rule-trong-python"></a>

## Hai mươi bảy rule trong Python

Bản đọc đầy đủ, mỗi rule một mục kèm ví dụ: [Danh sách 27 rule](../docs/17-danh-sach-27-rule.md).

"Vị trí đáng ngờ" gồm thư mục người dùng, UNC, NTFS stream và **vị trí bất thường**: gốc ổ đĩa, ổ khác, thư mục kiểu `C:\PerfLogs`, file đặt thẳng trong `C:\Windows` và các thư mục con ghi được của nó. Đường dẫn được bỏ tiền tố `\\?\` và gộp `..` trước khi phân loại.

| Rule | Điều kiện | Dữ liệu |
|---|---|---|
| M1 | `mshta` có URL (URL loopback/nội bộ cần thêm ngữ cảnh), `javascript:`/`vbscript:` inline, HTA qua UNC hoặc `file://máy/...`, hoặc HTA ở thư mục người dùng kết nối IP công cộng trong 60 giây | EID 1, 3 |
| M2 | `mshta` tạo child thuộc nhóm theo dõi hoặc child từ user profile | EID 1 |
| M3 | About URI có HTML script tag, trong Mshta hoặc cú pháp Rundll32/MSHTML/RunHTMLApplication | EID 1 |
| M4 | File khác `.hta` ở user/UNC, HTA có path tương đối, file ở vị trí bất thường/NTFS stream, hoặc file mở từ cache trình duyệt và thư | EID 1 |
| M5 | Mshta có first argument `-Embedding` hoặc `/Embedding` | EID 1 |
| M6 | `mshta` bị đổi tên (`high`) hoặc chạy ngoài thư mục hệ thống (`medium`) | EID 1, `OriginalFileName` |
| M7 | `mshta` nạp `scrobj.dll`, hoặc DLL từ vị trí đáng ngờ; `high` nếu DLL không có chữ ký hợp lệ | EID 7 |
| M8 | `mshta` ghi file thực thi hoặc script trong 60 giây | EID 11 |
| M9 | `mshta` có tiến trình cha là ứng dụng Office hoặc OneNote | EID 1 |
| M10 | `mshta` có tiến trình cha là WMI, dịch vụ, WinRM, MMC hoặc spooler, hoặc là chương trình trong Temp, Public hay UNC | EID 1 |
| R1 | `rundll32` gọi inline script, `RunHTMLApplication`, hoặc module ở vị trí đáng ngờ, kể cả khi không đọc được export hoặc module tương đối theo `CurrentDirectory` | EID 1 |
| R2 | `rundll32` không có arguments và tạo kết nối đến IP công cộng trong 60 giây | EID 1, 3 |
| R3 | `pcwutl` LaunchApplication, `zipfldr` RouteTheCall; `advpack`/`ieadvpack` RegisterOCX với target không phải OCX/DLL hoặc ở vị trí đáng ngờ | EID 1 |
| R4 | API cài INF, đúng vị trí target và đuôi `.inf` | EID 1 |
| R5 | `url`/`ieframe`/`shdocvw` mở script/executable; `ShellExec_RunDLL` mở script, trình thông dịch hoặc executable ở vị trí đáng ngờ; `shimgvw`, `scrobj`, `mshtml PrintHTML` nhận URL/UNC; `davclnt DavSetCookie` không do `svchost` gọi | EID 1 |
| R6 | `shell32` Control_RunDLL/AsUser hoặc `#44` nhận target khác CPL, hoặc CPL ở vị trí đáng ngờ | EID 1 |
| R7 | `desk.cpl` InstallScreenSaver nhận target `.scr` | EID 1 |
| R8 | `comsvcs.dll` MiniDump theo tên hoặc ordinal, có arguments; `high` | EID 1 |
| R9 | `dfshim.dll` (ClickOnce) nhận URL, UNC, Temp hoặc Public | EID 1 |
| R10 | `rundll32` bị đổi tên hoặc chạy ngoài thư mục hệ thống | EID 1, `OriginalFileName` |
| R11 | `rundll32` tạo child là trình thông dịch, LOLBin hoặc file ở thư mục người dùng | EID 1 |
| R12 | `rundll32` nạp DLL từ vị trí đáng ngờ; `high` nếu DLL không có chữ ký hợp lệ | EID 7 |
| R13 | `rundll32` ghi file thực thi, script hoặc `.dmp` trong 60 giây, trừ DLL do chính gói MSI đang chạy giải nén | EID 11 |
| R14 | `rundll32` chạy không có arguments, dù có kết nối mạng hay không | EID 1 |
| R15 | `rundll32` có tiến trình cha là WMI, dịch vụ, WinRM, MMC hoặc spooler | EID 1 |
| R16 | `rundll32` gọi DLL không có đường dẫn và thiếu export, hoặc module có đuôi không phải thư viện | EID 1 |
| R17 | `rundll32` nạp đối tượng COM bằng công tắc `-sta`, `/sta` hoặc `-localserver`, kèm CLSID hoặc ProgID | EID 1 |

### Mức `low`: có ghi lại, không báo động

Một dấu hiệu yếu đứng một mình được đưa vào `low_signals`, tách khỏi `alerts`, nên **không tính là cảnh báo** khi đánh giá. Chế độ luồng phát nó với `action: "note"` và tự nâng thành cảnh báo khi có thêm bằng chứng.

| Rule | Chỉ là tín hiệu `low` khi |
|---|---|
| M1 | HTA từ IP private hoặc UNC nội bộ, không có child đáng ngờ, kết nối công cộng hay tín hiệu khác. Ổ chia sẻ quản trị (`C$`) vẫn cảnh báo |
| M2 | Child là `cmd /c` chạy đúng một lệnh `ipconfig`, `ping`, `hostname` hoặc `ver` |
| M4 | Trang `.htm`/`.html` trong thư mục người dùng, ngoài Temp và Public |
| R1, R12 | DLL được nạp có chữ ký hợp lệ **và** tên file trùng `OriginalFileName`. DLL hệ thống bị đổi tên vẫn cảnh báo |
| R1 | DLL gọi qua tên ngắn `C:\PROGRA~1\` hoặc `C:\PROGRA~2\`, và tiến trình cha chạy từ `Program Files` (với `~1`) hoặc `Program Files (x86)` (với `~2`) trên cùng ổ đĩa |
| R7 | File `.scr` nằm trong System32 hoặc SysWOW64 |
| M8 | `mshta` chỉ ghi file `.bat` hoặc `.cmd` |
| R9 | URL ClickOnce trỏ tới máy nội bộ |
| M10, R15 | File đích nằm trong Program Files, hoặc (R15) module là DLL hệ thống đã biết; tiến trình cha không phải spooler và không nằm trong Temp, Public hay UNC |
| R15 | `aepdu.dll,AePduRunUpdate` hoặc `srrstr.dll,ExecuteScheduledSPPCreation` do `services.exe` gọi, thư mục hiện hành là thư mục hệ thống |
| R16 | Chỉ thiếu tên hàm, đuôi file vẫn là thư viện |
| R17 | Dùng công tắc `-localserver` với CLSID `22d8c27b-47a1-48d1-ad08-7da7abd79617`. Windows tự chạy lệnh này |

Nguồn tham khảo: [T1218.005](https://attack.mitre.org/techniques/T1218/005/), [T1218.011](https://attack.mitre.org/techniques/T1218/011/), [Rule Sigma](../rules/README.md), [Elastic](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_unusual_network_connection_via_rundll32).

### Những gì cần biết về bản 19/12/2026

- Một bảng `RUNDLL_APIS` khớp API theo tên, hậu tố A/W hoặc ordinal. Ordinal đọc từ bảng export của Windows 11 build 26100 trong VM và **phụ thuộc bản Windows**.
- **Event ID 22 (truy vấn DNS) chỉ là bằng chứng, thêm ngày 22/12/2026.** Khi một rule đã khớp, `evidence.dns_queries` ghi tối đa 20 tên miền mà tiến trình đã hỏi; M2 và R11 ghi tên miền của tiến trình cha. Event này không tạo cảnh báo và không đổi mức độ. Trên 1.372 file log đã có, cảnh báo giống hệt bản 26 rule đã khóa. [Kết quả so sánh](../reports/dns-evidence-20261222/README.md)
- **M7, M8, R12, R13 cần Sysmon Event ID 7 và 11.** Cấu hình mẫu: [sysmon-lab-config.xml](../tools/sysmon-lab-config.xml). Sysmon 15.22 trong VM đã chấp nhận bản hiện tại, gồm cả Event ID 22. Capture VM cũ không xuất hai event này, nên bốn rule không được đánh giá trên đó.
- Bằng chứng ngoài unit test của bốn rule này chỉ có capture công khai OTRF: M7 và M8 ở `cmd_mshta_javascript_getobject_sct`, R13 ở `psh_lsass_memory_dump_comsvcs`. R12 chưa khớp ca mô phỏng nào.
- Ca A5 của held-out v2 và một số ca benign mở rộng đã được xem khi thiết kế, nên hai bộ đó không còn là held-out cho bản này. Trên 39 file log tấn công công khai không nằm trong tập phát triển, bản 21 rule bắt 30, **Recall 76,9%** (khoảng tin cậy 95%: 61,7–87,4%); xem [đợt 1](../reports/external-attacks-20261219/README.md), [đợt 2](../reports/external-attacks2-20261219/README.md). Phần benign của held-out v3 cho 9 báo nhầm trên 49 ca (18,37%); xem [báo cáo](../docs/15-bao-cao-do-an.md) mục 6.10.
- **R14 và M9 được thêm ở vòng 2** từ các ca bỏ sót trên log công khai. Lần chấm cuối của bản 23 rule trên dữ liệu mới: Recall 15/18 (83,3%), báo nhầm 0/31 ca thường ngày và 12/19 ca sát ranh giới. [Kết quả vòng 2](../reports/round2-20261219/README.md)
- **M10, R15, R16 và mức `low` được thêm ở vòng 3.** Lần chấm của bản 26 rule trên dữ liệu mới: bắt 9/10 file log tấn công (khoảng tin cậy 95%: 59,6–98,2%), báo nhầm 8/50 ca benign (16%). Cái giá là ca P03 của held-out v1 chỉ còn ở mức `low`. [Kết quả vòng 3](../reports/round3-20261219/README.md)
- **Bản r2 (24/12/2026) đổi mức của M8, M10, R15, R16 và thêm một điều kiện cho M10.** Báo nhầm trên dữ liệu đã biết giảm từ 24 xuống 19/314, không mất ca tấn công nào. [Kết quả](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r2-và-vòng-4)
- **R13 báo nhầm bộ cài MSI viết bằng .NET**, vì `rundll32` giải nén DLL vào `C:\Windows\Installer\MSI*.tmp-\`. Vòng 4 gặp 66 lần trên một máy. Đã sửa ở bản r3. [Kết quả vòng 4](../reports/round4-20261224/README.md)
- **Bản r3 (24/12/2026) sửa lỗi R13 trên và thêm `DavSetCookie` vào R5.** Trên dữ liệu đã biết: bắt thêm một ca tấn công, tiến trình lành bị báo trên máy Nextron giảm từ 66 xuống 1/94. [Kết quả](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r3)
- **Vòng 5 chấm bản r3 trên dữ liệu mới và chưa đạt hai mục tiêu:** bắt 10/18 mẫu lệnh lạm dụng của mã độc thật (55,6%), báo nhầm 5/20 mẫu lệnh lành tính (25%). Báo nhầm đến từ R1 (DLL của Symantec trong ProgramData, đường dẫn ngắn `PROGRA~2`), R15 (`aepdu.dll`, `srrstr.dll`) và R14 (bộ cập nhật Edge). [Kết quả vòng 5](../reports/round5-20261224/README.md)
- **Bản r4 (24/12/2026) sửa ba lỗi của vòng 5:** R6 nhận `shell32.dll,#44`; R1 và R15 có thêm hai trường hợp `low` ở bảng trên. Trên dữ liệu đã biết: không mất ca tấn công nào, không thêm báo nhầm. [Kết quả](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r4)
- **Bản r5 (24/12/2026) đọc đúng tên DLL khi có công tắc `/d` đứng trước.** Trước đó, thêm `/d` che được R3–R9, nhánh `rundll32` của M3 và phần lớn R1. Kết quả trên dữ liệu đã biết không đổi. [Chi tiết](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r5)
- **Bản r6 (24/12/2026) thêm R17** cho cách nạp COM bằng `rundll32 -sta`. Dữ liệu đã biết lúc đó không có tiến trình nào dùng cách này. [Chi tiết](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r6)
- **Bản r7 (24/12/2026) ghi `rundll32 -localserver` ở mức `low`**, cũng trong R17. Kết quả trên dữ liệu đã biết không đổi. [Chi tiết](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r7)
- **Vòng 6 chấm bản r7 trên dữ liệu mới:** R17 nhận ra 7/7 lần gọi, nhưng ba lần tấn công bằng `-localserver` chỉ có mức `low`. Một log ngày thường không có báo nhầm nào (0/14 mẫu lệnh, chỉ thử được 14/27 rule). [Kết quả vòng 6](../reports/round6-20261224/README.md)
- **Bản r8 (24/12/2026) nâng `rundll32 -localserver` lên `medium`**, trừ CLSID mà Windows tự chạy. Ba lần tấn công bị sót ở vòng 6 giờ có cảnh báo; kết quả trên các bộ cũ hơn không đổi. **Chưa chấm trên dữ liệu mới.** [Chi tiết](../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r8)
- Chưa phát hiện: HTA cục bộ ở thư mục người dùng không có hành vi tiếp theo, `apphelp.dll,ShimFlushCache`, `url.dll,OpenURL` với giao thức riêng của ứng dụng, `.url` ở thư mục thường, `DavSetCookie` do `svchost` gọi, `rundll32` có arguments kết nối ra ngoài (benign có 23 kết nối kiểu này).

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

YAML R4–R7 yêu cầu JSON đã qua parser của detector, với fields features.*; raw Sysmon không có các field này. Harness đối chiếu 1.313 selector cases trên cùng parsed features, chưa chạy Sigma backend hoặc kiểm chứng độc lập parser. Python vẫn không nạp YAML. Công cụ audit thuộc mốc đó, được giữ nguyên tại [reports/audits](../reports/audits/rundll32-rule-set-2026-11-14/validate_rundll32_rules.py) và không chạy với bản 26 rule; bản hiện tại được kiểm bằng `tests/`.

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

