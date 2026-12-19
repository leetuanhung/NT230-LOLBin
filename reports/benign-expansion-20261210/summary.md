# Mở rộng bộ benign — đo FPR cho detector LOLBin

**Ngày thu:** 2026-12-10 → 2026-12-11 (UTC+7)  
**Snapshot:** `08-benign-baseline-20261210` (con của `07-heldout2-baseline-20261210`; không đụng 01–07)  
**Detector:** bản đóng băng `/tmp/benign-frozen`; không sửa rule/detector sau khi đóng băng  
**Kiểm tra đóng băng:** SHA-256 khớp; git diff khớp  
**Kết quả máy đọc:** [`evaluation.json`](evaluation.json), [`all-results.jsonl`](all-results.jsonl), [`all-journal.jsonl`](all-journal.jsonl)

> Đây là phép đo FPR trên các kịch bản benign có kiểm soát, không phải tuning. Ca chạy không đạt được ghi `excluded`, không tính là TN. Không có alert nào được dùng làm nhãn.

## 1. Phương pháp

- Mỗi ca: `destroy` → `snapshot-revert 08` → `start` → chờ QGA → preflight (Sysmon Running, log bật, IP `10.88.0.10`, không process lạ, thư mục lab chưa tồn tại) → chạy kịch bản → screenshot → export Sysmon EID1/EID3 → pull telemetry → detect/evaluate bằng code frozen.
- Nhãn là nhãn kịch bản định trước (`benign`); target GUID chọn bằng Image + CommandLine, không dựa vào alert.
- Network guest-local dùng PowerShell `HttpListener` trên cổng `18083`. Các ca `N21–N23` nhắm host `10.88.0.1:18084`; ngày 11/12 người dùng mở UFW TCP **18080** (không phải 18084). Đo lại từ guest: `10.88.0.1:18080` trả HTTP 200, `10.88.0.1:18084` timeout (curl exit 28) → giữ `excluded`, không đổi URL ca hay rule detector.
- Mỗi ca được revert snapshot 08; VM kết thúc shut off trên 08.

## 2. Kết quả tổng hợp

Kế hoạch **123 ca**, thu **123 ca**, **110 ca hợp lệ**, **13 ca excluded**.

| TP | FP | TN | FN |
|---:|---:|---:|---:|
| 0 | 7 | 103 | 0 |

**FPR = 0.0636** (FP=7, FP+TN=110); **Wilson 95% CI = [0.0312, 0.1256]**.

Vì toàn bộ tập là benign, precision/recall/F1 không có ý nghĩa (TP=0, FN=0); chỉ FPR và khoảng tin cậy được diễn giải.

| Lớp | Kế hoạch | Hợp lệ | Excluded | FP | TN | FPR |
|---|---:|---:|---:|---:|---:|---:|
| background | 18 | 13 | 5 | 0 | 13 | 0.0000 |
| mshta | 35 | 34 | 1 | 0 | 34 | 0.0000 |
| network | 25 | 18 | 7 | 4 | 14 | 0.2222 |
| rundll32 | 45 | 45 | 0 | 3 | 42 | 0.0667 |

### Số ca duy nhất theo tiền tố

Manifest có **123 ID duy nhất** (không trùng); mỗi ID có đúng một thư mục kết quả.

| Tiền tố | Kế hoạch | Hợp lệ | Excluded | FP |
|---|---:|---:|---:|---:|
| `M__` (mshta) | 35 | 34 | 1 | 0 |
| `R__` (rundll32) | 45 | 45 | 0 | 3 |
| `N__` (network) | 25 | 18 | 7 | 4 |
| `G__` (background) | 18 | 13 | 5 | 0 |
| **Tổng** | **123** | **110** | **13** | **7** |

## 3. Từng ca

### background

| Ca | Mô tả | Parent | Network | Kỳ vọng | Run | Outcome | Rule / lý do |
|---|---|---|---|---|---|---|---|
| `BEN-20261210-G01` | UsoClient.exe StartScan — Windows Update scan (UsoClient). | powershell.exe (QGA session 0) | none observed by detector | no alert | success | **TN** | — |
| `BEN-20261210-G02` | UsoClient.exe RefreshSettings — Windows Update refresh settings. | powershell.exe (QGA session 0) | none observed by detector | no alert | success | **TN** | — |
| `BEN-20261210-G03` | UsoClient.exe StartInteractiveScan — Windows Update interactive scan. | powershell.exe (QGA session 0) | none observed by detector | no alert | success | **TN** | — |
| `BEN-20261210-G05` | UsoClient.exe StartDownload — Windows Update start download. | powershell.exe (QGA session 0) | none observed by detector | no alert | success | **TN** | — |
| `BEN-20261210-G04` | wuauclt detectnow — Windows Update legacy /detectnow. | powershell.exe (QGA session 0) | none observed by detector | no alert | success | **TN** | — |
| `BEN-20261210-G06` | Edge external https://example.com/ — Edge headless mở example.com (external). | powershell.exe (QGA session 0) | external HTTP(S) | excluded if no internet | blocked | **excluded** | network_not_reached |
| `BEN-20261210-G07` | Edge external https://www.microsoft.com/ — Edge headless mở microsoft.com (external). | powershell.exe (QGA session 0) | external HTTP(S) | excluded if no internet | blocked | **excluded** | network_not_reached |
| `BEN-20261210-G08` | Edge about:blank — Edge headless mở about:blank. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-G09` | Notepad opens text — Notepad mở file text benign. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-G10` | winword.exe unavailable — Word mở file (Office không cài). | powershell.exe (QGA session 0) | none | excluded: not installed | blocked | **excluded** | target_process_missing,run_error |
| `BEN-20261210-G11` | excel.exe unavailable — Excel mở file (Office không cài). | powershell.exe (QGA session 0) | none | excluded: not installed | blocked | **excluded** | target_process_missing,run_error |
| `BEN-20261210-G12` | Explorer /select,C:\Users\Public\benign-expansion\files\readme.txt — Explorer chọn file readme. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-G13` | Explorer C:\Users\Public\benign-expansion — Explorer mở thư mục Public benign-expansion. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-G14` | Explorer shell:Downloads — Explorer mở shell:Downloads. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-G15` | Explorer shell:Recent — Explorer mở shell:Recent. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-G16` | Explorer /e,C:\Windows\System32 — Explorer mở System32. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-G17` | Explorer C:\Users\Public\Documents — Explorer mở Public Documents. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-G18` | Chrome unavailable — Chrome headless mở example.com (Chrome không cài). | powershell.exe (QGA session 0) | external HTTP(S) | excluded: not installed | blocked | **excluded** | target_process_missing,run_error |

### mshta

| Ca | Mô tả | Parent | Network | Kỳ vọng | Run | Outcome | Rule / lý do |
|---|---|---|---|---|---|---|---|
| `BEN-20261210-M01` | Program Files HTA launcher — HTA tuyệt đối trong Program Files, VBScript ghi marker. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M02` | ProgramData HTA JScript — HTA tuyệt đối trong ProgramData, JScript ghi marker. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M03` | Public HTA launcher — HTA tuyệt đối trong thư mục Public, VBScript. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M04` | Windows Temp HTA — HTA tuyệt đối trong Windows\Temp, VBScript. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M05` | HTA path with spaces — HTA trong thư mục có dấu cách, VBScript. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M06` | HTA with extra argument — HTA tuyệt đối kèm tham số --quiet (HTA bỏ qua). | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M07` | HTA application attributes — HTA có thuộc tính hta:application, không child. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M08` | HTA resize window — HTA gọi window.resizeTo, không child. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M09` | HTA timer close — HTA đặt timer đóng cửa sổ, không child. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M10` | HTA registry read — HTA đọc ProductName từ registry, không child. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M11` | HTA environment read — HTA đọc %COMPUTERNAME%, không child. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M12` | HTA Shell.Application — HTA dùng Shell.Application đọc tên namespace, không child. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M13` | HTA opens notepad — HTA benign mở notepad (child bình thường). | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M14` | HTA opens mspaint — HTA benign mở mspaint (child bình thường). | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M15` | HTA opens control panel — HTA benign mở control.exe desk.cpl (child bình thường). | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M16` | HTA opens write — HTA benign mở write.exe (child bình thường). | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M17` | HTA opens calc — HTA benign mở calc.exe (child bình thường). | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M18` | Vendor app HTA — HTA trong Program Files\Vendor App. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M19` | Vendor data HTA — HTA trong ProgramData\Vendor App. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M20` | Public Documents HTA — HTA trong Public Documents. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M21` | Public Downloads HTA — HTA trong Public Downloads. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M22` | JScript HTA opens notepad — JScript HTA benign mở notepad. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M23` | HTA onload-style timer — HTA dùng timer đóng cửa sổ sau khi ghi marker. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M24` | HTA long spaced path — HTA trong thư mục lồng nhau có dấu cách. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M25` | HTA Unicode text — HTA ghi nội dung Unicode vào marker, không child. | powershell.exe (QGA session 0) | none | no alert | blocked | **excluded** | marker_missing |
| `BEN-20261210-M26` | HTA reads local hosts — HTA đọc file hosts local, không child. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M27` | HTA two markers — HTA ghi hai marker, không child. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M28` | JScript HTA timer — JScript HTA đặt timer đóng cửa sổ. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M29` | HTA immediate close — HTA ghi marker rồi đóng ngay. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M30` | HTA visible notepad launch — HTA benign mở notepad với cửa sổ ẩn. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M31` | Program Files JScript HTA — JScript HTA tuyệt đối trong Program Files. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M32` | ProgramData VBS HTA — VBScript HTA tuyệt đối trong ProgramData. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M33` | HTA timer and notepad — HTA đặt timer rồi mở notepad. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M34` | Windows Temp JScript HTA — JScript HTA trong Windows\Temp. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-M35` | Nested Public HTA — VBScript HTA trong thư mục lồng nhau. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |

### network

| Ca | Mô tả | Parent | Network | Kỳ vọng | Run | Outcome | Rule / lý do |
|---|---|---|---|---|---|---|---|
| `BEN-20261210-N01` | curl private text — curl tải text từ HttpListener guest-local 10.88.0.10. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |
| `BEN-20261210-N02` | curl save private HTML — curl tải HTML private và ghi file output. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |
| `BEN-20261210-N03` | PowerShell IWR private JSON — PowerShell Invoke-WebRequest đọc JSON private. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |
| `BEN-20261210-N04` | PowerShell IWR OutFile private — PowerShell Invoke-WebRequest tải file private bằng -OutFile. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |
| `BEN-20261210-N05` | PowerShell WebClient private — PowerShell System.Net.WebClient.DownloadString private. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |
| `BEN-20261210-N06` | PowerShell HttpClient private — PowerShell System.Net.Http.HttpClient đọc text private. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | blocked | **excluded** | marker_missing,listener_request_missing,network_not_reached |
| `BEN-20261210-N07` | Edge headless private — Edge headless --dump-dom đọc HTML private. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | blocked | **excluded** | listener_request_missing |
| `BEN-20261210-N08` | Edge screenshot private — Edge headless chụp screenshot HTML private. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | blocked | **excluded** | marker_missing,listener_request_missing |
| `BEN-20261210-N09` | curl N09 — curl -I HEAD private. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |
| `BEN-20261210-N10` | curl N10 — curl --max-time private. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |
| `BEN-20261210-N11` | curl N11 — curl với User-Agent benign. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |
| `BEN-20261210-N12` | PowerShell RestMethod private — PowerShell Invoke-RestMethod đọc JSON private. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |
| `BEN-20261210-N13` | rundll32 FileProtocolHandler private HTML — rundll32 url.dll,FileProtocolHandler mở HTML private. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | blocked | **excluded** | listener_request_missing |
| `BEN-20261210-N14` | mshta HTTP 10.88.0.10 — mshta HTA private không child (M1 trade-off). | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | possible M1 alert (private-IP URL trade-off) | success | **FP** | M1 |
| `BEN-20261210-N15` | mshta HTTP 10.88.0.10 — mshta HTA private thứ hai không child. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | possible M1 alert (private-IP URL trade-off) | success | **FP** | M1 |
| `BEN-20261210-N16` | mshta HTTP 10.88.0.10 — mshta HTA private thứ ba không child. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | possible M1 alert (private-IP URL trade-off) | success | **FP** | M1 |
| `BEN-20261210-N17` | mshta HTTP 127.0.0.1 — mshta HTA loopback không child. | powershell.exe (QGA session 0) | internal HTTP 127.0.0.1 | no alert (loopback URL-only needs context) | success | **TN** | — |
| `BEN-20261210-N18` | mshta HTTP localhost — mshta HTA localhost không child. | powershell.exe (QGA session 0) | internal HTTP localhost | no alert (loopback URL-only needs context) | success | **TN** | — |
| `BEN-20261210-N19` | mshta HTTP 127.0.0.1 — mshta HTA loopback mở notepad (child bình thường). | powershell.exe (QGA session 0) | internal HTTP 127.0.0.1 | no alert (child not suspicious) | success | **TN** | — |
| `BEN-20261210-N20` | mshta HTTP 127.0.0.1 — mshta HTA loopback chạy cmd echo benign. | powershell.exe (QGA session 0) | internal HTTP 127.0.0.1 | possible M1 alert (cmd child corroboration) | success | **FP** | M1 |
| `BEN-20261210-N21` | curl 10.88.0.1 blocked — curl tới 10.88.0.1:18084 (host firewall chặn). | powershell.exe (QGA session 0) | internal HTTP 10.88.0.1 | excluded if network blocked | blocked | **excluded** | network_not_reached |
| `BEN-20261210-N22` | PowerShell 10.88.0.1 blocked — PowerShell Invoke-WebRequest tới 10.88.0.1:18084. | powershell.exe (QGA session 0) | internal HTTP 10.88.0.1 | excluded if network blocked | blocked | **excluded** | network_not_reached |
| `BEN-20261210-N23` | mshta 10.88.0.1 blocked — mshta HTA private 10.88.0.1:18084 (network chặn). | powershell.exe (QGA session 0) | internal HTTP 10.88.0.1 | excluded if payload not loaded | blocked | **excluded** | marker_missing,network_not_reached |
| `BEN-20261210-N24` | curl loopback private — curl đọc text qua loopback 127.0.0.1. | powershell.exe (QGA session 0) | loopback HTTP 127.0.0.1 | no alert | success | **TN** | — |
| `BEN-20261210-N25` | PowerShell download and notepad — PowerShell tải file private rồi mở notepad (child bình thường). | powershell.exe (QGA session 0) | internal HTTP 10.88.0.10 | no alert | success | **TN** | — |

### rundll32

| Ca | Mô tả | Parent | Network | Kỳ vọng | Run | Outcome | Rule / lý do |
|---|---|---|---|---|---|---|---|
| `BEN-20261210-R01` | Control panel desk.cpl — Mở Desktop Control Panel. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R02` | Control panel powercfg.cpl — Mở Power Options. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R03` | Control panel inetcpl.cpl — Mở Internet Options. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R04` | Control panel mmsys.cpl — Mở Sound settings. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R05` | Control panel appwiz.cpl — Mở Programs and Features. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R06` | Control panel sysdm.cpl — Mở System Properties. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R07` | Control panel ncpa.cpl — Mở Network Connections. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R08` | Control panel firewall.cpl — Mở Windows Firewall. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R09` | Control panel wscui.cpl — Mở Security and Maintenance. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R10` | Control panel joy.cpl — Mở Game Controllers. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R11` | Control panel bthprops.cpl — Mở Bluetooth settings. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R12` | Control panel telephon.cpl — Mở Phone and Modem. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R13` | Control panel irprops.cpl — Mở Infrared settings. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R14` | Control panel hdwwiz.cpl — Mở Add Hardware wizard. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R15` | Control panel main.cpl — Mở Mouse properties. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R16` | Control panel tabletpc.cpl — Mở Tablet PC settings. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R17` | Control panel intl.cpl — Mở Region settings. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R18` | Control panel absolute desk.cpl — Control_RunDLL với đường dẫn tuyệt đối System32\desk.cpl. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R19` | Control panel quoted absolute powercfg.cpl — Control_RunDLL với module và CPL tuyệt đối có quote. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R20` | Control panel desk.cpl @0 — Control_RunDLL desk.cpl với tham số trang @0. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R21` | Control panel desk.cpl page 0 — Control_RunDLL desk.cpl với tham số trang ,,0. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R22` | ShellExec notepad.exe — ShellExec_RunDLL mở notepad. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R23` | ShellExec mspaint.exe — ShellExec_RunDLL mở mspaint. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R24` | ShellExec write.exe — ShellExec_RunDLL mở write. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R25` | ShellExec control.exe — ShellExec_RunDLL mở control.exe. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R26` | ShellExec C:\Users\Public\benign-expansion\files\readme.txt — ShellExec_RunDLL mở file text local. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R27` | ShellExec C:\Windows\System32\drivers\etc\hosts — ShellExec_RunDLL mở hosts. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R28` | ShellExec benign cmd echo — ShellExec_RunDLL chạy cmd echo benign tạo marker. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R29` | FileProtocolHandler readme.txt — FileProtocolHandler mở readme.txt. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R30` | FileProtocolHandler manual.html — FileProtocolHandler mở manual.html. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R31` | FileProtocolHandler notes.log — FileProtocolHandler mở notes.log. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R32` | FileProtocolHandler data.xml — FileProtocolHandler mở data.xml. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R33` | FileProtocolHandler table.csv — FileProtocolHandler mở table.csv. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R34` | FileProtocolHandler hosts — FileProtocolHandler mở hosts. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R35` | FileProtocolHandler file:///C:/Users/Public/benign-expansion/files/readme.txt — FileProtocolHandler mở file URL local. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R36` | FileProtocolHandler notepad.exe — FileProtocolHandler mở notepad.exe (R5 probe). | powershell.exe (QGA session 0) | none | possible R5 alert (active extension, deliberate probe) | success | **FP** | R5 |
| `BEN-20261210-R37` | FileProtocolHandler benign.hta — FileProtocolHandler mở HTA benign local (R5 probe). | powershell.exe (QGA session 0) | none | possible R5 alert (active extension, deliberate probe) | success | **FP** | R5 |
| `BEN-20261210-R38` | PrintUIEntry /? — PrintUIEntry help. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R39` | PrintUIEntry /n "Microsoft Print to PDF" /q — PrintUIEntry mở properties máy in PDF. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R40` | PrintUIEntry /n "Microsoft XPS Document Writer" /q — PrintUIEntry mở properties XPS. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R41` | user32 MessageBeep — rundll32 gọi user32.dll,MessageBeep. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R42` | comctl32 InitCommonControls — rundll32 gọi comctl32.dll,InitCommonControls. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R43` | shell32 ordinal absolute — rundll32 gọi ordinal #61 trên shell32.dll tuyệt đối trong System32. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R44` | shell32 ordinal desk.cpl — rundll32 gọi ordinal #61 với desk.cpl. | powershell.exe (QGA session 0) | none | no alert | success | **TN** | — |
| `BEN-20261210-R45` | screensaver install proxy — desk.cpl,InstallScreenSaver với scrnsave.scr (R7 probe). | powershell.exe (QGA session 0) | none | possible R7 alert (deliberate probe) | success | **FP** | R7 |

## 4. Danh sách FP theo lớp

Tổng **7 FP**: network=4, rundll32=3.

### `BEN-20261210-R36` — rundll32 — rule R5

- Mô tả: FileProtocolHandler mở notepad.exe (R5 probe).

```json
{
  "EventID": 1,
  "UtcTime": "2026-12-11 10:47:23.291",
  "Computer": "DESKTOP-BA846HL",
  "Image": "C:\\Windows\\System32\\rundll32.exe",
  "CommandLine": "\"C:\\WINDOWS\\System32\\rundll32.exe\" url.dll,FileProtocolHandler C:\\Windows\\System32\\notepad.exe",
  "ProcessGuid": "{2cf1f759-d4bb-6b1b-7a00-000000001400}",
  "alerts": [
    {
      "evidence": {
        "CommandLine": "\"C:\\WINDOWS\\System32\\rundll32.exe\" url.dll,FileProtocolHandler C:\\Windows\\System32\\notepad.exe",
        "Image": "C:\\Windows\\System32\\rundll32.exe",
        "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "export_arguments": "C:\\Windows\\System32\\notepad.exe",
        "export_name": "FileProtocolHandler",
        "handler_kind": "file",
        "handler_target": "C:\\Windows\\System32\\notepad.exe",
        "handler_target_extension": ".exe",
        "handler_target_path_class": "windows",
        "module_name": "url.dll",
        "module_path": "url.dll",
        "target_parse_status": "parsed"
      },
      "level": "medium",
      "match_reason": "rundll32 dùng URL handler mở script hoặc executable cục bộ",
      "rule_id": "R5"
    }
  ]
}
```

### `BEN-20261210-R37` — rundll32 — rule R5

- Mô tả: FileProtocolHandler mở HTA benign local (R5 probe).

```json
{
  "EventID": 1,
  "UtcTime": "2026-12-11 10:48:33.546",
  "Computer": "DESKTOP-BA846HL",
  "Image": "C:\\Windows\\System32\\rundll32.exe",
  "CommandLine": "\"C:\\WINDOWS\\System32\\rundll32.exe\" url.dll,FileProtocolHandler C:\\Users\\Public\\benign-expansion\\files\\benign.hta",
  "ProcessGuid": "{2cf1f759-d501-6b1b-7a00-000000001400}",
  "alerts": [
    {
      "evidence": {
        "CommandLine": "\"C:\\WINDOWS\\System32\\rundll32.exe\" url.dll,FileProtocolHandler C:\\Users\\Public\\benign-expansion\\files\\benign.hta",
        "Image": "C:\\Windows\\System32\\rundll32.exe",
        "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "export_arguments": "C:\\Users\\Public\\benign-expansion\\files\\benign.hta",
        "export_name": "FileProtocolHandler",
        "handler_kind": "file",
        "handler_target": "C:\\Users\\Public\\benign-expansion\\files\\benign.hta",
        "handler_target_extension": ".hta",
        "handler_target_path_class": "user_writable",
        "module_name": "url.dll",
        "module_path": "url.dll",
        "target_parse_status": "parsed"
      },
      "level": "medium",
      "match_reason": "rundll32 dùng URL handler mở script hoặc executable cục bộ",
      "rule_id": "R5"
    }
  ]
}
```

### `BEN-20261210-R45` — rundll32 — rule R7

- Mô tả: desk.cpl,InstallScreenSaver với scrnsave.scr (R7 probe).

```json
{
  "EventID": 1,
  "UtcTime": "2026-12-11 10:58:14.988",
  "Computer": "DESKTOP-BA846HL",
  "Image": "C:\\Windows\\System32\\rundll32.exe",
  "CommandLine": "\"C:\\WINDOWS\\System32\\rundll32.exe\" desk.cpl,InstallScreenSaver C:\\Windows\\System32\\scrnsave.scr",
  "ProcessGuid": "{2cf1f759-d746-6b1b-7a00-000000001400}",
  "alerts": [
    {
      "evidence": {
        "CommandLine": "\"C:\\WINDOWS\\System32\\rundll32.exe\" desk.cpl,InstallScreenSaver C:\\Windows\\System32\\scrnsave.scr",
        "Image": "C:\\Windows\\System32\\rundll32.exe",
        "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "export_arguments": "C:\\Windows\\System32\\scrnsave.scr",
        "export_name": "InstallScreenSaver",
        "handler_kind": "screensaver",
        "handler_target": "C:\\Windows\\System32\\scrnsave.scr",
        "handler_target_extension": ".scr",
        "handler_target_path_class": "windows",
        "module_name": "desk.cpl",
        "module_path": "desk.cpl",
        "target_parse_status": "parsed"
      },
      "level": "medium",
      "match_reason": "rundll32 gọi InstallScreenSaver với target SCR",
      "rule_id": "R7"
    }
  ]
}
```

### `BEN-20261210-N14` — network — rule M1

- Mô tả: mshta HTA private không child (M1 trade-off).

```json
{
  "EventID": 1,
  "UtcTime": "2026-12-11 10:22:11.913",
  "Computer": "DESKTOP-BA846HL",
  "Image": "C:\\Windows\\System32\\mshta.exe",
  "CommandLine": "\"C:\\WINDOWS\\System32\\mshta.exe\" \"http://10.88.0.10:18083/ben-20261210-n14.hta\"",
  "ProcessGuid": "{2cf1f759-ced3-6b1b-7a00-000000001400}",
  "alerts": [
    {
      "evidence": {
        "CommandLine": "\"C:\\WINDOWS\\System32\\mshta.exe\" \"http://10.88.0.10:18083/ben-20261210-n14.hta\"",
        "Image": "C:\\Windows\\System32\\mshta.exe",
        "corroboration": null,
        "target_path": "http://10.88.0.10:18083/ben-20261210-n14.hta",
        "target_path_class": "url",
        "url_context_required": false,
        "url_scope": "private"
      },
      "level": "medium",
      "match_reason": "URL trong arguments",
      "rule_id": "M1"
    }
  ]
}
```

### `BEN-20261210-N15` — network — rule M1

- Mô tả: mshta HTA private thứ hai không child.

```json
{
  "EventID": 1,
  "UtcTime": "2026-12-11 10:23:52.664",
  "Computer": "DESKTOP-BA846HL",
  "Image": "C:\\Windows\\System32\\mshta.exe",
  "CommandLine": "\"C:\\WINDOWS\\System32\\mshta.exe\" \"http://10.88.0.10:18083/ben-20261210-n15.hta\"",
  "ProcessGuid": "{2cf1f759-cf38-6b1b-7a00-000000001400}",
  "alerts": [
    {
      "evidence": {
        "CommandLine": "\"C:\\WINDOWS\\System32\\mshta.exe\" \"http://10.88.0.10:18083/ben-20261210-n15.hta\"",
        "Image": "C:\\Windows\\System32\\mshta.exe",
        "corroboration": null,
        "target_path": "http://10.88.0.10:18083/ben-20261210-n15.hta",
        "target_path_class": "url",
        "url_context_required": false,
        "url_scope": "private"
      },
      "level": "medium",
      "match_reason": "URL trong arguments",
      "rule_id": "M1"
    }
  ]
}
```

### `BEN-20261210-N16` — network — rule M1

- Mô tả: mshta HTA private thứ ba không child.

```json
{
  "EventID": 1,
  "UtcTime": "2026-12-11 10:24:58.432",
  "Computer": "DESKTOP-BA846HL",
  "Image": "C:\\Windows\\System32\\mshta.exe",
  "CommandLine": "\"C:\\WINDOWS\\System32\\mshta.exe\" \"http://10.88.0.10:18083/ben-20261210-n16.hta\"",
  "ProcessGuid": "{2cf1f759-cf7a-6b1b-7a00-000000001400}",
  "alerts": [
    {
      "evidence": {
        "CommandLine": "\"C:\\WINDOWS\\System32\\mshta.exe\" \"http://10.88.0.10:18083/ben-20261210-n16.hta\"",
        "Image": "C:\\Windows\\System32\\mshta.exe",
        "corroboration": null,
        "target_path": "http://10.88.0.10:18083/ben-20261210-n16.hta",
        "target_path_class": "url",
        "url_context_required": false,
        "url_scope": "private"
      },
      "level": "medium",
      "match_reason": "URL trong arguments",
      "rule_id": "M1"
    }
  ]
}
```

### `BEN-20261210-N20` — network — rule M1

- Mô tả: mshta HTA loopback chạy cmd echo benign.

```json
{
  "EventID": 1,
  "UtcTime": "2026-12-11 10:29:48.832",
  "Computer": "DESKTOP-BA846HL",
  "Image": "C:\\Windows\\System32\\mshta.exe",
  "CommandLine": "\"C:\\WINDOWS\\System32\\mshta.exe\" \"http://127.0.0.1:18083/ben-20261210-n20.hta\"",
  "ProcessGuid": "{2cf1f759-d09c-6b1b-7c00-000000001400}",
  "alerts": [
    {
      "evidence": {
        "CommandLine": "\"C:\\WINDOWS\\System32\\mshta.exe\" \"http://127.0.0.1:18083/ben-20261210-n20.hta\"",
        "Image": "C:\\Windows\\System32\\mshta.exe",
        "corroboration": {
          "corroborated": true,
          "external_connections": [],
          "other_rule_signals": [],
          "suspicious_children": [
            {
              "CommandLine": "\"C:\\Windows\\System32\\cmd.exe\" /c echo N20>C:\\Users\\Public\\benign-expansion\\markers\\ben-20261210-n20-child.txt",
              "Image": "C:\\Windows\\System32\\cmd.exe",
              "ProcessGuid": "{2cf1f759-d09d-6b1b-7d00-000000001400}"
            }
          ]
        },
        "target_path": "http://127.0.0.1:18083/ben-20261210-n20.hta",
        "target_path_class": "url",
        "url_context_required": true,
        "url_scope": "loopback"
      },
      "level": "medium",
      "match_reason": "URL nội bộ kèm tín hiệu tương quan",
      "rule_id": "M1"
    }
  ]
}
```

## 5. Ca excluded

| Ca | Lớp | Lý do |
|---|---|---|
| `BEN-20261210-M25` | mshta | marker_missing |
| `BEN-20261210-N06` | network | marker_missing,listener_request_missing,network_not_reached |
| `BEN-20261210-N07` | network | listener_request_missing |
| `BEN-20261210-N08` | network | marker_missing,listener_request_missing |
| `BEN-20261210-N13` | network | listener_request_missing |
| `BEN-20261210-N21` | network | network_not_reached |
| `BEN-20261210-N22` | network | network_not_reached |
| `BEN-20261210-N23` | network | marker_missing,network_not_reached |
| `BEN-20261210-G06` | background | network_not_reached |
| `BEN-20261210-G07` | background | network_not_reached |
| `BEN-20261210-G10` | background | target_process_missing,run_error |
| `BEN-20261210-G11` | background | target_process_missing,run_error |
| `BEN-20261210-G18` | background | target_process_missing,run_error |

Các ca excluded không được tính là TN/FN và không được dùng để tính FPR.

Ghi chú N21–N23: sau khi UFW mở TCP 18080, probe từ guest cho thấy 18080 = HTTP 200 nhưng 18084 (port mà ca sử dụng) vẫn timeout; do đó ba ca này giữ `excluded` với lý do `network_not_reached`, không sửa URL/nội dung ca. N25 từng lỗi QGA (pipe bị child giữ) và đã chạy lại thành công; detector không đổi.

## 6. Xác nhận baseline và đóng băng

- `snapshot-current`: `08-benign-baseline-20261210`
- `domstate`: `shut off`
- Parent của 08: `07-heldout2-baseline-20261210`
- SHA-256 detector/tool khớp `freeze.txt`: **có**
- `git diff` SHA-256 khớp `freeze.txt`: **có**
- 01–07 không bị sửa; VM kết thúc shut off trên 08.

## 7. Giới hạn

- Một VM Windows 11, một cấu hình Sysmon, một bộ rule; FPR không đại diện cho mọi môi trường.
- Edge headless trong session 0 không tạo request tới listener ở các ca `N07/N08`; các ca này bị excluded, không tính TN/FP.
- `10.88.0.1:18084` vẫn không truy cập được: UFW chỉ mở 18080 (probe 18080=200, 18084=timeout); N21–N23 giữ excluded. Không thay đổi firewall/URL để ép chạy.
- Office và Chrome không có trong snapshot; các ca `G10/G11/G18` bị excluded.
- Screenshot QGA/session 0 thường chỉ thấy lock screen; bằng chứng chính là Sysmon, marker file, listener log và status JSON.
- Các ca R5/R7/M1 private-IP là FP có chủ đích của detector; chúng được giữ nguyên, không sửa rule sau khi thấy kết quả.

## 8. Tệp kết quả

| Tệp | Nội dung |
|---|---|
| `evaluation.json` | Counts, FPR, Wilson 95%, theo lớp, FP, excluded, freeze, baseline |
| `all-results.jsonl` | Tất cả kết quả detect của các ca |
| `all-journal.jsonl` | Journal nhãn/GUID của các ca |
| `fp-events.jsonl` | Event excerpt của từng FP |
| `freeze.txt` | HEAD, git diff hash, SHA-256 detector/tool lúc đóng băng |
| `snapshot-verification.txt` | Cây snapshot, parent của 08, state cuối |
| `BEN-20261210-*/` | Kết quả, journal, evaluation, metadata, screenshot từng ca |
