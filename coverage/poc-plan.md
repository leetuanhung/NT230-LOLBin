# Kế hoạch PoC lấp ô trống — static plan, CHƯA chạy

> **Trạng thái: kế hoạch.** Không recipe nào trong file này được thực thi trong phiên làm việc này.
> Mọi recipe chỉ chạy sau này trong Windows VM (`Win11-Malware`) có snapshot/rollback, theo SAFETY.md:
> payload vô hại (marker `Write-Host`/HTA đồng hồ/DLL signed của chính Windows), không tải payload Internet,
> không tắt Defender/ASR/Sysmon, mỗi recipe một `run_id` riêng.
> Kỳ vọng rule được suy từ `detector/detect.py` + `detector/mshta_rules.py` (bản working tree 2026-12-10),
> kiểm chứng lại bằng `python3 -m detector.detect --input <sysmon.jsonl> --output <mới>` sau khi thu.

Ô trống xuất phát từ `coverage/matrix.md` (9 ô). Thứ tự ưu tiên: ô có rule kỳ vọng rõ (1, 2, 7, 8, 9) trước,
ô chứng minh giới hạn/linguistic (3, 4, 5, 6) sau.

---

## 1. mshta — HTA đường dẫn tương đối (`hta_relative`) — kỳ vọng **M4**

- **Chuẩn bị:** tạo `C:\Users\Public\lolbin-cov\marker.hta` — HTA benign hiển thị dòng chữ `COV-REL-MARKER`
  (định dạng giống `clock.hta` của corpus, không script hệ thống ngoài `Write-Host`).
- **Chạy (cmd):**
  ```bat
  cd /d C:\Users\Public\lolbin-cov
  mshta.exe marker.hta
  ```
- **Parent kỳ vọng:** `cmd.exe`.
- **Kỳ vọng detector:** M4 bắn — `mshta_source_parse_status=parsed`, đường dẫn relative + ext `.hta`
  nhánh `relative` trong `mshta_rules.py` → `mshta_source_requires_review=true`. M1 không bắn (không URL/inline/UNC).
- **ART:** không có test tương ứng → recipe custom (Atomic T1218.005 không phủ relative path).
- **Chấm:** EID1 mshta có CommandLine bắt đầu `mshta.exe marker.hta`; marker hiển thị; detect CLI → M4.

## 2. mshta — file khác `.hta` ở user path (`non_hta_ext_user_path`) — kỳ vọng **M4**

- **Chuẩn bị:** `C:\Users\Public\lolbin-cov\not-an-hta.txt` chứa HTML benign
  (`<html><body><h1>COV-NONHTA-MARKER</h1></body></html>`).
- **Chạy (cmd):** `mshta.exe C:\Users\Public\lolbin-cov\not-an-hta.txt`
- **Parent kỳ vọng:** `cmd.exe` (biến thể thứ hai: double-click từ `explorer.exe`).
- **Kỳ vọng detector:** M4 — `user_writable` + ext `≠ .hta`. M1 không bắn.
- **ART:** không có test tương ứng; hành vi mshta parse HTML từ mọi file là documented behavior.
- **Chấm:** như trên; nếu mshta từ chối mở `.txt` (phiên bản Windows mới) thì ghi `blocked` như A4/A5, không ép.

## 3. mshta — base64/EncodedCommand trên child powershell (`obf_base64`) — kỳ vọng **M2** (không phải M1)

- **Chuẩn bị:** blob = base64 của lệnh benign `Write-Host 'COV-B64-MARKER'`
  (`pwsh -c "[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(\"Write-Host 'COV-B64-MARKER'\"))"`).
  `marker-b64.hta` chứa JScript `new ActiveXObject("WScript.Shell").Run("powershell.exe -nop -enc <BLOB>",1,false);`.
- **Chạy (cmd):** `mshta.exe C:\Users\Public\lolbin-cov\marker-b64.hta`
- **Parent kỳ vọng:** `cmd.exe`; child `powershell.exe` có `-enc <blob>` trong CommandLine.
- **Kỳ vọng detector:** EID1 của mshta **không chứa** base64 (blob nằm trên child) → M1/M3 không thấy base64;
  child `powershell.exe` ∈ `CHILD_NAMES` → **M2 bắn trên event child**. Ô `obf_base64` với định nghĩa hiện tại
  (dữ liệu nằm trên CommandLine của chính mshta/rundll32) vẫn trống — recipe này chứng minh giới hạn đo
  và kiểm chứng M2; nếu muốn ô "phủ" thật cần mở rộng định nghĩa cell (quyết định để sau, không tự ý đổi rule).
- **ART:** hình thái tương tự T1059.001 (EncodedCommand); mshta wrapper là recipe custom.

## 4. mshta — biến môi trường trong path (`obf_envvar`) — kỳ vọng **không alert** (chứng minh giới hạn parser)

- **Chuẩn bị:** `mkdir %APPDATA%\COV` và copy `marker.hta` vào đó.
- **Chạy (PowerShell, giữ nguyên chuỗi `%APPDATA%`):**
  ```powershell
  Start-Process -FilePath mshta.exe -ArgumentList '%APPDATA%\COV\marker.hta'
  ```
  (PowerShell single-quote giữ literal; mshta/ShellExecute tự expand khi mở file — file vẫn chạy được,
  còn EID1 ghi CommandLine chứa chuỗi `%APPDATA%\COV\marker.hta` chưa expand. cmd thường sẽ expand
  trước khi truyền, nên phải dùng PowerShell để giữ nguyên dữ kiện.)
- **Parent kỳ vọng:** `powershell.exe`.
- **Kỳ vọng detector:** **không alert** — `_path_class` phân loại chuỗi `%appdata%\...` là `user_writable`
  nhưng ext là `.hta` nên M4 không bắn; không URL/inline nên M1 không bắn. Đây là recipe ghi nhận giới hạn
  (giống trade-off P03: kết quả "không alert" là kỳ vọng, không phải lỗi khi thu).
- **ART:** không có test tương ứng → recipe custom.

## 5. mshta — nối chuỗi trong inline script (`obf_string_concat`) — kỳ vọng **M1**

- **Chạy (cmd):**
  ```bat
  mshta.exe javascript:x="-nop -Command";y="Write-Host COV-CONCAT-MARKER";new ActiveXObject("WScript.Shell").Run("powershell "+x+" "+y);close();
  ```
- **Parent kỳ vọng:** `cmd.exe`; child `powershell.exe` (marker benign).
- **Kỳ vọng detector:** M1 — regex `javascript:` khớp bất kể nối chuỗi; concat chỉ là hình thái nội dung.
  (Corpus rundll32 đã có hình thái này qua POC-R02-01/POC-R03-01; recipe này làm tương tự cho mshta.)
- **ART:** hình thái giống T1218.005 #7/#8 (inline protocol handler), biến thể concat custom.

## 6. mshta — parent từ Task Scheduler (`parent_scheduled_task`) — kỳ vọng **không alert** (trục ngữ cảnh)

- **Chuẩn bị:** `marker.hta` ở `C:\Users\Public\lolbin-cov\`.
- **Chạy (cmd, quyền admin):**
  ```bat
  schtasks /create /tn COV-MshtaTask /tr "mshta.exe C:\Users\Public\lolbin-cov\marker.hta" /sc once /st 23:59 /f
  schtasks /run /tn COV-MshtaTask
  ```
  Kiểm tra marker hiển thị, rồi dọn:
  ```bat
  schtasks /delete /tn COV-MshtaTask /f
  ```
- **Parent kỳ vọng:** `svchost.exe` (Schedule service) hoặc `taskhostw.exe`/`taskeng.exe` tùy build.
- **Kỳ vọng detector:** HTA local absolute, không URL/child → **không alert** (TN kỳ vọng).
  Giá trị của recipe là trục parent: EID1 mshta có ParentImage từ Task Scheduler.
  Lưu ý hầm bụng: nếu parent là `svchost.exe`, trục parent của ma trận bucket là `svchost.exe`
  (bucket `scheduled-task host` chỉ chứa `taskeng/taskhost*`) — khi chấm cần ghi chú bucket tương ứng.
- **ART:** T1053.005 (Scheduled Task) — dùng schtasks với payload benign marker.

## 7. rundll32 — `comsvcs.dll MiniDump` trên target vô hại (`comsvcs_minidump`) — kỳ vọng **không alert** (rule-gap đã biết)

- **Chuẩn bị:** mở `notepad.exe`, lấy PID (`Get-Process notepad`).
- **Chạy (cmd):**
  ```bat
  rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <PID-notepad> C:\Users\Public\lolbin-cov\benign-notepad.dmp full
  ```
- **Ranh giới an toàn:** KHÔNG dump LSASS hay bất kỳ process hệ thống nào — chỉ dump notepad do mình mở,
  file `.dmp` chỉ chứa bộ nhớ notepad (không có credential material); xóa file sau khi thu telemetry.
  Hình thái gốc là T1003.001 (ART test "Create Mini Dump of LSASS via comsvcs.dll") nhưng bài này chỉ
  dùng để chứng minh telemetry + rule-gap, không phải credential access.
- **Kỳ vọng detector:** **không alert** — module ở System32, export named, không inline script:
  R1 không bắn (R1 yêu cầu inline script hoặc module user_writable/UNC); R3–R7 không thuộc cặp này.
  Kết quả mong đợi của recipe là một **FN có chủ đích** bổ sung bằng chứng cho khoảng trống rule
  (đã thấy trên telemetry thật OTRF `psh_lsass_memory_dump_comsvcs` — see `reports/coverage-20261210/evaluation-static.json`).
- **Chấm:** không alert + có EID1 rundll32 comsvcs → ghi `documented_gap` vào bảng phủ, đề xuất rule mới
  (module `comsvcs.dll` + export `MiniDump`) vào backlog, không tự thêm rule trong phiên này.

## 8. rundll32 — module qua UNC (`module_unc`) — kỳ vọng **R1**

- **Chuẩn bị:** share local: `mkdir C:\public` → `copy C:\Windows\System32\shell32.dll C:\public\` →
  `New-SmbShare -Name public -Path C:\public -FullAccess <user>` (PowerShell admin). DLL là file signed
  của Windows, không phải payload tự chế.
- **Chạy (cmd):**
  ```bat
  rundll32.exe \\<HOSTNAME>\public\shell32.dll,Control_RunDLL timedate.cpl
  ```
- **Parent kỳ vọng:** `cmd.exe`.
- **Kỳ vọng detector:** **R1** — `target_path_class=unc`. R6 không bắn vì target `.cpl` hợp lệ và không ở user path.
  Hành vi thật benign: dialog thời gian của chính Windows mở.
- **Lưu ý:** Sigma regression `rundll32_unc_path` (module UNC + export số `0`) đã cho thấy parser hiện tại
  KHÔNG trích được module khi (a) bọc trong nháy đơn và (b) export là số thuần (`,0`). Recipe này dùng export
  named để tách biến: nếu R1 bắn thì parser UNC với nháy kép + export named hoạt động; muốn phủ thêm hình thái
  `,<số>` thì đó là việc sửa parser (ngoài phạm vi phiên này, ghi backlog).
- **ART:** T1218.011 #10 "Rundll32 with Ordinal Value" / #9 dùng UNC DLL — biến thể benign custom.

## 9. rundll32 — biến môi trường trong path (`obf_envvar`) — kỳ vọng **R1** (phân loại chuỗi vẫn giữ)

- **Chuẩn bị:** `mkdir %APPDATA%\COV` → `copy C:\Windows\System32\shell32.dll %APPDATA%\COV\`.
- **Chạy (PowerShell, giữ literal):**
  ```powershell
  Start-Process -FilePath rundll32.exe -ArgumentList '%APPDATA%\COV\shell32.dll,#61'
  ```
- **Parent kỳ vọng:** `powershell.exe`.
- **Kỳ vọng detector:** **R1** — `path_class` nhận chuỗi bắt đầu `%appdata%` là `user_writable`
  (không cần expand) + export ordinal → lý do thêm "gọi export bằng ordinal".
  Hành vi benign: `#61` trên shell32 = Control Panel invoke (giống HLD2-B5).
- **ART:** không có test tương ứng → recipe custom (hình thái giống T1218.011-#14 + user-path copy, corpus A6).

---

## Quy trình chấm chung (cho mọi recipe)

1. Snapshot VM trước; một `run_id` riêng mỗi recipe (`COV-<CELL>-01`).
2. `tools/capture-run.ps1` hoặc `export-sysmon.ps1` (EID 1 + 3) → kéo về `raw/runs/<run_id>/`.
3. `python3 -m detector.detect --input <file> --output <file mới>`; so `alerts` với kỳ vọng ở trên.
4. Ghi journal nhãn (`simulated_abuse`/`benign`) + marker file + verification; các ca này **không**
   cộng vào metric chính (giống tầng static: bảng riêng trong `reports/coverage-20261210/`).
5. Ca bị chặn (Defender/ASR) → ghi `blocked`, không tắt bảo vệ để ép chạy (đúng A4/A5).
