# Ma trận phủ kỹ thuật — corpus hiện có (captured/dev)

Nguồn: dev 76 ca + held-out v1 11 ca + held-out v2 12 ca (ca `excluded` của v2 không tính).
Detector: working tree NT230-LOLBin, chạy read-only qua `python3 -m detector.detect`, output riêng trong `reports/coverage-20261210/corpus-detect/`.
Ký hiệu: ✅ = có ca abuse; 🙂 = chỉ có ca benign; ❌ = ô trống (chưa có ca nào).
"Rule quan sát được" là union rule trên toàn chuỗi run (gồm M2 trên child); FP benign là run benign có bất kỳ alert nào.

## Trục kỹ thuật — mshta.exe

| Cell | Kỳ vọng rule | Status | Ca abuse | Ca benign | Rule quan sát được (abuse) | FP benign |
|---|---|---|---|---|---|---|
| `about_html_script` | M3 | ✅ | POC-M08-01, POC-M10-01 | — | M3×2 | — |
| `com_embedding` | M5 | ✅ | POC-M04-01 | — | M2×1, M5×1 | — |
| `hta_http` | M1 (URL public; loopback cần corroboration) | ✅ | HLD-20261210R-P03, HLD2-20261210-A2, HLD2-20261210-A3, POC-M01-01, POC-M06-01 | BEN-M-URL01-01, BEN-M-URL02-01, BEN-M-URL03-01, HLD-20261210-B01, HLD-20261210-B02, HLD-20261210-B03, HLD2-20261210-B1, HLD2-20261210-B2, HLD2-20261210-B3 | M1×5, M2×2 | M1×1 |
| `hta_local_absolute` | — (không M1; M2 nếu có child đáng ngờ) | ✅ | HLD-20261210-P01, HLD2-20261210-A1, POC-M03-01, POC-M05-01, POC-R08-01, VAR-M-H1-NAME-01, VAR-M-H2-PATH-01, VAR-M-H3-PARENT-01, VAR-M-H4A-API-01 | BEN-M01-01, BEN-M02-01, BEN-M03-01, BEN-M04-01, BEN-M05-01, BEN-M06-01, BEN-M07-01, BEN-M08-01, BEN-M09-01, BEN-M10-01, BEN-M11-01, BEN-M12-01, HLD-20261210-B04 | M2×9, R5×1 | — |
| `hta_unc` | M1 (HTA qua UNC) | ✅ | POC-M09-01 | — | M1×1 | — |
| `javascript_inline` | M1 (inline script) | ✅ | POC-M01-01 | — | M1×1 | — |
| `obf_percent_encoding` | M3 (normalization %%HH) | ✅ | POC-M08-01, POC-M10-01 | — | M3×2 | — |
| `vbscript_inline` | M1 (inline script) | ✅ | POC-M02-01 | — | M1×1 | — |

## Trục kỹ thuật — rundll32.exe

| Cell | Kỳ vọng rule | Status | Ca abuse | Ca benign | Rule quan sát được (abuse) | FP benign |
|---|---|---|---|---|---|---|
| `advpack_inf` | R4 | ✅ | POC-R04-01, POC-R05-01 | — | R4×2 | — |
| `comserver_embedding` | — (benign Windows) | 🙂 | — | nextron_win10-client, nextron_win11-client, nextron_win11-client-2023, nextron_win2022-ad, nextron_win2022-azure, nextron_win2022-standalone | — | — |
| `control_panel` | R6 nếu target khác CPL; .cpl hợp lệ → không | ✅ | POC-R12-01 | HLD-20261210-B05, HLD2-20261210-B4 | R6×1 | — |
| `executable_proxy` | R3 | ✅ | POC-R09-01, POC-R16-01 | — | R3×2 | — |
| `module_uncommon_ext` | R1 (module không giới hạn đuôi, phải user path) | ✅ | POC-R10-COMMA-01, RUNDLL-BASE-03, VAR-R1-NAME-01, VAR-R3-PATH-01, VAR-R7-ORD-01, VAR-R8-PARENT-01 | nextron_win11-client-2023 | R1×7 | — |
| `module_user_path` | R1 | ✅ | HLD-20261210-V02, HLD2-20261210-A6, POC-R10-COMMA-01, POC-R11-01, RUNDLL-BASE-03, VAR-R1-NAME-01, VAR-R3-PATH-01, VAR-R7-ORD-01, VAR-R8-PARENT-01 | — | R1×10 | — |
| `obf_string_concat` | R1/M1 (inline script vẫn khớp) | ✅ | POC-R02-01, POC-R03-01 | — | R1×3 | — |
| `ordinal_call` | R1 chỉ khi module user_writable/UNC; system32 → không alert | ✅ | HLD-20261210-V02, HLD2-20261210-A6, POC-R11-01, VAR-R7-ORD-01 | HLD-20261210-B06, HLD2-20261210-B5, socbed_host1_bestpractice_it02, socbed_host1_bestpractice_it06, socbed_host1_bestpractice_it08, socbed_host1_bestpractice_it09, socbed_host1_bestpractice_it10, socbed_host2_bestpractice_it01, socbed_host2_bestpractice_it02, socbed_host2_bestpractice_it03, socbed_host2_bestpractice_it04, socbed_host2_bestpractice_it05, socbed_host2_bestpractice_it06, socbed_host2_bestpractice_it07, socbed_host2_bestpractice_it08, socbed_host2_bestpractice_it09, socbed_host2_bestpractice_it10 | R1×4 | — |
| `runhtmlapplication_inline` | R1 (inline script) / M3 nếu about+script | ✅ | POC-M07-01, POC-R01-01, POC-R02-01, POC-R03-01 | — | M3×1, R1×4 | — |
| `screensaver` | R7 nếu target .scr | ✅ | POC-R13-01 | — | R7×1 | — |
| `url_fileprotocolhandler` | R5 nếu target active ext; readme.txt → không alert | ✅ | HLD-20261210-P02, HLD2-20261210-A5, POC-R08-01, POC-R15-01 | HLD-20261210-B07, HLD2-20261210-B6 | M2×1, R5×3 | — |
| `url_openurl` | R5 nếu target active ext | ✅ | POC-R08-01 | — | M2×1, R5×1 | — |

## Trục parent process (của target mshta/rundll32)

| Parent | Binary | Label | Ca |
|---|---|---|---|
| `cmd.exe` | mshta | simulated_abuse | POC-M01-01, POC-M02-01, POC-M10-01, VAR-M-H3-PARENT-01 |
| `explorer.exe` | mshta | simulated_abuse | POC-M05-01 |
| `powershell/pwsh` | mshta | benign | BEN-M-URL01-01, BEN-M-URL02-01, BEN-M-URL03-01, BEN-M01-01, BEN-M02-01, BEN-M03-01 (+16) |
| `powershell/pwsh` | mshta | simulated_abuse | HLD-20261210-P01, HLD-20261210R-P03, HLD2-20261210-A1, HLD2-20261210-A2, HLD2-20261210-A3, POC-M03-01 (+3) |
| `rundll32.exe` | mshta | simulated_abuse | POC-R08-01 |
| `svchost.exe` | mshta | simulated_abuse | POC-M04-01 |
| `wmiprvse.exe (WMI)` | mshta | simulated_abuse | POC-M06-01, POC-M08-01, POC-M09-01 |
| `cmd.exe` | rundll32 | simulated_abuse | POC-R01-01, POC-R02-01, POC-R03-01, POC-R04-01, POC-R05-01, POC-R06-01 (+12) |
| `compattelrunner.exe` | rundll32 | benign | nextron_win11-client |
| `explorer.exe` | rundll32 | benign | nextron_win7-x86 |
| `ie4uinit.exe` | rundll32 | benign | socbed_host1_bestpractice_it01, socbed_host1_bestpractice_it02, socbed_host1_bestpractice_it03, socbed_host1_bestpractice_it04, socbed_host1_bestpractice_it05, socbed_host1_bestpractice_it06 (+14) |
| `msiexec.exe` | rundll32 | benign | nextron_win11-client-2023 |
| `powershell/pwsh` | rundll32 | benign | HLD-20261210-B05, HLD-20261210-B06, HLD-20261210-B07, HLD2-20261210-B4, HLD2-20261210-B5, HLD2-20261210-B6 |
| `powershell/pwsh` | rundll32 | simulated_abuse | HLD-20261210-P02, HLD-20261210-V02, HLD2-20261210-A5, HLD2-20261210-A6, POC-R10-COMMA-01, VAR-R8-PARENT-01 |
| `rundll32.exe` | rundll32 | simulated_abuse | RUNDLL-BASE-03 |
| `svchost.exe` | rundll32 | benign | nextron_win10-client, nextron_win11-client, nextron_win11-client-2023, nextron_win2022-ad, nextron_win2022-azure, nextron_win2022-standalone (+20) |
| `wmiprvse.exe (WMI)` | rundll32 | simulated_abuse | POC-M07-01 |

**Parent còn thiếu (không có ca abuse):** `office`, `outlook.exe`, `scheduled-task host`

## Ô trống tổng hợp (không có ca nào trong corpus)

- `mshta` / `hta_relative` → kỳ vọng: M4 (nhánh relative)
- `mshta` / `non_hta_ext_user_path` → kỳ vọng: M4 (file khác .hta ở user/UNC)
- `mshta` / `obf_base64` → kỳ vọng: tùy nội dung
- `mshta` / `obf_envvar` → kỳ vọng: tùy nội dung (parser chưa expand biến môi trường)
- `mshta` / `obf_string_concat` → kỳ vọng: R1/M1 (inline script vẫn khớp)
- `mshta` / `parent_scheduled_task` → kỳ vọng: — (ngữ cảnh; parent từ Task Scheduler)
- `rundll32` / `comsvcs_minidump` → kỳ vọng: KHÔNG CÓ RULE → khoảng trống đã biết
- `rundll32` / `module_unc` → kỳ vọng: R1
- `rundll32` / `obf_envvar` → kỳ vọng: tùy nội dung (parser chưa expand biến môi trường)
