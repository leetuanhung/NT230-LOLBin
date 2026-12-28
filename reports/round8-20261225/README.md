# Vòng 8 (Gói 8B): chấm bản r8 trên 5 nguồn công khai mới

Detector, quy trình, công cụ và danh sách file được khóa trước khi tải; bốn lần sửa bộ đọc để đọc đúng định dạng thật đều thực hiện **trước khi gán nhãn** và được ghi lại bên dưới; nhãn được khóa trước khi chấm. Chấm một lần duy nhất, không sửa rule, bộ đọc hay nhãn sau đó. [Quy trình](protocol.md) · [Nguồn](selection.json) · [Nhãn](labels.json) · [Hash trước tải](freeze-before-download.txt) · [Hash trước chấm](freeze.txt) · [Số liệu](evaluation.json)

## Kết quả

**Bản `r8` bắt được toàn bộ `4/4` mẫu lệnh `abuse` (`7/7` tiến trình) trên cả hai nhóm (`2/2` ở Sysmon/EDR, `2/2` ở CAPEv2), nhưng báo nhầm `2/9` mẫu lệnh `benign` (`4/26` tiến trình) trong nhóm Sysmon/EDR (`R6` trên `rstrui.exe` ở Cerberus và `R1` trên MSI ScreenConnect ở DeceptionPro). Nhóm CAPEv2 không báo nhầm (`0/5` mẫu lệnh, `0/86` tiến trình). Số lượng mẫu còn nhỏ nên không hạng mục nào đủ điều kiện thống kê để ghi "đạt", và `mshta` lành tính vẫn "chưa đo được".**

| Nhóm / Nguồn | Nhãn | Mẫu lệnh (`r8`) | Wilson 95% | Tiến trình (`r8`) | Wilson 95% | Host / mẫu (`r8`) | So với `r3` | Nhận định |
|---|---|---:|---|---:|---|---:|---|---|
| **Sysmon/EDR** (tổng) | `abuse` (số chính) | **2/2** | 34,2–100,0% | **2/2** | 34,2–100,0% | 2/2 | 2/2 (`2/2`) | Mục tiêu ≥ 85%, **chưa đủ dữ liệu** |
| **Sysmon/EDR** (tổng) | `benign` (số chính) | **2/9** | 6,3–54,7% | **4/26** | 6,2–33,5% | 2/7 | 2/9 (`4/26`) | Mục tiêu ≤ 10%, **chưa đạt / chưa đủ dữ liệu** |
| **Sysmon/EDR** (tổng) | `unclear` (tham khảo) | 0/1 | 0,0–79,4% | 0/60 | 0,0–6,0% | 0/1 | 0/1 (`0/60`) | Không tính vào mẫu số Recall/FP |
| **CAPEv2** (tổng, cận dưới) | `abuse` (số chính) | **2/2** | 34,2–100,0% | **5/5** | 56,6–100,0% | 2/2 | 2/2 (`5/5`) | Mục tiêu ≥ 85%, **chưa đủ dữ liệu** |
| **CAPEv2** (tổng) | `benign` (số chính) | **0/5** | 0,0–43,5% | **0/86** | 0,0–4,3% | 0/48 | 0/5 (`0/86`) | Mục tiêu ≤ 10%, **chưa đủ dữ liệu** |
| `R8-CERBERUS` | `abuse` | 2/2 | 34,2–100,0% | 2/2 | 34,2–100,0% | 2/2 | 2/2 (`2/2`) | `M10` (1), `R1` (1) |
| `R8-CERBERUS` | `benign` | 1/1 | 20,7–100,0% | 2/2 | 34,2–100,0% | 1/1 | 1/1 (`2/2`) | **`R6` báo nhầm `rstrui.exe`** |
| `R8-PROVCON` | `benign` | 0/2 | 0,0–65,8% | 0/9 | 0,0–29,9% | 0/2 | 0/2 (`0/9`) | Không có cảnh báo hay mức `low` |
| `R8-DECEPTIONPRO` | `benign` | 1/7 | 2,6–51,3% | 2/15 | 3,7–37,9% | 1/4 | 1/7 (`2/15`) | **`R1` báo nhầm MSI ScreenConnect** |
| `R8-DECEPTIONPRO` | `unclear` | 0/1 | 0,0–79,4% | 0/60 | 0,0–6,0% | 0/1 | 0/1 (`0/60`) | `wallpaper.exe` → `cmd.exe` → `rundll32` |
| `R8-THCRULL-MAL` | `abuse` | 2/2 | 34,2–100,0% | 5/5 | 56,6–100,0% | 2/2 | 2/2 (`5/5`) | `R14` (3), `R1` (2) |
| `R8-THCRULL-MAL` | `benign` | 0/3 | 0,0–56,2% | 0/83 | 0,0–4,4% | 0/45 | 0/3 (`0/83`) | Không có cảnh báo hay mức `low` |
| `R8-THCRULL-BEN` | `benign` | 0/3 | 0,0–56,2% | 0/3 | 0,0–56,2% | 0/3 | 0/3 (`0/3`) | Gồm `url.dll,FileProtocolHandler` (MicroSIP) |

*(Khoảng Wilson 95% lấy trực tiếp từ `evaluation.json`, chỉ mang tính gần đúng vì các mẫu lệnh không hoàn toàn độc lập.)*

## Trả lời bốn câu hỏi của quy trình

1. **Recall của `r8` trên mã độc thật và chiến dịch tấn công mới:**
   - **Sysmon/EDR:** `2/2` mẫu lệnh (Wilson 95%: `34,2–100,0%`), `2/2` tiến trình — gồm 1 `mshta` (`M10`, `R8-CERBERUS`) và 1 `rundll32` (`R1`, `R8-CERBERUS`, **mẫu lệnh chưa gặp ở vòng 1–7**). `R8-PROVCON` và `R8-DECEPTIONPRO` không có tiến trình `abuse` được xác nhận.
   - **CAPEv2 (cận dưới):** `2/2` mẫu lệnh (Wilson 95%: `34,2–100,0%`), `5/5` tiến trình (`56,6–100,0%`) trong `R8-THCRULL-MAL` — gồm `3/3` tiến trình `rundll32` không tham số (`R14`) và `2/2` tiến trình nạp DLL từ `AppData` (`R1`). Cả 2 mẫu này đều đã từng gặp dạng mẫu lệnh ở vòng 1–7.
   - Toàn bộ `7/7` tiến trình `abuse` đều chỉ khớp duy nhất **một** rule (`only_rule`: `M10` ×1, `R1` ×3, `R14` ×3); không có tiến trình `abuse` nào bị bỏ sót hoặc chỉ ở mức `low`. Vì cỡ mẫu `n = 2` mỗi nhóm (cần ≥ 22 mẫu đều được bắt), mục tiêu ≥ 85% vẫn là **chưa đủ dữ liệu**.

2. **Tỷ lệ báo nhầm của `r8` trên ứng dụng và nền lành tính mới:**
   - **Sysmon/EDR:** **`2/9` mẫu lệnh (22,2%, Wilson 95%: `6,3–54,7%`)**, `4/26` tiến trình (`6,2–33,5%`), `2/7` host (`8,2–64,1%`). Cả **2/2** mẫu lệnh chưa gặp ở vòng 1–7 đều bị báo nhầm:
     - **`R8-CERBERUS` — `R6` (2/2 tiến trình, `WKSTN-1.COFFEE.LOCAL`):** `rstrui.exe` (System Restore của Windows) gọi `rundll32.exe C:\Windows\syswow64\shell32.dll,Control_RunDLL {9FBAA883-1709-4DE3-8C1B-48683F740A5F}.clsid`.
     - **`R8-DECEPTIONPRO` — `R1` (2/2 tiến trình, `019c5232-0fbb-7a53-9a7d-72a9f7a61f01`):** `msiexec.exe /V` → `MsiExec.exe -Embedding` gọi `rundll32.exe "C:\Users\TODD~1.SHE\AppData\Local\Temp\MSI*.tmp",zzzzInvokeManagedCustomActionOutOfProc SfxCA_... ScreenConnect.InstallerActions!ScreenConnect.ClientInstallerActions.FixupServiceArguments`. Đáng chú ý là 6 tiến trình cùng kiểu custom action nằm trong `C:\Windows\Installer\MSI*.tmp` (ScreenConnect ×2, WixSharp ×4) **không** bị báo nhầm.
   - **CAPEv2:** **`0/5` mẫu lệnh (`0,0–43,5%`)**, `0/86` tiến trình (`0,0–4,3%`), `0/48` mẫu (`0,0–7,4%`). Không có mẫu lệnh nào chưa gặp ở vòng 1–7. Đáng ghi nhận: trong `R8-THCRULL-BEN`, `MicroSIPPortable` gọi `"C:\Windows\System32\rundll32.exe" url.dll,FileProtocolHandler https://www.microsip.org/check-version?ver=3.22.7` và **không bị báo nhầm**.
   - Ngoài phạm vi FP, mẫu `unclear` ở `R8-DECEPTIONPRO` (`60` tiến trình `RUNDLL32.EXE  USER32.DLL UpdatePerUserSystemParameters , 1 , True` qua `wallpaper.exe` → `cmd.exe`) có `0` cảnh báo và `0` tín hiệu `low`.

3. **`mshta` lành tính và các rule ít bằng chứng (`M6–M10`, `R2`, `R7`, `R9`, `R10`, `R12`, `R13`, `R17`):**
   - **`mshta` lành tính:** **chưa đo được** (`0` tiến trình `mshta` lành tính trong cả 5 nguồn; chỉ có `1` `mshta` `abuse` ở `R8-CERBERUS`).
   - **Rule ít bằng chứng:** chỉ **`M10`** có thêm 1 ca mới (`R8-CERBERUS`: `VirusShare_eb5d62f37c2a7cdd355b483d06ff7278.exe` → `mshta.exe C:\Users\awells\AppData\Local\Temp\readme.hta`). Các rule còn lại (`M6`, `M7`, `M8`, `M9`, `R2`, `R7`, `R9`, `R10`, `R12`, `R13`, `R17`) đều có **`0` lượt khớp** trong Vòng 8.

4. **Khác biệt giữa `r8` và `r3`:**
   - **Không có khác biệt nào trên dữ liệu Vòng 8.** Cả `r8` và `r3` phát ra cùng đúng 11 tiến trình cảnh báo (`7` `abuse`, `4` `benign`), cùng tập rule (`M10`, `R1`, `R6`, `R14`) và cùng `0` tín hiệu mức `low`.

## Chi tiết theo từng mẫu lệnh (21 mục, 179 tiến trình target)

| Nguồn | Nhãn | Đã gặp? | Bị báo (`r8`) | Rule (`r8` = `r3`) | Mẫu lệnh (`pattern`) |
|---|---|---|---:|---|---|
| `R8-CERBERUS` | `abuse` | Có | 1/1 | `M10` | `mshta <users>\<f>.hta` |
| `R8-CERBERUS` | `abuse` | **Chưa** | 1/1 | `R1` | `rundll32 <users>\<f>.<ext>,<name> <args>` |
| `R8-CERBERUS` | `benign` | **Chưa** | **2/2** | **`R6`** | `rundll32 shell32.dll,control_rundll <guid>.clsid` |
| `R8-PROVCON` | `benign` | Có | 0/3 | – | `rundll32 /d acproxy.dll,performautochkoperations` |
| `R8-PROVCON` | `benign` | Có | 0/6 | – | `rundll32 appxdeploymentextensions.onecore.dll,shellrefresh` |
| `R8-DECEPTIONPRO` | `benign` | Có | 0/1 | – | `rundll32 /d acproxy.dll,performautochkoperations` |
| `R8-DECEPTIONPRO` | `benign` | **Chưa** | **2/2** | **`R1`** | `rundll32 <users>\<f>.tmp,<name> <args>` |
| `R8-DECEPTIONPRO` | `benign` | Có | 0/6 | – | `rundll32 <windows>\<f>.tmp,<name> <args>` |
| `R8-DECEPTIONPRO` | `benign` | Có | 0/1 | – | `rundll32 dfdts.dll,dfdgetdefaultpolicyandsmart` |
| `R8-DECEPTIONPRO` | `benign` | Có | 0/2 | – | `rundll32 startupscan.dll,susruntask` |
| `R8-DECEPTIONPRO` | `benign` | Có | 0/2 | – | `rundll32 sysmain.dll,pfsvwsswapassessmenttask` |
| `R8-DECEPTIONPRO` | `benign` | Có | 0/1 | – | `rundll32 windows.storage.applicationdata.dll,cleanuptemporarystate` |
| `R8-DECEPTIONPRO` | `unclear` | **Chưa** | 0/60 | – | `rundll32 user32.dll updateperusersystemparameters , 0 , true` |
| `R8-THCRULL-MAL` | `abuse` | Có | 3/3 | `R14` | `rundll32` |
| `R8-THCRULL-MAL` | `abuse` | Có | 2/2 | `R1` | `rundll32 <users>\<f>.dll,<name>` |
| `R8-THCRULL-MAL` | `benign` | Có | 0/1 | – | `rundll32 dfdts.dll,dfdgetdefaultpolicyandsmart` |
| `R8-THCRULL-MAL` | `benign` | Có | 0/45 | – | `rundll32 startupscan.dll,susruntask` |
| `R8-THCRULL-MAL` | `benign` | Có | 0/37 | – | `rundll32 windows.staterepositoryclient.dll,staterepositorydomaintenancetasks` |
| `R8-THCRULL-BEN` | `benign` | Có | 0/1 | – | `rundll32 shell32.dll,shcreatelocalserverrundll <guid> -embedding` |
| `R8-THCRULL-BEN` | `benign` | Có | 0/1 | – | `rundll32 startupscan.dll,susruntask` |
| `R8-THCRULL-BEN` | `benign` | Có | 0/1 | – | `rundll32 url.dll,fileprotocolhandler <url>` |

## Dữ liệu đã trích xuất

Toàn bộ file tải cục bộ và file stream đã khớp dung lượng và mã băm ghim trong [selection.json](selection.json). **Không tải** `malware_samples/` hay `benign_samples/`.

| Nguồn | Khối lượng | Bản ghi / tiến trình đã quét | `damaged` | `kept` | Target (`EID 1`) | Ghi chú |
|---|---|---|---:|---|---|---|
| `R8-CERBERUS` | 1 zip (11,66 MB), 3 `.evtx` | 81.568 bản ghi (`3` máy) | 0 | `1: 4` | `rundll32: 3`, `mshta: 1` | Đọc bằng fallback `pyevtx-rs`; `hours_sum=0` do định dạng timestamp |
| `R8-PROVCON` | 11 zip (69,36 MB) + 6 CSV | 21.219 bản ghi (`2` máy) | 0 | `1: 9` | `rundll32: 9` | 0 đề cập `rundll`/`mshta` trong cả 6 `annotation-attack.csv` |
| `R8-DECEPTIONPRO` | 16 file (301,07 MB) | 31.083 tiến trình (`15` host) | 0 | `1: 77`, `3: 3` | `rundll32: 75` | 2 tiến trình con `winsat.exe` + 3 kết nối TCP/443 (PID `2208`) |
| `R8-THCRULL-MAL` | 1.082 báo cáo (16,86 GB stream) | 131 nhắc tới, 47 có target, 2.218 tiến trình | 0 | `1: 88` | `rundll32: 88` | `started_by_sandbox: 0` |
| `R8-THCRULL-BEN` | 762 báo cáo (9,07 GB stream) | 27 nhắc tới, 3 có target, 184 tiến trình | 0 | `1: 3` | `rundll32: 3` | `started_by_sandbox: 0` |

Tất cả 5 nguồn đều đạt `empty_cmd=0`, `empty_ts=0`, `duplicates=0`, `stream_matches_offline: true` và `alerts_without_process_event: {}`.

## Bốn lần sửa bộ đọc trước khi gán nhãn

Theo mục 4 của [protocol.md](protocol.md), chỉ sửa [round8.py](../../tools/round8.py) khi không đọc được định dạng thật của file và hoàn toàn **trước khi gán nhãn** (chưa chạy detector). [freeze-before-download.txt](freeze-before-download.txt) được giữ nguyên; [freeze.txt](freeze.txt) chỉ đổi mã băm `tools/round8.py` (`8f61383e8b880abb3b47e7970de6ab779efe7e01839683c96e7cc90a25ccab1e` → `a42eb4d4397dd1a394d63864b137b1873dbbbac22ab8909c02897c853057f3af`) và thêm [labels.json](labels.json) (`71cc841694ca552b35fd237b0b7d470a5f1cdface79c97b50cb12db572a59bcb`).

1. **DeceptionPro `*_timeline`:** các file này là dict PID trần không có wrapper `process_list` (và `019d0087-..._timeline.gz` có 0 lớp gzip trong khi `.gz.gz` có 1 lớp) → bổ sung hỗ trợ dict PID trần trong `parse_deceptionpro_bytes()`.
2. **Cerberus `NLME-*.evtx`:** `python-evtx` báo lỗi template (`NullTypeNode` thiếu `find_end_of_stream` và `OverrunBufferException`) trên toàn bộ 3 file → thêm fallback `_read_evtx_via_pyevtx_rs()` qua `uv run --quiet --with evtx` trong `_read_evtx_file()`.
3. **Thcrull CAPEv2:** `CommandLine` nằm trong `environ.CommandLine` thay vì trường cấp cao `command_line`, và `first_seen` dùng dấu phẩy mili-giây (`2026-06-13 18:54:18,423`) → thêm `_cape_command_line()` cho cả `behavior.processes` và `behavior.processtree`, chuẩn hóa `,` → `.` trong `UtcTime`, rồi lọc cache giữ các báo cáo `had_mention: false` và stream lại đúng 158 báo cáo (`27` BEN + `131` MAL).
4. **DeceptionPro `NETWORK_ACTIVITY`:** `SOURCE`/`DESTINATION` là dict (`IP_ADDRESS`, `PORT`), `IS_OUTGOING` là số nguyên `1`/`0`, và `TIMESTAMP` là tick số → cập nhật `_split_endpoint()` và `_deceptionpro_walk()` để map đúng IP/cổng, `Initiated: "true"/"false"`, và fallback `UtcTime` về `time` của tiến trình cha.

## Giới hạn

- **Cỡ mẫu `abuse` và `benign` còn nhỏ:** mỗi nhóm chỉ có `2` mẫu lệnh `abuse` nên cận dưới Wilson 95% rất thấp (`34,2%`).
- **Tỷ lệ báo nhầm đáng chú ý ở Sysmon/EDR (`2/9` = 22,2%):** cả hai mẫu chưa gặp trước đó đều dính FP thật (`R6` với `rstrui.exe` và `R1` với ScreenConnect MSI trong `AppData\Local\Temp`). Theo quy trình, không sửa rule hay nhãn sau khi chấm.
- **Nhóm CAPEv2 thiếu EID `3`, `7`, `11` và `OriginalFileName`**, nên Recall là cận dưới và không kiểm được `M7`, `M8`, `R2`, `R12`, `R13`.
- **Không có `mshta` lành tính** trên cả 5 nguồn; không có `rundll32`/`mshta` liên quan tấn công trong `R8-PROVCON`.
- **Mục `unclear` (60 tiến trình `wallpaper.exe` ở `R8-DECEPTIONPRO`):** tổ tiên là `srvmtr.exe` chạy `wallpaper.ps1`/`apps.ps1`/`keepass.ps1` qua `psexec` với mật khẩu plaintext và PID `2208` có 3 kết nối TCP/443 ra ngoài (`34.36.14.59`, `151.101.195.19`); do thiếu metadata xác nhận nguồn gốc nên giữ `unclear` (không tính vào mẫu số Recall/FP).
- Người gán nhãn biết rule. Dữ liệu `R8-PROVCON` không ghi giấy phép rõ ràng nên chỉ giữ cục bộ.

## Mốc giờ (UTC, 25/12/2026)

- `selection.json`: `07:19:35`
- `protocol.md`: `07:20:47`
- Khóa trước tải (`freeze-before-download.txt`): `07:20:57`
- Hoàn tất trích xuất lại & `groups.json`: `08:39:57`
- Ghi `labels.json`: `08:56:53`
- Khóa trước chấm (`freeze.txt`): `08:56:58`
- Chấm một lần xong (`evaluation.json`): `08:57:03`

## Chạy lại

Cần detector đúng [bản r8](../../evaluation/detector-27-rules-r8/README.md) và dữ liệu trong `raw/datasets/round8-20261225/`. Log thô và `scored.jsonl` chỉ giữ cục bộ; `score` không ghi đè `scored.jsonl` hay `evaluation.json` đã có.

```bash
python3 -I tools/round8.py fetch raw/datasets/round8-20261225
python3 -I tools/round8.py extract raw/datasets/round8-20261225
python3 -I tools/round8.py groups raw/datasets/round8-20261225
python3 -I tools/round8.py score raw/datasets/round8-20261225 --output reports/round8-20261225/evaluation.json
```
