# Vòng 7: chấm bản r8 trên log Windows của SL300

Detector, quy trình, công cụ và danh sách 228 file được khóa trước khi tải; nhãn được khóa trước khi chấm. Chấm một lần, không sửa rule, bộ đọc hay nhãn sau đó. [Quy trình](protocol.md) · [Nguồn](selection.json) · [Nhãn](labels.json) · [Hash](freeze.txt) · [Số liệu](evaluation.json)

## Kết quả

**Trên 728 máy-ngày bình thường của bốn biến thể SL300, bản r8 không báo nhầm lần nào (`0/8` mẫu lệnh, `0/357` tiến trình, `0,0` tiến trình/máy-ngày), nhưng số mẫu lệnh còn quá ít để ghi "đạt". Ngày tấn công không có ca lạm dụng `mshta` hay `rundll32` nào, và toàn bộ bộ dữ liệu không có `mshta`, nên Recall và báo nhầm của `mshta` đều "chưa đo được".**

| Hạng mục | Kết quả (`r8`) | Wilson 95% | So với `r3` | Nhận định |
|---|---:|---|---|---|
| Ngày bình thường: mẫu lệnh bị báo nhầm (số chính) | **0/8** | 0–32,4% | 0/8 | Mục tiêu ≤ 10%, **chưa đủ dữ liệu** |
| Ngày bình thường: tiến trình bị báo nhầm | **0/357** | 0–1,1% | 0/357 | 0 máy có báo nhầm |
| Ngày bình thường: tiến trình bị báo / máy-ngày | **0,0** | – | 0,0 | Trên 728 máy-ngày (4 biến thể × 26 máy) |
| Ngày bình thường: mẫu lệnh chưa gặp ở vòng trước | **0/1** | 0–79,4% | 0/1 | 0/8 tiến trình (`AiodLite.dll`) |
| Ngày tấn công: mẫu lệnh lạm dụng được bắt (số chính) | **chưa đo được** | – | chưa đo được | 0 tiến trình `abuse` trong cả 8 biến thể |
| Ngày tấn công: tiến trình lành tính bị báo nhầm | **0/4** mẫu lệnh (`0/144` tiến trình) | 0–49,0% (0–2,6%) | 0/4 (`0/144`) | Không có cảnh báo hay mức `low` |
| `mshta` lành tính | **chưa đo được** | – | chưa đo được | 0 tiến trình `mshta` trên cả 220 máy |

## Trả lời bốn câu hỏi của quy trình

1. **Báo nhầm trên những ngày bình thường:** `0/8` mẫu lệnh (Wilson 95%: `0–32,4%`), `0/357` tiến trình và `0,0` tiến trình bị báo trên mỗi máy-ngày (728 máy-ngày). Vì cận trên Wilson 95% là 32,4% (> 10%), chưa đủ bằng chứng thống kê để ghi "đạt" (cần ≥ 35 mẫu lành không bị báo).
2. **Phát hiện mẫu lệnh lạm dụng trong ngày tấn công:** **chưa đo được.** Toàn bộ 144 tiến trình `rundll32` xuất hiện trong ngày tấn công của cả tám biến thể đều là bốn tác vụ định kỳ/DCOM chuẩn của Windows; 2.015 hành động trong tám `attack_log` không có hành động nào gọi `rundll32`, `mshta` hay kỹ thuật `T1218`.
3. **`mshta` lành tính:** **chưa đo được.** Không có tiến trình `mshta.exe` nào trên cả 220 máy Windows (ngày bình thường lẫn ngày tấn công).
4. **Khác biệt giữa `r8` và `r3`:** **không có khác biệt nào trên dữ liệu Vòng 7** (`0/501` tiến trình có cảnh báo ở cả hai bản; `0` tín hiệu mức `low`). Dữ liệu không chứa `shell32.dll,#44`, `PROGRA~1`/`PROGRA~2`, `aepdu.dll`/`srrstr.dll`, `-sta` hay `-localserver`. Riêng công tắc `/d` xuất hiện 53 lần ở `rundll32.exe /d acproxy.dll,PerformAutochkOperations` trong ngày tấn công, nhưng do tiến trình cha là `svchost.exe` (không thuộc nhóm parent của R15) nên cả `r3` lẫn `r8` đều không báo nhầm.

## Dữ liệu và nhãn

- Đã tải đủ **228/228 file** (`1.602.601.498` byte gzip; `0` lỗi CRC-32), gồm 104 log ngày bình thường, 116 log ngày tấn công và 8 file `attack_log`.
- `extract` đọc sạch cả 220 máy Windows: `0` máy thiếu Sysmon, `0` dòng hỏng (`damaged=0`), `0` bản ghi trùng lặp. Tổng số Event ID 1 toàn bộ hệ thống trên 4 biến thể ngày thường là `513.977` và trên 8 nhóm ngày tấn công là `97.845`.
- **Chỉ giữ được 501 sự kiện Event ID 1 của `rundll32.exe`** (`357` ngày thường, `144` ngày tấn công); không có Event ID 3, 7, 11 hay 22 nào thuộc `mshta`/`rundll32` (toàn bộ 220 máy đều có `0` Event ID 7, đúng với cấu hình Sysmon SwiftOnSecurity đã dự đoán).
- **10 mẫu lệnh (tất cả đều `benign`):**
  - *Ngày thường (8 mẫu, 357 tiến trình):* `Startupscan.dll,SusRunTask` (127), `AppXDeploymentExtensions.OneCore.dll,ShellRefresh` (101; gồm 4 ca ghi `ParentImage="-"` vẫn cùng ảnh, lệnh và thư mục `System32`), `shell32.dll,SHCreateLocalServerRunDll <guid> -Embedding` (66), `dfdts.dll,DfdGetDefaultPolicyAndSMART` (23), `System32\migration\WininetPlugin.dll,MigrateCacheForUser /m /0` (16), `Adobe\Acrobat Reader DC\Esl\AiodLite.dll,CreateReaderUserSettings` (8 — **mẫu duy nhất chưa gặp ở các vòng trước**, `rundll32 <program files>\aiodlite.dll,createreaderusersettings`), `iesetup.dll,IEHardenAdmin` (8), `iesetup.dll,IEHardenUser` (8).
  - *Ngày tấn công (4 mẫu, 144 tiến trình):* `SHCreateLocalServerRunDll` (58), `/d acproxy.dll,PerformAutochkOperations` (53), `Windows.Storage.ApplicationData.dll,CleanupTemporaryState` (22), `Startupscan.dll,SusRunTask` (11).
- **Nhãn thô của tác giả:** 18 tiến trình trong ngày tấn công (`15` lần `CleanupTemporaryState`, `3` lần `Startupscan.dll`) có trường `malicious=1` gắn với `Responder` (`T1557.001`), `Meterpreter autoroute` (`T1090`) hoặc `John The Ripper` (`T1110.002`), nhưng đều do `svchost.exe -k netsvcs -p -s Schedule` khởi chạy và không liên quan đến hành động tấn công nào trong `attack_log`, nên được gán `benign` theo mục 9–10 của quy trình.

## Giới hạn

- **Chỉ thử được 14/27 rule** (`R1, R3–R11, R14–R17` trên Event ID 1 của `rundll32`): không có `mshta` (`M1–M10`), không có Event ID 7 (`M7, R12`) và không có Event ID 3/11 cho `rundll32` (`R2, R13`).
- **Độ đa dạng mẫu lệnh thấp:** 7/8 mẫu ngày thường và 4/4 mẫu ngày tấn công đã từng gặp ở các vòng trước; chỉ có 1 mẫu lệnh mới (`AiodLite.dll`). Bốn biến thể dùng cùng ảnh máy và người dùng giả lập nên không phải 104 máy độc lập.
- **Không đo được Recall hay khác biệt `r4–r8`:** tấn công trong SL300 không dùng `mshta` hay `rundll32`.
- Máy trạm chạy Windows 10 1709 (đã cũ), người gán nhãn biết rule.

## Quy trình thực tế

Không có thay đổi nào sau khi khóa trước tải: [freeze.txt](freeze.txt) chỉ thêm đúng dòng `reports/round7-20261224/labels.json` so với [freeze-before-download.txt](freeze-before-download.txt). Cả 228 file khớp CRC-32 và dung lượng trong `selection.json`. Chế độ luồng trùng chế độ offline (`stream_matches_offline: true`) trên cả 12/12 nguồn và không có `alerts_without_process_event`.

Mốc giờ (UTC, 25/12/2026): khóa trước tải `05:15:12`, tải xong `06:31:38`, trích lọc `06:31:58`, gom nhóm `06:32:09`, khóa nhãn `07:06:51`, chấm xong `07:07:00`.

## Chạy lại

Cần detector đúng [bản r8](../../evaluation/detector-27-rules-r8/README.md) và dữ liệu đã tải vào `raw/datasets/round7-20261224/`. Log và `scored.jsonl` chỉ giữ cục bộ; `score` không ghi đè `scored.jsonl` đã có.

```bash
python3 -I tools/round7.py fetch raw/datasets/round7-20261224
python3 -I tools/round7.py extract raw/datasets/round7-20261224
python3 -I tools/round7.py groups raw/datasets/round7-20261224
python3 -I tools/round7.py score raw/datasets/round7-20261224
```
