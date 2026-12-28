# Tìm log công khai để kiểm R17

Ngày 24/12/2026. Chỉ dùng công cụ tìm kiếm, danh sách file và tài liệu mô tả, **chưa tải log nào**. Detector là [bản r7](../../evaluation/detector-27-rules-r7/README.md); không rule nào được sửa trong lúc tìm.

> **Cập nhật cùng ngày:** năm file dưới đây đã được tải và chấm ở [vòng 6](../round6-20261224/README.md). Log của SalmaFayad **có** `-sta {CLSID}`, và log lành tính chỉ thử được 14/27 rule, khác với hai điều ghi bên dưới. Phần còn lại giữ nguyên như lúc viết.

## Kết luận

- **Có log thật cho cả hai công tắc.** Lệnh tấn công nằm trong log chạy Atomic Red Team T1546.015. Lệnh lành tính nằm trong phần log ngày thường của bộ atomic-evtx.
- **Không tìm thấy log nào có `-sta {CLSID}`**, dạng mà LOLBAS ghi. Log thật chỉ có `-sta AtomicTest`, tức dạng ProgID. R17 nhận cả hai.
- **Mọi lần dùng `-localserver` lành tính tìm được đều gọi cùng một CLSID:** `22d8c27b-47a1-48d1-ad08-7da7abd79617`. SigmaHQ và Elastic cũng loại trừ đúng CLSID này.

## Nên lấy trước

Năm file, tổng 61,3 MB. Bốn file tấn công chỉ có 2,5 MB.

| File | Dung lượng | Giấy phép | Có gì | Đã xác nhận đến đâu |
|---|---:|---|---|---|
| [SalmaFayad](https://github.com/SalmaFayad/Malicious_Behavior_Detection_Using_Audit_Logs/tree/master/Dataset/malicious), `T1546.015.csv` | 0,23 MB | Không ghi | `-localserver {B5F8350B-…}`, và `calc.exe` do `rundll32 -sta AtomicTest` mở | Thấy các dòng Sysmon này trong kết quả tìm của GitHub |
| [EchoLake ART](https://github.com/daveherrald/echolake-datasets/tree/main/datasets/art/T1546.015-3), `T1546.015-3/data/sysmon.xml.gz` | 0,02 MB | CC0-1.0 | `-localserver {B5F8350B-…}` | Theo tài liệu mô tả của bộ |
| [atomic-evtx](https://github.com/arniki/atomic-evtx/tree/main/ttp_evtx/T1546.015-3), log Sysmon của `T1546.015-3` | 1,1 MB | Không ghi | Lần chạy test `-localserver` | Log PowerShell có lệnh. Chưa rõ Sysmon có ghi tiến trình `rundll32` |
| [atomic-evtx](https://github.com/arniki/atomic-evtx/tree/main/ttp_evtx/T1546.015-4), log Sysmon của `T1546.015-4` | 1,1 MB | Không ghi | Lần chạy test `-sta "AtomicTest"` | Chỉ biết test đã chạy xong |
| [atomic-evtx](https://github.com/arniki/atomic-evtx/tree/main/benign_activity_logs), `benign_activity_logs/sysmon_48113.evtx` | 58,8 MB | Không ghi | Log ngày thường, có `DllHost.exe` chạy `-localserver 22d8c27b-…` | Thấy một dòng trong bản CSV của log này. README không nói log được thu thế nào |

## Dữ liệu này trả lời được gì

- **Bốn file tấn công:** R17 có chạy đúng trên log thật không. Đây là Atomic Red Team, chính nguồn mà R17 dựa vào, nên **không tính vào Recall**.
- **Log lành tính:** đo báo nhầm của cả 27 rule trên dữ liệu mới, và xem `-localserver` xuất hiện thường xuyên đến đâu. Tìm `mshta` trong phần này không ra kết quả nào, nên vẫn chưa có `mshta` lành tính. Có vẻ log chỉ từ một máy, không đủ để kết luận về mục tiêu 10%.
- Phần lớn các bộ không ghi giấy phép. Nếu tải thì chỉ giữ cục bộ, không đưa vào repository.

## `-localserver 22d8c27b-…` là lệnh của Windows

| Nguồn | Ghi gì |
|---|---|
| SigmaHQ, [Rundll32 Spawned Via Explorer.EXE](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_parent_explorer.yml) | Loại trừ CLSID này khi tiến trình cha là `explorer.exe`, chú thích "Windows 10 volume control" |
| Elastic, [rule về tiến trình con của Office](https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/windows/initial_access_suspicious_microsoft_office_child_process.toml) và [rule về access token](https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/windows/privilege_escalation_access_token_manipulation_via_child_process.toml) | Đều loại trừ CLSID này; rule thứ hai nêu tiến trình cha là `dllhost.exe` |
| [Chuỗi trong DLL của Windows 11](https://github.com/WinDLLsExports/10_0_22622_601), bản 22622 | `Windows.UI.Immersive.dll` có cả `rundll32.exe`, `-localserver` và CLSID này |

**Hệ quả cho R17, mới là đề xuất:**

- **Không nên phân biệt theo tiến trình cha.** Lệnh lành tính có thể do `DllHost.exe` hoặc `explorer.exe` gọi.
- **Phân biệt theo CLSID có căn cứ hơn:** giữ `low` cho đúng CLSID này, báo `medium` cho CLSID khác.

## Để sau hoặc không dùng

- [KQLBench](https://github.com/KQLBench/Benchmark/tree/master/Ingest/logs), MIT: log Microsoft Defender có `rundll32.exe -sta AtomicTest` trong sự kiện nạp DLL. Không phải Sysmon, cần viết bộ đọc riêng; file tiến trình nặng 71,3 MB.
- Splunk `T1546.015/atomic_red_team` (EX3-S215, đã có sẵn): chỉ có lệnh trong script PowerShell, không ghi tiến trình `rundll32`. [HEARTH](https://github.com/THORCollective/HEARTH) có một file chứa cùng lệnh này.
- EchoLake `T1546.015-4`: tài liệu mô tả ghi rằng không có bước kích hoạt. Hai lần chạy lại `-3.02` và `-4.02` chỉ có 2 và 1 sự kiện Sysmon.
- Ba danh sách tiến trình do người dùng tự đăng có `-localserver 22d8c27b-…`. Không phải log sự kiện và có thông tin cá nhân, nên không dùng.

## Giới hạn của lần tìm

- GitHub chỉ cho tìm trong file dưới 384 KB, nên log lớn có thể bị bỏ sót.
- grep.app chặn truy cập tự động; Sourcegraph không trả kết quả kịp thời gian chờ.
- DeceptionPro và COMISET không tìm được bên trong nếu chưa tải.

## Đã nhìn thấy gì trước khi khóa quy trình

- Các đoạn trích GitHub trả về: những dòng của SalmaFayad nêu trong bảng, một dòng lành tính của atomic-evtx (`DllHost.exe` chạy `-localserver 22d8c27b-…`), và một phần sự kiện của KQLBench.
- Số file nhỏ trong phần lành tính của atomic-evtx có chữ `rundll32` (341) và `mshta` (0). Không xem nội dung các file đó.
