# Ghi chú tổng quan đồ án phát hiện lạm dụng LOLBins

Tiến độ hiện tại và bảng TP, FP, FN, TN theo kịch bản nằm trong [báo cáo đánh giá rule](12-ket-qua-danh-gia-rule.md). Mục pilot cuối tài liệu ghi lại kết quả của phiên bản thử nghiệm ngày 06/11/2026.

## 1. Mục tiêu và phạm vi

Đồ án xây dựng quy trình phát hiện hành vi lạm dụng hai chương trình hợp pháp có sẵn trong Windows:

- `mshta.exe` — MITRE ATT&CK T1218.005.
- `rundll32.exe` — MITRE ATT&CK T1218.011.

Nguồn quan sát chính là Sysmon Event ID 1 và Event ID 3. Đồ án triển khai rule baseline trước, sau đó dự kiến dùng cùng nhóm đặc trưng để huấn luyện mô hình supervised Logistic Regression.

`regsvr32.exe` thuộc T1218.010 và không nằm trong phạm vi hiện tại. Nó chỉ nên xuất hiện ở phần tham khảo hoặc hướng mở rộng.

## 2. LOLBin là gì?

LOLBin là chương trình hợp pháp của hệ điều hành hoặc do Microsoft phát hành, nhưng có chức năng có thể bị lợi dụng trong một chuỗi tấn công. Tên chương trình không tự chứng minh hành vi độc hại; cần xem đồng thời dòng lệnh, tệp mục tiêu, tiến trình cha–con và kết nối mạng.

Theo tiêu chí được luận văn Twente 2022 trích từ LOLBAS, một LOLBin/LOLLib/LOLScript cần thỏa mãn ba điều kiện:

1. Được Microsoft ký số, có sẵn trong hệ điều hành hoặc được tải từ Microsoft.
2. Có chức năng ngoài use case thông thường, hoặc có thể hỗ trợ vượt cơ chế application whitelisting.
3. Có giá trị thực tế đối với APT hoặc red team, chẳng hạn thực thi mã, tải nội dung, né tránh phòng thủ hoặc thu thập thông tin.

Điểm quan trọng là LOLBin vẫn có nhiều cách sử dụng hợp lệ. Vì vậy không thể kết luận chỉ từ việc thấy `mshta.exe` hoặc `rundll32.exe` xuất hiện trong log.

## 3. Hai chương trình được nghiên cứu

### 3.1. `mshta.exe`

`mshta.exe` dùng để chạy HTML Application, thường là tệp `.hta`. HTA có thể chứa HTML, JavaScript hoặc VBScript và có khả năng tương tác với Windows mạnh hơn một trang web thông thường.

Các tín hiệu đáng quan sát:

- URL hoặc đường dẫn UNC trong `CommandLine`.
- JavaScript/VBScript được truyền trực tiếp trên dòng lệnh.
- Tệp HTA nằm trong thư mục người dùng có quyền ghi.
- `mshta.exe` sinh ra `cmd.exe`, `powershell.exe`, `wscript.exe` hoặc tiến trình đáng chú ý khác.
- Kết nối mạng gắn với cùng `ProcessGuid`.

### 3.2. `rundll32.exe`

`rundll32.exe` dùng để gọi một exported function trong DLL. Cú pháp khái quát:

```text
rundll32.exe <đường-dẫn-DLL>,<tên-export> [tham-số]
```

Các tín hiệu đáng quan sát:

- DLL/CPL/OCX nằm trong thư mục người dùng có quyền ghi hoặc đường dẫn UNC.
- Gọi export bằng ordinal như `#1`, `#42` thay vì tên hàm.
- Dùng protocol handler hoặc inline script.
- Command line không có đối số nhưng tiến trình lại tạo kết nối mạng.
- Quan hệ với tiến trình cha và tệp mục tiêu không phù hợp ngữ cảnh quản trị bình thường.

## 4. LOLBin detection khác malware detection thế nào?

Malware truyền thống thường đưa thêm binary, script hoặc macro không mong muốn vào hệ thống. Các sản phẩm bảo mật có thể dựa vào hash, chữ ký, reputation hoặc mẫu mã độc.

Với LOLBins, binary thường là tệp Windows hợp pháp và được ký số. Phần đáng ngờ nằm ở cách nó được gọi và ngữ cảnh xung quanh. Vì vậy detector cần ưu tiên:

- `CommandLine` và arguments.
- Đường dẫn tệp HTA/DLL/CPL/OCX.
- Quan hệ tiến trình cha–con.
- Thời điểm và kết nối mạng.
- Chữ ký, tên tệp gốc và vị trí binary nếu có.

Không nên chặn toàn bộ `mshta.exe` hoặc `rundll32.exe` vì có thể làm hỏng workflow hợp lệ của Windows hoặc phần mềm doanh nghiệp.

## 5. Telemetry đầu vào

### 5.1. Sysmon Event ID 1 — Process Creation

| Trường | Vai trò |
|---|---|
| `EventID` | Phân biệt loại sự kiện; bằng `1` với process creation. |
| `UtcTime` | Thời điểm tiến trình được tạo. |
| `Computer` | Máy phát sinh sự kiện; dùng trong khóa nối. |
| `ProcessGuid` | Định danh tiến trình ổn định hơn PID. |
| `Image` | Đường dẫn đầy đủ của executable. |
| `OriginalFileName` | Tên gốc trong PE metadata, nếu Sysmon cung cấp. |
| `CommandLine` | Lệnh và toàn bộ arguments. |
| `IntegrityLevel` | Mức toàn vẹn của tiến trình. |
| `ParentProcessGuid` | GUID của tiến trình cha. |
| `ParentImage` | Đường dẫn executable của tiến trình cha. |
| `ParentCommandLine` | Dòng lệnh của tiến trình cha. |

### 5.2. Sysmon Event ID 3 — Network Connection

| Trường | Vai trò |
|---|---|
| `EventID` | Bằng `3` với network connection. |
| `UtcTime` | Thời điểm kết nối. |
| `Computer`, `ProcessGuid` | Khóa nối kết nối mạng về Event ID 1. |
| `Image` | Executable tạo kết nối. |
| `Initiated` | Cho biết tiến trình có chủ động khởi tạo kết nối hay không. |
| `Protocol` | `tcp` hoặc `udp`. |
| `SourceIp`, `SourcePort` | Địa chỉ và cổng nguồn. |
| `DestinationIp`, `DestinationPort` | Địa chỉ và cổng đích. |
| `DestinationHostname` | Hostname đích nếu có. |

Event ID 3 không mặc định được bật trong mọi cấu hình Sysmon. Không thấy EID 3 trong dữ liệu không đồng nghĩa tiến trình chắc chắn không có kết nối mạng.

## 6. Quy trình xử lý dữ liệu

```text
Scenario có nhãn
    → chạy trong Windows VM
    → Sysmon ghi EID 1/EID 3
    → xuất JSONL
    → detector đọc telemetry
    → evaluator đối chiếu journal
    → TP, TN, FP hoặc FN theo từng run
```

Ba lớp dữ liệu phải tách biệt:

1. Telemetry gốc: dữ liệu Sysmon, không chứa kết luận của detector.
2. Detector result: feature và alert được suy ra từ telemetry.
3. Experiment journal: nhãn và bằng chứng của lượt chạy.

Detector không được đọc `label`, `run_id`, tên marker hoặc trường biểu lộ đáp án để quyết định cảnh báo.

## 7. Rule baseline đã triển khai

| Rule | Đối tượng | Điều kiện chính |
|---|---|---|
| M1 | `mshta.exe` | Có URL, script inline `javascript:`/`vbscript:` hoặc HTA qua UNC. Đường dẫn HTA cục bộ `user_writable` là feature ngữ cảnh. |
| M2 | Child của `mshta.exe` | `mshta` sinh child thuộc nhóm theo dõi hoặc child nằm trong user profile. |
| M3–M5 | Chủ yếu `mshta.exe` | HTML inline qua `about:`, tệp đích bất thường hoặc kích hoạt COM. M3 có nhánh Rundll32/MSHTML. |
| R1 | `rundll32.exe` | Inline script hoặc module ở `user_writable`/UNC. Ordinal được lưu làm feature và bằng chứng khi R1 đã khớp. |
| R2 | `rundll32.exe` + EID 3 | Không có arguments và tạo kết nối đến IP công cộng trong 60 giây. |
| R3–R7 | `rundll32.exe` | Các nhóm API mở chương trình, cài INF, mở tệp qua handler, Control Panel và screensaver. |

Bản thực thi nằm trong `detector/detect.py` và `detector/mshta_rules.py`. Các file Sigma là tài liệu tham khảo. R2 được đặc tả riêng vì cần tương quan hai sự kiện. [Bảng 12 rule](../detector/README.md#mười-hai-rule-trong-python)

## 8. Dataset và gán nhãn

### 8.1. Đơn vị dữ liệu

- `scenario_id`: một kiểu hành vi.
- `variant_id`: biến thể có chủ đích của scenario.
- `run_id`: một lần chạy cụ thể.
- Process event/subtree: telemetry sinh ra trong run.

Một kịch bản mô phỏng được đánh giá qua một capture đại diện. Một lượt nhiều event hoặc alert vẫn chỉ đóng góp một kết quả. Với Rundll32 benign, mỗi file Nextron hoặc SOCBED được tính là một lượt đối chứng. [Cách đếm](12-ket-qua-danh-gia-rule.md#bộ-dữ-liệu-và-cách-đếm)

### 8.2. Nhãn

- `benign`: hoạt động bình thường được thiết kế trước.
- `simulated_abuse`: PoC/Atomic test có kiểm soát trong VM.

`simulated_abuse` không đồng nghĩa malware thật. Nhãn phải đến từ thiết kế scenario và bằng chứng chạy, không lấy alert của detector làm ground truth.

### 8.3. Các nguồn dữ liệu bổ sung

| Nguồn | Vai trò |
|---|---|
| Atomic Red Team | Catalog scenario cho `mshta` và `rundll32`. |
| AMIDES | Benign command-line corpus phụ và tham khảo ML. |
| SOCBED | Log nền/iteration để khảo sát false positive bên ngoài lab. |

Dataset chính vẫn là telemetry EID 1/3 cùng journal do lab tạo ra. Dữ liệu ngoài miền phải được đánh giá riêng, không trộn như thể cùng một phân phối.

## 9. Hướng học máy

### 9.1. Supervised và unsupervised

| Tiêu chí | Supervised learning | Unsupervised learning |
|---|---|---|
| Dữ liệu train có nhãn | Có | Không |
| Mục tiêu | Học ranh giới giữa benign và simulated abuse | Học cấu trúc hoặc độ hiếm của dữ liệu |
| Ví dụ | Logistic Regression, Decision Tree, Random Forest | Isolation Forest, LOF, K-Means, DBSCAN |
| Ưu điểm trong đồ án | Tận dụng nhãn do scenario cung cấp | Có thể phát hiện mẫu khác baseline |
| Hạn chế | Dễ overfit các scenario đã biết | Thường khó giải thích và có nhiều false positive hơn |

Đồ án chọn supervised Logistic Regression làm mô hình chính vì nhãn run đã được thiết kế trước. Isolation Forest chỉ là hướng so sánh nếu còn thời gian.

### 9.2. Trạng thái hiện tại

Logistic Regression chưa được huấn luyện hoặc đánh giá. Vì vậy không được mô tả bộ 15 feature bên dưới là mô hình đã hoàn thành.

## 10. Bộ 15 feature dự kiến cho Logistic Regression

| Mã | Feature | Nguồn | Cách tính tóm tắt |
|---|---|---|---|
| F01 | `is_mshta` | EID 1 | `1` nếu binary là `mshta.exe`. |
| F02 | `is_rundll32` | EID 1 | `1` nếu binary là `rundll32.exe`. |
| F03 | `filename_mismatch` | EID 1 | So sánh basename của `Image` với `OriginalFileName`. |
| F04 | `non_system_binary_path` | EID 1 | Binary không nằm trong `System32`/`SysWOW64`. |
| F05 | `has_url` | `CommandLine` | Có URL hoặc UNC path. |
| F06 | `has_inline_script` | `CommandLine` | Có `javascript:`, `vbscript:` hoặc chỉ dấu inline tương đương. |
| F07 | `target_in_user_writable_path` | `CommandLine` | HTA/DLL/CPL/OCX nằm trong vùng người dùng thường có quyền ghi. |
| F08 | `is_ordinal_export` | `CommandLine` | `rundll32` gọi export dạng `#<số>`. |
| F09 | `unusual_target_extension` | `CommandLine` | Tệp mục tiêu có phần mở rộng khác kiểu dự kiến. |
| F10 | `cmd_length` | `CommandLine` | `len(CommandLine)`; scaler chỉ fit trên tập train. |
| F11 | `special_char_ratio` | `CommandLine` | Số ký tự đặc biệt chia cho `max(len(CommandLine), 1)`. |
| F12 | `suspicious_parent` | `ParentImage` | Parent thuộc nhóm shell/script/Office cần xem xét. |
| F13 | `spawns_suspicious_child` | EID 1 ↔ EID 1 | Có child thuộc nhóm theo dõi trong cửa sổ thời gian. |
| F14 | `child_spawn_speed` | EID 1 ↔ EID 1 | Nếu có child: `1 / (1 + Δt)`; nếu không có: `0`. |
| F15 | `has_network_connection` | EID 1 ↔ EID 3 | Có EID 3 cùng `(Computer, ProcessGuid)` trong cửa sổ thời gian. |

Đây là schema dự kiến cho Logistic Regression. Detector theo rule đã trích xuất các đặc trưng phục vụ M1–M5 và R1–R7, gồm loại binary, URL, inline script, phân loại đường dẫn, kiểu export, nhóm API và thông tin cha–con. [Đầu ra của detector](../detector/README.md#chạy-dữ-liệu-mẫu)

Khi huấn luyện mô hình:

- Không đưa `run_id`, `scenario_id`, tên marker hoặc nhãn vào feature.
- Không random split theo từng event gần trùng.
- Group theo scenario/variant hoặc dùng leave-one-scenario-out.
- Chỉ fit scaler và mọi thống kê corpus trên tập train.

## 11. Đánh giá detector

| Ký hiệu | Ý nghĩa |
|---|---|
| TP | Phát hiện đúng simulated abuse. |
| FN | Bỏ sót simulated abuse. |
| FP | Cảnh báo nhầm benign. |
| TN | Benign không bị cảnh báo. |

```text
Precision = TP / (TP + FP)
Recall    = TP / (TP + FN)
F1        = 2TP / (2TP + FP + FN)
FPR       = FP / (FP + TN)
```

Run lỗi, thiếu telemetry hoặc thiếu trường bắt buộc phải được báo là excluded thay vì tự động tính thành FN/TN.

## 12. Mốc pilot lịch sử

Tính đến ngày 06/11/2026:

- Windows VM, snapshots, Sysmon EID 1/3 và QEMU Guest Agent đã hoạt động.
- Có 13 unit tests cho detector/evaluator và tất cả đang đạt.
- Có 16 run đủ điều kiện trong pilot.
- Kết quả: `TP=9`, `TN=4`, `FP=0`, `FN=3`.
- Precision `1.0`, Recall `0.75`, F1 `0.8571`, FPR `0.0`.

Các metric này chỉ mô tả pilot có kiểm soát. Chúng không chứng minh detector bắt được mọi cách lạm dụng LOLBin ngoài thực tế.

Ba false negative được ghi nhận ở phiên bản pilot:

- `M02-03`: `mshta → notepad.exe` nằm ngoài danh sách child M2.
- `ART-M10`: Atomic `mshta → PowerShell` chưa khớp rule hiện tại.
- `ART-R09`: `rundll32 pcwutl.dll,LaunchApplication` chưa khớp R1.

Không nên mở rộng rule chỉ để biến các FN này thành TP. Trước tiên cần thu benign đối chứng để đánh giá false positive.

## 13. Phần chưa hoàn thành

- Chưa huấn luyện và đánh giá Logistic Regression.
- Chưa kiểm tra Sigma YAML trên backend SIEM cụ thể.
- R2 chưa có phép thử phù hợp để chứng minh correlation với IP công cộng trong điều kiện lab an toàn.
- Benign coverage còn nhỏ; metric chưa đủ để suy rộng.
- Cần phân tích thêm các FN và thu benign đối chứng cho `pcwutl.dll`, `url.dll`, PowerShell child và những parent hợp lệ.

## 14. Nguồn chính

- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [MITRE ATT&CK T1218.005 — Mshta](https://attack.mitre.org/techniques/T1218/005/)
- [MITRE ATT&CK T1218.011 — Rundll32](https://attack.mitre.org/techniques/T1218/011/)
- [Atomic Red Team T1218.005](https://github.com/redcanaryco/atomic-red-team/tree/master/atomics/T1218.005)
- [Atomic Red Team T1218.011](https://github.com/redcanaryco/atomic-red-team/tree/master/atomics/T1218.011)
- [Twente 2022 — LOLBin detection through unsupervised learning](https://essay.utwente.nl/essays/93265)

Các trang liên quan trong repository:

- [Phương pháp, dataset và đánh giá](02-phuong-phap-va-kien-truc.md)
- [Báo cáo đánh giá theo kịch bản](12-ket-qua-danh-gia-rule.md)
- [Cách chạy và điều kiện từng rule](../detector/README.md)

