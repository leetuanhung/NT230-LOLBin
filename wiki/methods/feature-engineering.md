---
title: Feature engineering cho mshta và rundll32
type: method
status: planned
updated: 2026-11-06
tags: [features, command-line, logistic-regression, mshta, rundll32]
sources: ["[[wiki/sources/twente-2022]]", "[[wiki/telemetry/sysmon]]", "[[wiki/methods/dataset-and-labeling]]"]
---

# Feature engineering cho mshta và rundll32

## 1. Phân biệt nguồn tham khảo và thiết kế của đồ án

Luận văn [[wiki/sources/twente-2022|Twente 2022]] đề xuất vector 44 đặc trưng (36 đặc trưng dòng lệnh nhị phân `F1–F18` cho cả cha và con + 8 đặc trưng ngữ cảnh tiến trình `F19–F26`) cho bài toán phát hiện bất thường không giám sát trên toàn bộ tệp thực thi Microsoft-signed.

Trong đồ án này, chúng ta **kế thừa triết lý trích xuất đặc trưng tường minh (*explicit, atomic features*)**, nhưng **thiết kế lại bộ 15 đặc trưng chuyên biệt cho `mshta.exe` (T1218.005) và `rundll32.exe` (T1218.011)** để phục vụ đồng bộ cho cả **Rule Baseline (M1, M2, R1, R2)** và **Supervised Logistic Regression**.

---

## 2. Bảng các trường gốc từ Sysmon Event ID 1 và Event ID 3

Mọi đặc trưng trong đồ án đều được tính toán tự thân (*self-contained*) từ các trường JSONL xuất ra từ [[wiki/telemetry/sysmon|Sysmon Event ID 1 và Event ID 3]], không phụ thuộc API bên ngoài (như VirusTotal) và không đọc nhãn thực nghiệm (`label`).

### 2.1. Trường sử dụng từ Sysmon Event ID 1 (Process Creation)

| Trường Sysmon | Kiểu | Vai trò trong trích xuất đặc trưng |
| :--- | :---: | :--- |
| `EventID` | `int` | Xác định sự kiện khởi tạo tiến trình (`1`). |
| `UtcTime` | `string` | Mốc thời gian khởi tạo tiến trình (dùng để tính độ trễ $\Delta t$ với tiến trình con hoặc sự kiện mạng). |
| `Computer` | `string` | Định danh máy trạm; dùng kết hợp với `ProcessGuid` làm khóa nối sự kiện. |
| `ProcessGuid` | `string` | Định danh duy nhất của tiến trình LOLBin; dùng để nối sang tiến trình con kế tiếp hoặc Event ID 3. |
| `Image` | `string` | Đường dẫn tệp thực thi trên ổ đĩa (ví dụ `C:\Windows\System32\mshta.exe`). |
| `OriginalFileName` | `string` | Tên tệp gốc trong PE Header (`MSHTA.EXE`, `RUNDLL32.EXE`); dùng để nhận diện LOLBin và phát hiện đổi tên giả mạo. |
| `CommandLine` | `string` | Toàn bộ chuỗi dòng lệnh và tham số truyền vào tiến trình. |
| `IntegrityLevel` | `string` | Mức độ toàn vẹn/đặc quyền của tiến trình (`Low`, `Medium`, `High`, `System`). |
| `ParentProcessGuid` | `string` | Định danh của tiến trình cha; dùng khi xét các tiến trình con do LOLBin sinh ra. |
| `ParentImage` | `string` | Đường dẫn tệp thực thi của tiến trình cha (có sẵn ngay trong bản ghi EID 1 của LOLBin, tránh lỗi mất sự kiện của Twente). |
| `ParentCommandLine` | `string` | Chuỗi dòng lệnh của tiến trình cha. |

### 2.2. Trường sử dụng từ Sysmon Event ID 3 (Network Connection)

| Trường Sysmon | Kiểu | Vai trò trong trích xuất đặc trưng |
| :--- | :---: | :--- |
| `EventID` | `int` | Xác định sự kiện kết nối mạng (`3`). |
| `UtcTime` | `string` | Thời điểm phát sinh kết nối mạng. |
| `Computer`, `ProcessGuid` | `string` | Khóa nối chính xác kết nối mạng về tiến trình LOLBin trong Event ID 1. |
| `Initiated` | `string`/`bool` | Xác nhận tiến trình chủ động khởi tạo kết nối. |
| `Protocol`, `DestinationIp`, `DestinationPort`, `DestinationHostname` | `string`/`int` | Thông tin đích kết nối (kiểm tra IP hợp lệ, phân biệt loopback/LAN/external). |

---

## 3. Bảng 15 Feature cốt lõi của Đồ án và Công thức tính

### Nhóm 1: Định danh & Chống giả mạo (Identity & Masquerading)

| Mã | Tên Feature | Kiểu | Trường Sysmon | Công thức / Điều kiện tính | Ý nghĩa bảo mật & Liên hệ Twente |
| :-: | :--- | :---: | :--- | :--- | :--- |
| **F01** | `is_mshta` | Binary (`0`/`1`) | `Image`, `OriginalFileName` | `1` nếu basename của `Image` hoặc `OriginalFileName` là `mshta.exe`; ngược lại `0`. | Thay thế `F19/F20` (FastText dim=1) của Twente bằng định danh tường minh cho T1218.005. |
| **F02** | `is_rundll32` | Binary (`0`/`1`) | `Image`, `OriginalFileName` | `1` nếu basename của `Image` hoặc `OriginalFileName` là `rundll32.exe`; ngược lại `0`. | Định danh tường minh cho T1218.011. |
| **F03** | `filename_mismatch` | Binary (`0`/`1`) | `Image`, `OriginalFileName` | `1` nếu `OriginalFileName != ""` và `basename(Image).casefold() != OriginalFileName.casefold()`; ngược lại `0`. | Kế thừa `F21/F22` của Twente: bắt kỹ thuật đổi tên binary hệ thống (Masquerading — T1036.003). |
| **F04** | `non_system_binary_path` | Binary (`0`/`1`) | `Image` | `1` nếu thư mục chứa `Image` không nằm trong `C:\Windows\System32\` hoặc `C:\Windows\SysWOW64\`; ngược lại `0`. | Phát hiện hành vi sao chép `mshta`/`rundll32` ra thư mục người dùng/tạm để chạy. |

### Nhóm 2: Đặc trưng Dòng lệnh & Tham số (Command Line & Arguments)

| Mã | Tên Feature | Kiểu | Trường Sysmon | Công thức / Điều kiện tính | Ý nghĩa bảo mật & Liên hệ Twente |
| :-: | :--- | :---: | :--- | :--- | :--- |
| **F05** | `has_url` | Binary (`0`/`1`) | `CommandLine` | `1` nếu `CommandLine` chứa `http://`, `https://`, `ftp://` hoặc đường dẫn mạng UNC `\\<host>\<share>`; ngược lại `0`. | Kế thừa `F8` (`remote code`) và `F14` của Twente; bám trực tiếp Rule M1/R1. |
| **F06** | `has_inline_script` | Binary (`0`/`1`) | `CommandLine` | `1` nếu `CommandLine` chứa từ khóa script/COM inline: `vbscript:`, `javascript:`, `about:`, `mshtml`, `runhtmlapplication`, `createobject`, `wscript.shell`, `eval(`, `execute(`; ngược lại `0`. | Khắc phục điểm mù của `F1–F3` trên các LOLBin không dùng cờ công tắc truyền thống; bắt Fileless Execution. |
| **F07** | `target_in_user_writable_path` | Binary (`0`/`1`) | `CommandLine` | `1` nếu đường dẫn tệp mục tiêu (`.hta`, `.dll`, `.cpl`, `.ocx`) nằm trong `Users`, `AppData`, `Temp`, `ProgramData`, `C:\Windows\Temp\` hoặc biến `%TEMP%`, `%APPDATA%`; ngược lại `0`. | Cải tiến từ `F9` của Twente (tách bạch rõ `Program Files` với thư mục `user_writable` để tránh False Positive). |
| **F08** | `is_ordinal_export` | Binary (`0`/`1`) | `CommandLine` | `1` nếu `rundll32` gọi hàm export theo số thứ tự `#<số>` sau dấu phẩy; ngược lại `0`. | Đặc trưng chuyên biệt cho `rundll32.exe` khi nạp DLL qua ordinal. |
| **F09** | `unusual_target_extension` | Binary (`0`/`1`) | `CommandLine` | `1` nếu tệp mục tiêu truyền cho `mshta`/`rundll32` có phần mở rộng khác chuẩn (`.txt`, `.dat`, `.tmp`, `.jpg`...); ngược lại `0`. | Kế thừa tinh gọn từ `F10` của Twente. |
| **F10** | `cmd_length` | Số thực (`float`) | `CommandLine` | `len(CommandLine)` (chuẩn hóa bằng `StandardScaler` chỉ fit trên tập train). | Bổ sung thông tin định lượng cho Logistic Regression khi lệnh chứa chuỗi inline/encoded dài. |
| **F11** | `special_char_ratio` | Số thực (`0..1`) | `CommandLine` | Tỷ lệ các ký tự đặc biệt (`"`, `'`, `(`, `)`, `;`, `%`, `^`, `&`, `|`) trên tổng độ dài `CommandLine`. | Thay thế kiểm định $\chi^2$ (`F7`) và kết hợp `F5` của Twente mà không cần phụ thuộc thống kê tập test. |

### Nhóm 3: Ngữ cảnh Cha – Con & Hành vi Mạng (Contextual & Behavioral)

| Mã | Tên Feature | Kiểu | Trường Sysmon | Công thức / Điều kiện tính | Ý nghĩa bảo mật & Liên hệ Twente |
| :-: | :--- | :---: | :--- | :--- | :--- |
| **F12** | `suspicious_parent` | Binary (`0`/`1`) | `ParentImage` (trong EID 1 của LOLBin) | `1` nếu basename của `ParentImage` thuộc tập `{cmd.exe, powershell.exe, pwsh.exe, wscript.exe, cscript.exe, winword.exe, excel.exe, powerpnt.exe, mshta.exe}`; ngược lại `0`. | Giữ ngữ cảnh tiến trình cha từ chính bản ghi con mà không nhân đôi 18 feature của cha (giúp giữ FPR thấp theo phát hiện ở Mục 6.6 của Twente). |
| **F13** | `spawns_suspicious_child` | Binary (`0`/`1`) | `E1.ProcessGuid` $\rightarrow$ `E_child.ParentProcessGuid` (EID 1) | `1` nếu trong cửa sổ $0 \le \Delta t \le 120\text{s}$, LOLBin sinh ra tiến trình con thuộc tập `{cmd.exe, powershell.exe, pwsh.exe, wscript.exe, cscript.exe, rundll32.exe, regsvr32.exe, certutil.exe, bitsadmin.exe}`; ngược lại `0`. | Mở rộng độ sâu chuỗi tiến trình thêm 1 bậc (`LOLBin -> Child Shell`), bám trực tiếp Rule M2 và giải quyết hạn chế Mục 7.4 của Twente. |
| **F14** | `child_spawn_speed` | Số thực (`0..1`) | `E1.UtcTime`, `E_child.UtcTime` | Nếu có tiến trình con ở F13: $\frac{1}{1 + \Delta t}$ (với $\Delta t$ tính bằng giây). Nếu không có con: `0.0`. | Biến thể từ `F23` của Twente: đo tốc độ sinh tiến trình con tự động, không bị méo bởi outlier $\max(\Delta t)$ và không gây data leakage. |
| **F15** | `has_network_connection` | Binary (`0`/`1`) | `E1.ProcessGuid` $\rightarrow$ `E3.ProcessGuid` (EID 3) | `1` nếu trong cửa sổ $0 \le \Delta t \le 120\text{s}$, tồn tại bản ghi EID 3 cùng `(Computer, ProcessGuid)` có IP đích hợp lệ; ngược lại `0`. | Kết hợp telemetry mạng thực tế từ Sysmon EID 3 (Rule R2). |

---

## 4. Ma trận ánh xạ 15 Feature sang Rule Baseline và Logistic Regression

| Mã | Tên Feature | Rule M1 (`mshta` source) | Rule M2 (`mshta` child) | Rule R1 (`rundll32` invocation) | Rule R2 (`rundll32` network) | Supervised ML (`Logistic Regression`) |
| :-: | :--- | :-: | :-: | :-: | :-: | :-: |
| **F01** | `is_mshta` | ✅ | ✅ | — | — | ✅ |
| **F02** | `is_rundll32` | — | — | ✅ | ✅ | ✅ |
| **F03** | `filename_mismatch` | ✅ *(Mở rộng)* | — | ✅ *(Mở rộng)* | — | ✅ |
| **F04** | `non_system_binary_path` | ✅ *(Mở rộng)* | — | ✅ *(Mở rộng)* | — | ✅ |
| **F05** | `has_url` | ✅ | — | ✅ | — | ✅ |
| **F06** | `has_inline_script` | ✅ | — | ✅ | — | ✅ |
| **F07** | `target_in_user_writable_path` | ✅ | — | ✅ | — | ✅ |
| **F08** | `is_ordinal_export` | — | — | ✅ | — | ✅ |
| **F09** | `unusual_target_extension` | ✅ | — | ✅ | — | ✅ |
| **F10** | `cmd_length` | — | — | — | — | ✅ *(Biến liên tục)* |
| **F11** | `special_char_ratio` | — | — | — | — | ✅ *(Biến liên tục)* |
| **F12** | `suspicious_parent` | — | — | — | — | ✅ *(Ngữ cảnh cha)* |
| **F13** | `spawns_suspicious_child` | — | ✅ | — | — | ✅ |
| **F14** | `child_spawn_speed` | — | — | — | — | ✅ *(Biến liên tục)* |
| **F15** | `has_network_connection` | — | — | — | ✅ | ✅ |

---

## 5. Lý do loại bỏ / thay thế một số đặc trưng của Twente (Phản biện kỹ thuật)

1. **Loại bỏ `F4` (tần suất tham số < 1%), `F7` ($\chi^2$ trên tập đang xét) và chuẩn hóa Min–Max toàn cục của `F23`:**
   - Trong Chương 7 (Mục 7.2), chính tác giả Twente chỉ ra ba đặc trưng này tạo lỗ hổng **Test-time Poisoning** (kẻ tấn công bơm lệnh giả vào log để làm lệch tần suất/ngưỡng) và gây **Data Leakage** nếu tính chung trên tập test. Bộ 15 feature của đồ án được tính độc lập trên từng sự kiện/run nên miễn nhiễm với lỗi này.
2. **Loại bỏ `F6` (chuỗi Hex > 8) khỏi bộ đặc trưng chính:**
   - Theo Mục 6.7 của Twente, `F6` và `F7` là nguyên nhân chính gây ra 70%–100% báo động giả trên các tiến trình hợp lệ của Windows có chứa GUID hoặc cờ hệ thống (`conhost.exe -0xffffffff -ForceV1`, `taskeng.exe`, `.NET`).
3. **Không dùng ngưỡng `Shannon entropy > 7` trên chuỗi văn bản (`F15`):**
   - Chuỗi Base64 (64 ký tự) có entropy tối đa lý thuyết là $\log_2(64) = 6.0\text{ bits/char}$ và chuỗi ASCII in được (95 ký tự) tối đa là $\approx 6.57\text{ bits/char}$. Ngưỡng $> 7$ chỉ đạt được trên byte nhị phân thô (`0..255`), khiến nhánh điều kiện này luôn bằng `0` (xác nhận ở Bảng 10 trang 38 của Twente).
4. **Không nhân đôi toàn bộ đặc trưng dòng lệnh cho tiến trình cha:**
   - Mục 6.6 của Twente chứng minh việc bỏ các đặc trưng dòng lệnh nhiễu của tiến trình cha giúp giảm tỷ lệ báo động giả (FPR) xuống `< 2%`. Đồ án chỉ giữ lại đặc trưng phân loại tiến trình cha (`F12: suspicious_parent`) kết hợp với việc theo dõi tiến trình con do LOLBin sinh ra (`F13`, `F14`).

Liên quan: [[wiki/sources/twente-2022|Luận văn Twente 2022]], [[wiki/methods/detection-strategy|Chiến lược detection]], [[wiki/entities/mshta|mshta.exe]], [[wiki/entities/rundll32|rundll32.exe]], [[wiki/index|Wiki Home]].
