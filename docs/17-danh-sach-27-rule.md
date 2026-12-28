# Danh sách 27 rule

Rule chạy thật nằm trong [detect.py](../detector/detect.py) và [mshta_rules.py](../detector/mshta_rules.py). File này mô tả lại bằng lời, theo mã ngày 24/12/2026 (bản r8). Mọi ví dụ bên dưới đã được chạy qua detector và khớp đúng rule, đúng mức.

- **Nhóm M (10 rule):** `mshta.exe`, kỹ thuật T1218.005.
- **Nhóm R (17 rule):** `rundll32.exe`, kỹ thuật T1218.011.

## Bảng tóm tắt

| Rule | Phát hiện | Event ID | Mức |
|---|---|---|---|
| [M1](#m1) | Mở HTA từ URL, UNC hoặc chạy script trong câu lệnh | 1, thêm 3 | medium, low |
| [M2](#m2) | `mshta` tạo tiến trình con đáng ngờ | 1 | high, medium, low |
| [M3](#m3) | Script trong `about:` | 1 | medium |
| [M4](#m4) | Mở file lạ hoặc file ở vị trí đáng ngờ | 1 | medium, low |
| [M5](#m5) | Gọi qua COM | 1 | medium |
| [M6](#m6) | `mshta` bị đổi tên hoặc đổi chỗ | 1 | high, medium |
| [M7](#m7) | `mshta` nạp DLL đáng ngờ | 1, 7 | high, medium, low |
| [M8](#m8) | `mshta` ghi file thực thi hoặc script | 1, 11 | medium, low |
| [M9](#m9) | Office mở `mshta` | 1 | medium |
| [M10](#m10) | `mshta` được tạo qua quản trị từ xa, dịch vụ hoặc chương trình ở Temp/Public | 1 | medium, low |
| [R1](#r1) | Chạy script hoặc DLL ở vị trí đáng ngờ | 1 | medium, low |
| [R2](#r2) | Không tham số và kết nối ra Internet | 1, 3 | high |
| [R3](#r3) | Mượn DLL hệ thống để mở chương trình | 1 | medium |
| [R4](#r4) | Cài file INF | 1 | medium |
| [R5](#r5) | Mượn DLL hệ thống để mở file hoặc URL | 1 | medium |
| [R6](#r6) | Chạy file qua Control Panel | 1 | medium |
| [R7](#r7) | Cài screen saver | 1 | medium, low |
| [R8](#r8) | Ghi bộ nhớ tiến trình bằng `comsvcs.dll` | 1 | high |
| [R9](#r9) | Mở ClickOnce từ xa | 1 | medium, low |
| [R10](#r10) | `rundll32` bị đổi tên hoặc đổi chỗ | 1 | high, medium |
| [R11](#r11) | `rundll32` tạo tiến trình con đáng ngờ | 1 | medium |
| [R12](#r12) | `rundll32` nạp DLL đáng ngờ | 1, 7 | high, medium, low |
| [R13](#r13) | `rundll32` ghi file thực thi, script hoặc file dump | 1, 11 | high, medium |
| [R14](#r14) | Chạy không có tham số | 1 | medium |
| [R15](#r15) | `rundll32` được tạo qua quản trị từ xa hoặc dịch vụ | 1 | medium, low |
| [R16](#r16) | Lời gọi DLL thiếu đường dẫn và bất thường | 1 | medium, low |
| [R17](#r17) | Nạp đối tượng COM bằng `-sta` hoặc `-localserver` | 1 | medium, low |

## Cách đọc

- **`high`, `medium`:** là cảnh báo.
- **`low`:** được ghi lại trong `low_signals` nhưng **không tính là cảnh báo**.
- Một tiến trình có thể khớp nhiều rule.
- Công tắc như `/d` đứng trước tên DLL được bỏ qua khi đọc lệnh `rundll32`.
- Event 3, 7 và 11 được nối với Event 1 bằng `Computer` + `ProcessGuid`.
- **Event ID 22** không thuộc rule nào. Nó chỉ thêm tên miền đã truy vấn vào cảnh báo có sẵn.
- Khớp rule là dấu hiệu cần xem xét, không chứng minh chắc chắn là tấn công.

### Các nhóm dùng chung

| Tên gọi | Gồm |
|---|---|
| Thư mục người dùng | `C:\Users`, `C:\ProgramData`, `C:\Windows\Temp`, biến như `%TEMP%`, `%APPDATA%` |
| Vị trí bất thường | Gốc ổ đĩa, ổ khác C, thư mục lạ như `C:\PerfLogs`, file đặt thẳng trong `C:\Windows`, thư mục con ghi được của Windows |
| Vị trí đáng ngờ | Thư mục người dùng, UNC (`\\máy\share`), NTFS stream và vị trí bất thường |
| Tiến trình con theo dõi | `cmd`, `powershell`, `pwsh`, `wscript`, `cscript`, `rundll32`, `regsvr32`, `certutil`, `bitsadmin`, `msbuild`, `schtasks` |
| Tiến trình cha quản trị | `wmiprvse`, `services`, `wsmprovhost`, `winrshost`, `mmc`, `spoolsv` |
| File chạy được | `.hta`, `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.wsh`, `.exe`, `.com`, `.bat`, `.cmd`, `.scr`, `.ps1` |

---

## Nhóm M: `mshta.exe`

<a id="m1"></a>

### M1. Mở HTA từ URL, UNC hoặc chạy script trong câu lệnh

**Khớp khi** có một trong các dấu hiệu:

- câu lệnh có URL `http`, `https` hoặc `ftp`;
- câu lệnh có `javascript:` hoặc `vbscript:`;
- file HTA nằm trên UNC;
- file HTA nằm trong thư mục người dùng và `mshta` kết nối tới IP công cộng trong 60 giây.

```text
mshta.exe https://example.com/a.hta
```

**Mức:** `medium`. Chỉ là `low` khi HTA đến từ IP private hoặc UNC nội bộ và không có dấu hiệu khác. Ổ chia sẻ quản trị như `C$` vẫn là `medium`.

**Không báo khi** URL là `localhost` hoặc tên máy nội bộ và không có dấu hiệu đi kèm.

<a id="m2"></a>

### M2. `mshta` tạo tiến trình con đáng ngờ

**Khớp khi** tiến trình cha là `mshta`, và tiến trình con thuộc nhóm theo dõi hoặc chạy từ thư mục người dùng.

```text
mshta.exe → powershell.exe -File C:\Lab\a.ps1
```

**Mức:** `high` khi log có Event 1 của tiến trình cha, `medium` khi chỉ biết tên cha. Là `low` khi con là `cmd /c` chạy đúng một lệnh `ipconfig`, `ping`, `hostname` hoặc `ver`.

<a id="m3"></a>

### M3. Script trong `about:`

**Khớp khi** tham số bắt đầu bằng `about:` và chứa thẻ `<script>`, kể cả khi nội dung được mã hóa `%XX`. Rule cũng nhận dạng cách `rundll32` gọi `mshtml,RunHTMLApplication` với `about:`.

```text
mshta.exe "about:<script>close()</script>"
```

**Mức:** `medium`.

<a id="m4"></a>

### M4. Mở file lạ hoặc file ở vị trí đáng ngờ

**Khớp khi** có một trong các dấu hiệu:

- file không có đuôi `.hta` nhưng nằm trong thư mục người dùng hoặc UNC;
- file HTA được gọi bằng đường dẫn tương đối;
- file nằm ở vị trí bất thường hoặc trong NTFS stream;
- file mở thẳng từ bộ nhớ đệm của trình duyệt hoặc phần mềm thư.

```text
mshta.exe C:\Users\Public\anh.png
```

**Mức:** `medium`. Là `low` với trang `.htm`, `.html` trong thư mục người dùng thông thường, ngoài Temp và Public.

**Không báo khi** HTA nằm trong thư mục người dùng, gọi bằng đường dẫn đầy đủ và không có hành vi tiếp theo. Đây là khoảng trống đã biết.

<a id="m5"></a>

### M5. Gọi qua COM

**Khớp khi** tham số đầu tiên là `-Embedding` hoặc `/Embedding`.

```text
mshta.exe -Embedding
```

**Mức:** `medium`.

<a id="m6"></a>

### M6. `mshta` bị đổi tên hoặc đổi chỗ

**Khớp khi** `OriginalFileName` là `MSHTA.EXE` nhưng file có tên khác, hoặc file chạy ngoài System32, SysWOW64, Sysnative, WinSxS.

```text
C:\Users\Public\update.exe    (OriginalFileName = MSHTA.EXE)
```

**Mức:** `high` khi đổi tên, `medium` khi giữ tên nhưng đổi chỗ.

<a id="m7"></a>

### M7. `mshta` nạp DLL đáng ngờ

**Khớp khi** Event 7 cho thấy `mshta` nạp `scrobj.dll` (thành phần chạy scriptlet), hoặc nạp DLL từ vị trí đáng ngờ.

```text
ImageLoaded = C:\Windows\System32\scrobj.dll
```

**Mức:**

- `high`: DLL ở vị trí đáng ngờ và không có chữ ký hợp lệ.
- `medium`: `scrobj.dll` của Windows, hoặc DLL đã ký nhưng bị đổi tên.
- `low`: DLL ở vị trí đáng ngờ, có chữ ký hợp lệ và giữ đúng tên gốc.

**Không báo khi** DLL là của Windows Defender và có chữ ký hợp lệ.

<a id="m8"></a>

### M8. `mshta` ghi file thực thi hoặc script

**Khớp khi** trong 60 giây sau khi chạy, `mshta` ghi một file chạy được, hoặc file `.sct`, `.dll`, `.cpl`, `.ocx`, `.sys`, `.msi`.

```text
TargetFilename = C:\Users\lab\a.ps1
```

**Mức:** `medium`. Là `low` khi `mshta` chỉ ghi file `.bat` hoặc `.cmd`.

**Không báo khi** script nằm trong bộ nhớ đệm INetCache, vì `mshta` tự lưu script của trang ở đó.

<a id="m9"></a>

### M9. Office mở `mshta`

**Khớp khi** tiến trình cha là Word, Excel, PowerPoint, Outlook, OneNote, Access, Publisher hoặc Visio.

```text
winword.exe → mshta.exe "C:\Program Files\App\a.hta"
```

**Mức:** `medium`.

<a id="m10"></a>

### M10. `mshta` được tạo qua quản trị từ xa, dịch vụ hoặc chương trình ở Temp/Public

**Khớp khi** tiến trình cha:

- thuộc nhóm quản trị: WMI, dịch vụ Windows, WinRM, MMC hoặc dịch vụ in; hoặc
- là chương trình nằm trong Temp, Public hoặc UNC.

```text
wmiprvse.exe → mshta.exe "C:\Lab\a.hta"
```

**Mức:** `medium`. Là `low` khi file HTA nằm trong Program Files và tiến trình cha thuộc nhóm quản trị, trừ dịch vụ in `spoolsv`.

---

## Nhóm R: `rundll32.exe`

<a id="r1"></a>

### R1. Chạy script hoặc DLL ở vị trí đáng ngờ

**Khớp khi** có một trong các dấu hiệu:

- câu lệnh có `javascript:` hoặc `vbscript:`;
- DLL nằm ở vị trí đáng ngờ, kể cả khi không đọc được tên hàm;
- DLL gọi bằng đường dẫn tương đối, trong khi thư mục hiện hành là thư mục người dùng hoặc UNC;
- gọi trực tiếp `mshtml,RunHTMLApplication`.

```text
rundll32.exe C:\Users\Public\a.dll,Start
```

**Mức:** `medium`. Là `low` khi:

- Event 7 xác nhận DLL có chữ ký hợp lệ và giữ đúng tên gốc; hoặc
- DLL gọi qua tên ngắn `C:\PROGRA~1\` hoặc `C:\PROGRA~2\`, và tiến trình cha chạy từ đúng thư mục đó: `Program Files` với `~1`, `Program Files (x86)` với `~2`.

**Lưu ý:** gọi hàm bằng số thứ tự (`#1`) chỉ là thông tin thêm, không tự kích hoạt rule.

<a id="r2"></a>

### R2. Không tham số và kết nối ra Internet

**Khớp khi** `rundll32` chạy không có tham số và chủ động kết nối tới IP công cộng trong 60 giây.

```text
rundll32.exe    (Event 3: DestinationIp = 8.8.8.8)
```

**Mức:** `high`. R14 luôn khớp cùng rule này.

<a id="r3"></a>

### R3. Mượn DLL hệ thống để mở chương trình

**Khớp khi** gọi một trong các hàm sau và đọc được file đích:

| DLL | Hàm | Điều kiện về file đích |
|---|---|---|
| `pcwutl.dll` | `LaunchApplication` | Bất kỳ |
| `zipfldr.dll` | `RouteTheCall` | Bất kỳ |
| `advpack.dll`, `ieadvpack.dll` | `RegisterOCX` | Không phải `.ocx`/`.dll`, hoặc ở vị trí đáng ngờ |

```text
rundll32.exe pcwutl.dll,LaunchApplication C:\Windows\System32\notepad.exe
```

**Mức:** `medium`.

<a id="r4"></a>

### R4. Cài file INF

**Khớp khi** gọi một trong các hàm sau với file đích `.inf`:

| DLL | Hàm |
|---|---|
| `advpack.dll`, `ieadvpack.dll` | `LaunchINFSection`, `LaunchINFSectionEx` |
| `setupapi.dll` | `InstallHinfSection` |
| `syssetup.dll` | `SetupInfObjectInstallAction` |

```text
rundll32.exe setupapi.dll,InstallHinfSection DefaultInstall 128 C:\Lab\a.inf
```

**Mức:** `medium`. Phần mềm cài driver hoặc font hợp lệ cũng có thể khớp.

<a id="r5"></a>

### R5. Mượn DLL hệ thống để mở file hoặc URL

**Khớp khi** gọi một trong các nhóm hàm sau:

| DLL và hàm | Điều kiện |
|---|---|
| `url.dll` `OpenURL`, `FileProtocolHandler`; `ieframe.dll`, `shdocvw.dll` `OpenURL` | Mở file chạy được, hoặc shortcut `.url` trong Temp, Public, UNC |
| `shell32.dll` `ShellExec_RunDLL` | Mở script, chương trình thuộc nhóm theo dõi hoặc `mshta`, hoặc `.exe`/`.com`/`.scr` ở vị trí đáng ngờ |
| `shimgvw.dll` `ImageView_*`; `scrobj.dll` `GenerateTypeLib`; `mshtml.dll` `PrintHTML` | Nhận URL hoặc UNC |
| `davclnt.dll` `DavSetCookie` | Có địa chỉ máy chủ, và tiến trình cha không phải `svchost` của Windows |

```text
rundll32.exe url.dll,FileProtocolHandler C:\Lab\a.hta
```

**Mức:** `medium`.

**Không báo khi** `url.dll`, `ieframe.dll` hoặc `shdocvw.dll` mở link web tới `.exe` hoặc `.com`, vì trình duyệt thường tải các file này. `DavSetCookie` cũng không báo khi log thiếu tiến trình cha, vì dịch vụ WebClient (`svchost`) tự gọi hàm này.

<a id="r6"></a>

### R6. Chạy file qua Control Panel

**Khớp khi** gọi `shell32.dll` `Control_RunDLL`, `Control_RunDLLAsUser` hoặc `#44` (lần chạy lại 32-bit của `Control_RunDLL`) với file không có đuôi `.cpl`, hoặc file `.cpl` ở vị trí đáng ngờ.

```text
rundll32.exe shell32.dll,Control_RunDLL C:\Users\Public\a.cpl
```

**Mức:** `medium`.

<a id="r7"></a>

### R7. Cài screen saver

**Khớp khi** gọi `desk.cpl` `InstallScreenSaver` với file `.scr`.

```text
rundll32.exe desk.cpl,InstallScreenSaver C:\Lab\a.scr
```

**Mức:** `medium`. Là `low` khi file `.scr` nằm trong thư mục hệ thống như System32 hoặc SysWOW64.

<a id="r8"></a>

### R8. Ghi bộ nhớ tiến trình bằng `comsvcs.dll`

**Khớp khi** gọi `comsvcs.dll` `MiniDump` theo tên hoặc số thứ tự `#24`, có tham số đi kèm.

```text
rundll32.exe comsvcs.dll,MiniDump 1234 C:\Lab\notepad.dmp full
```

**Mức:** `high`.

<a id="r9"></a>

### R9. Mở ClickOnce từ xa

**Khớp khi** gọi `dfshim.dll` (`ShOpenVerbApplication`, `ShOpenVerbExtension`, `ShOpenVerbShortcut`, `LaunchApplication`) với URL, UNC, hoặc file trong Temp hay Public.

```text
rundll32.exe dfshim.dll,ShOpenVerbApplication https://example.com/a.application
```

**Mức:** `medium`. Là `low` khi URL trỏ tới máy nội bộ.

<a id="r10"></a>

### R10. `rundll32` bị đổi tên hoặc đổi chỗ

**Khớp khi** `OriginalFileName` là `RUNDLL32.EXE` nhưng file có tên khác, hoặc file chạy ngoài thư mục hệ thống.

```text
C:\Users\Public\svc.exe    (OriginalFileName = RUNDLL32.EXE)
```

**Mức:** `high` khi đổi tên, `medium` khi giữ tên nhưng đổi chỗ.

<a id="r11"></a>

### R11. `rundll32` tạo tiến trình con đáng ngờ

**Khớp khi** tiến trình cha là `rundll32`, và tiến trình con thuộc nhóm theo dõi, là `mshta`, hoặc chạy từ thư mục người dùng.

```text
rundll32.exe → cmd.exe /c C:\Lab\a.bat
```

**Mức:** `medium`.

**Không báo khi** con là `rundll32` của hệ thống, vì Windows tự làm vậy khi chuyển giữa bản 32 và 64 bit.

<a id="r12"></a>

### R12. `rundll32` nạp DLL đáng ngờ

**Khớp khi** Event 7 cho thấy `rundll32` nạp DLL từ vị trí đáng ngờ.

```text
ImageLoaded = C:\Users\Public\a.dll    (không có chữ ký)
```

**Mức:** `high` khi DLL không có chữ ký hợp lệ, `medium` khi đã ký nhưng bị đổi tên, `low` khi đã ký và giữ đúng tên gốc.

**Không báo khi** DLL là của Windows Defender và có chữ ký hợp lệ.

<a id="r13"></a>

### R13. `rundll32` ghi file thực thi, script hoặc file dump

**Khớp khi** trong 60 giây sau khi chạy, `rundll32` ghi một trong các loại file của M8, hoặc file `.dmp`.

```text
TargetFilename = C:\Lab\notepad.dmp
```

**Mức:** `high` với `.dmp`, `medium` với loại khác.

**Không báo khi** bộ cài MSI giải nén `.dll` của chính nó: tiến trình cha là `msiexec`, và file nằm ngay trong thư mục `C:\Windows\Installer\MSI*.tmp-\` của gói ghi trong dòng lệnh.

<a id="r14"></a>

### R14. Chạy không có tham số

**Khớp khi** câu lệnh chỉ có `rundll32.exe`, hoặc chỉ kèm công tắc như `/d`. Bình thường `rundll32` luôn cần tên DLL.

```text
rundll32.exe
```

**Mức:** `medium`.

<a id="r15"></a>

### R15. `rundll32` được tạo qua quản trị từ xa hoặc dịch vụ

**Khớp khi** tiến trình cha thuộc nhóm quản trị, giống M10.

```text
wmiprvse.exe → rundll32.exe C:\Lab\a.dll,Start
```

**Mức:** `medium`. Là `low` khi:

- DLL thuộc hệ thống hoặc nằm trong Program Files, và tiến trình cha không phải dịch vụ in `spoolsv`; hoặc
- là một trong hai lệnh Windows tự chạy, `aepdu.dll,AePduRunUpdate` và `srrstr.dll,ExecuteScheduledSPPCreation`, do `services.exe` gọi trong thư mục hệ thống.

<a id="r16"></a>

### R16. Lời gọi DLL thiếu đường dẫn và bất thường

**Khớp khi** module không có đường dẫn đầy đủ, không thuộc danh sách DLL hệ thống đã biết, và:

- thiếu tên hàm; hoặc
- có đuôi khác `.dll`, `.cpl`, `.ocx`, `.drv`.

```text
rundll32.exe a.dat,Start
```

**Mức:** `medium`. Là `low` khi chỉ thiếu tên hàm, ví dụ `rundll32.exe a.dll`.

<a id="r17"></a>

### R17. Nạp đối tượng COM bằng `-sta` hoặc `-localserver`

**Khớp khi** tham số đầu tiên bắt đầu bằng `-sta` hoặc `/sta`, hoặc là `-localserver`, theo sau là CLSID hoặc ProgID. Cách này chạy một đối tượng COM đã đăng ký trong registry mà không ghi tên DLL trong câu lệnh.

```text
rundll32.exe -sta {B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}
```

**Mức:** `medium`. Là `low` khi dùng `-localserver` với CLSID `22d8c27b-47a1-48d1-ad08-7da7abd79617`, vì Windows tự chạy lệnh này.

**Có thể báo nhầm:** trên Windows 10 có ít nhất một đối tượng COM của máy được đăng ký chạy bằng `rundll32.exe /sta`. Phần mềm khác cũng có thể dùng `-localserver` với CLSID của chính nó.

---

## Giới hạn cần biết

- **Chưa phát hiện:** HTA cục bộ trong thư mục người dùng không có hành vi tiếp theo; shortcut `.url` ở thư mục thường; `DavSetCookie` do `svchost` gọi; `rundll32` có tham số rồi kết nối ra Internet.
- **Số thứ tự hàm** đọc từ Windows 11 build 26100 và có thể khác trên bản Windows khác.
- **Bằng chứng không đều:** một số rule mới có ít hoặc chưa có ca tấn công thật khớp. Xem mục 8.5 của [báo cáo](15-bao-cao-do-an.md).
- Các file [Sigma](../rules/README.md) trong `rules/` là bản tham khảo gần đúng, detector không nạp chúng.
