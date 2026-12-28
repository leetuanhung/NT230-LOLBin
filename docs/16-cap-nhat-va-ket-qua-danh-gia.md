# Cập nhật detector và kết quả đánh giá

Cập nhật ngày 25/12/2026. Tài liệu này ghi lại thay đổi so với mốc công khai trước đó (`ea1824f`, 27/11/2026) và kết quả của từng vòng đánh giá.

## Tóm tắt

- Detector tăng từ **12 lên 27 rule**, đọc thêm Sysmon Event ID 7 và 11.
- Ngày 22/12/2026: Event ID 22 được thêm **làm bằng chứng**, ghi tên miền vào cảnh báo đã có. Số rule, cảnh báo và mọi kết quả dưới đây không đổi. [So sánh](../reports/dns-evidence-20261222/README.md)
- Bản 26 rule ở vòng 3 bắt **9/10 file log tấn công mới** và báo nhầm **8/50 ca lành tính mới**.
- Ngày 24/12/2026: bản r2 đổi mức của bốn rule. Trên dữ liệu đã biết, báo nhầm giảm từ 24 xuống 19/314 và không mất ca tấn công nào. Trên dữ liệu mới, **r2 bằng bản trước** và lộ ra lỗi của R13 với bộ cài MSI. [Chi tiết](#bản-r2-và-vòng-4)
- Bản r3 (24/12/2026) sửa lỗi R13 đó và thêm `davclnt.dll,DavSetCookie` vào R5. [Chi tiết](#bản-r3)
- **Bản r3 chưa đạt cả hai mục tiêu** ở vòng 5, trên năm nguồn công khai mới: bắt 10/18 mẫu lệnh lạm dụng của mã độc thật (55,6%, mục tiêu 85%) và báo nhầm 5/20 mẫu lệnh lành tính (25%, mục tiêu 10%). [Chi tiết](#vòng-5)
- Bản r4 (24/12/2026) sửa ba lỗi mà vòng 5 chỉ ra, ở R1, R6 và R15. [Chi tiết](#bản-r4)
- Bản r5 (24/12/2026) đọc đúng tên DLL khi có công tắc `/d` đứng trước. [Chi tiết](#bản-r5)
- Bản r6 (24/12/2026) có 27 rule, thêm R17 cho cách nạp COM bằng `rundll32 -sta`. [Chi tiết](#bản-r6)
- Bản r7 (24/12/2026) cho R17 ghi thêm công tắc `-localserver` ở mức `low`, không báo động. [Chi tiết](#bản-r7)
- **Vòng 6 chấm r7 trên năm file log mới:** R17 nhận ra 7/7 lần gọi, nhưng ba lần tấn công bằng `-localserver` chỉ có mức `low`. Một log ngày thường không có báo nhầm nào (0/14 mẫu lệnh), còn quá ít để ghi "đạt". [Chi tiết](#vòng-6)
- **Mã hiện tại là bản r8** (24/12/2026), 27 rule: `-localserver` thành `medium`, trừ CLSID mà Windows tự chạy. Ba lần tấn công bị sót ở vòng 6 giờ có cảnh báo; kết quả trên các bộ cũ hơn không đổi. [Chi tiết](#bản-r8)
- **Vòng 7 (25/12/2026, SL300):** `0/8` mẫu lệnh (`0/357` tiến trình) báo nhầm trên 728 máy-ngày bình thường, `0/4` (`0/144`) lành tính ngày tấn công; không có `abuse` và không có `mshta` nên Recall và `mshta` đều "chưa đo được". [Chi tiết](#vòng-7)
- **Vòng 8 (25/12/2026, Gói 8B):** bắt `2/2` mẫu `abuse` (`2/2` tiến trình) ở Sysmon/EDR và `2/2` (`5/5`) ở CAPEv2; **lộ 2 ca báo nhầm mới** ở Sysmon/EDR (`2/9` mẫu, `4/26` tiến trình: `R6` với `rstrui.exe` và `R1` với MSI ScreenConnect); CAPEv2 `0/5` (`0/86`) báo nhầm. [Chi tiết](#vòng-8)
- **Tổng hợp `r8` trên toàn bộ mẫu cục bộ (25/12/2026):** `2.445` dòng kết quả, `0` ca tấn công mất, `0` báo nhầm mới, `0` lệch luồng so với `26-rules` v1. [Chi tiết](#tổng-hợp-r8-trên-toàn-bộ-mẫu-cục-bộ)

## Những gì đã cập nhật

| Phần | Trước | Hiện tại |
|---|---|---|
| Rule Mshta | M1–M5 | M1–M10 |
| Rule Rundll32 | R1–R7 | R1–R17 |
| Event ID | 1, 3 | 1, 3, 7, 11; thêm 22 làm bằng chứng |
| Dấu hiệu yếu đứng một mình | Thành cảnh báo | Ghi ở mức `low`, không báo động |
| Nhận diện hàm của Rundll32 | Cặp tên cố định | Bảng API theo tên, hậu tố A/W và ordinal |
| Dữ liệu đánh giá | 76 capture phát triển | Thêm held-out, log công khai và benign mới |

### Rule mới

| Rule | Phát hiện | Event ID |
|---|---|---|
| M6, R10 | Binary bị đổi tên hoặc chạy ngoài thư mục hệ thống | 1 |
| M7, R12 | Nạp DLL từ vị trí đáng ngờ; M7 còn nhận `scrobj.dll` | 7 |
| M8, R13 | Ghi file thực thi hoặc script; R13 còn nhận file dump | 11 |
| M9 | Ứng dụng Office hoặc OneNote mở Mshta | 1 |
| M10, R15 | Tiến trình cha là WMI, dịch vụ, WinRM, MMC hoặc spooler | 1 |
| R8 | `comsvcs.dll` ghi bộ nhớ tiến trình | 1 |
| R9 | ClickOnce từ URL, UNC, Temp hoặc Public | 1 |
| R11 | Rundll32 tạo tiến trình con đáng ngờ | 1 |
| R14 | Rundll32 chạy không có tham số | 1 |
| R16 | Gọi DLL thiếu đường dẫn và tên hàm, hoặc đuôi file lạ | 1 |
| R17 | Nạp đối tượng COM bằng công tắc `-sta` hoặc `-localserver` | 1 |

M1, M2, M4, R1, R3, R5, R6 và R7 cũng được chỉnh điều kiện. [Điều kiện đầy đủ](../detector/README.md)

### Công cụ và tài liệu

- Công cụ chạy kịch bản benign trong VM, chấm held-out, chấm log công khai và đo đánh đổi telemetry.
- Cấu hình Sysmon mẫu cho năm loại sự kiện, đã nạp thử trong VM: [sysmon-lab-config.xml](../tools/sysmon-lab-config.xml).
- Bảng điểm chung cho mọi bộ từ vòng 1 đến vòng 8 (tách riêng tập đã dùng sửa rule và tập mới Vòng 7–8), kèm đóng góp của từng rule: `python3 -I tools/scoreboard.py`.
- Unit test: **158 test đạt** trên máy phát triển (gồm `test_slide_numbers.py` cần file PPTX cục bộ).
- [Báo cáo đồ án](15-bao-cao-do-an.md), [đối chiếu MITRE ATT&CK](15-bao-cao-do-an.md#612-đối-chiếu-với-mitre-attck), [so sánh SigmaHQ](../reports/sigma-baseline-20261210/summary.md) và [trang giải thích bằng hình](../visualize/README.md).

## Cách đánh giá

1. Khóa detector, quy trình và danh sách dữ liệu bằng SHA-256.
2. Thu hoặc tải dữ liệu mới, gán nhãn rồi khóa nhãn.
3. Chấm một lần, không sửa rule hay nhãn theo kết quả.
4. Phân tích lỗi và sửa rule. Bộ vừa chấm trở thành dữ liệu phát triển, vòng sau phải dùng bộ khác.

## Kết quả trên dữ liệu mới

### Phát hiện tấn công

Đơn vị là một file log tấn công do bên thứ ba công bố. File được tính là phát hiện khi có ít nhất một cảnh báo đúng.

| Vòng | Phiên bản | Kết quả | Khoảng Wilson 95% | Bản trước, cùng dữ liệu |
|---|---|---:|---|---|
| [1](../reports/external-attacks2-20261219/README.md) | 21 rule | 30/39 (76,9%) | 61,7–87,4% | 12 rule: 16/39 (41,0%) |
| [2](../reports/round2-20261219/README.md) | 23 rule | 15/18 (83,3%) | 60,8–94,2% | 21 rule: 13/18 |
| [**3**](../reports/round3-20261219/README.md) | **26 rule** | **9/10 (90%)** | **59,6–98,2%** | 23 rule: 8/10 |

Mỗi vòng dùng bộ dữ liệu khác nhau, nên **không đọc ba dòng thành một đường tăng liên tục**. Chỉ cột cuối so sánh hai phiên bản trên cùng dữ liệu.

### Báo nhầm

| Bộ | Phiên bản | Thường ngày | Sát ranh giới | Quản trị từ xa | Tổng |
|---|---|---:|---:|---:|---:|
| Benign v3 | 21 rule | – | – | – | 9/49 (18,4%) |
| Benign v4 | 23 rule | 0/31 | 12/19 | – | 12/50 (24%) |
| **Benign v5** | **26 rule** | **0/25** | **6/14** | **2/11** | **8/50 (16%)** |

Trên cùng bộ v5, bản 23 rule báo nhầm 12/50. Nhóm sát ranh giới gồm các tình huống được cố ý chọn gần điều kiện của rule.

### Lỗi còn lại của bản 26 rule

| Lỗi | Tình huống | Rule | Hướng xử lý, chưa thực hiện |
|---|---|---|---|
| Báo nhầm | HTA nội bộ chạy file lệnh | M1, M2 | Danh sách máy chủ được phép |
| Báo nhầm | Công cụ hỗ trợ gọi PowerShell | M2 | Danh sách ứng dụng được phép |
| Báo nhầm | HTA mở thẳng từ trình duyệt | M4 | Chấp nhận, vì trùng cách phát tán phổ biến |
| Báo nhầm | Thông báo bảo trì qua WMI | M10 | Danh sách tài khoản quản trị |
| Báo nhầm | DLL nội bộ không ký trong AppData | R1, R12 | Ký số DLL nội bộ |
| Báo nhầm | Gõ lệnh thiếu tên hàm | R16 | Xem xét hạ xuống `low` |
| Báo nhầm | Cài phông chữ bằng file INF | R4 | Cần thêm nguồn dữ liệu |
| Báo nhầm | Đăng ký DLL từ công cụ triển khai | R15 | Danh sách công cụ được phép |
| Bỏ sót | LockBit mở ghi chú đòi tiền chuộc bằng HTA | Không có | Xem xét tiến trình cha |

## Kết quả trên dữ liệu đã biết

Các số này kiểm tra rằng sửa rule không làm hỏng phần cũ. **Chúng không đo khả năng tổng quát.**

| Bộ | Bản 26 rule |
|---|---|
| 76 capture phát triển | TP 34, FP 0, TN 42, FN 0 |
| 8 biến thể (trong 76 capture) | 8/8 phát hiện |
| Held-out v1, 11 ca | TP 3, FP 0, TN 7, **FN 1** |
| Held-out v2, 10 ca | TP 4, FP 0, TN 6, FN 0 |
| Benign mở rộng, 110 ca | 4 báo nhầm |

Ca bỏ sót ở held-out v1 (P03) là **cái giá của mức `low`**: HTA từ IP nội bộ không kèm hành vi khác không còn được báo động. Bản 12 rule trước đây bắt được ca này.

## Bản r2 và vòng 4

Bản r2 (24/12/2026) vẫn có 26 rule. Các bảng phía trên thuộc bản trước và được giữ nguyên.

| Rule | Thay đổi |
|---|---|
| M8 | `mshta` chỉ ghi `.bat` hoặc `.cmd`: xuống `low` |
| R16 | Chỉ thiếu tên hàm: xuống `low` |
| M10, R15 | File đích trong Program Files: xuống `low`, trừ khi tiến trình cha là `spoolsv` |
| M10 | Thêm tiến trình cha chạy từ Temp, Public hoặc UNC |

**Trên dữ liệu đã biết**, tức là dữ liệu đã xem khi viết các thay đổi này:

| | Bản trước | Bản r2 |
|---|---:|---:|
| Ca tấn công bắt được | 103/109 | 104/109 |
| Ca lành tính bị báo nhầm | 24/314 | 19/314 |
| Riêng benign v5 | 8/50 | 5/50 |

Ca bắt thêm là LockBit (EX4-S051). Đổi lại, lệnh như `rundll32 evil.dll` không kèm dấu hiệu khác nay chỉ được ghi ở mức `low`.

**Trên dữ liệu mới** ([vòng 4](../reports/round4-20261224/README.md)), hai bản cho kết quả giống nhau:

| | Bản trước | Bản r2 |
|---|---:|---:|
| Log tấn công Splunk | 2/2 | 2/2 |
| Tiến trình lành trong log Splunk bị báo | 0/31 | 0/31 |
| Tiến trình lành trên bảy máy Nextron bị báo | 66/94 | 66/94 |

Cả 66 cảnh báo là R13 trên một máy, khi bộ cài MSI của Avira giải nén DLL qua `rundll32`. Lỗi này **chưa được sửa trong r2**. Hai ca tấn công là quá ít để nói về Recall, và cả hai nguồn không có `mshta`.

## Bản r3

Bản r3 (24/12/2026) vẫn có 26 rule, sửa hai điểm rút ra từ các vòng trước. [Bản khóa](../evaluation/detector-26-rules-r3/README.md)

| Rule | Thay đổi |
|---|---|
| R13 | Bỏ qua `.dll` do bộ cài MSI giải nén vào thư mục của chính nó. Phải đủ ba điều kiện: tiến trình cha là `msiexec`, gói nằm trong `C:\Windows\Installer`, và thư mục trùng với gói ghi trong dòng lệnh. File loại khác hoặc nơi khác vẫn báo |
| R5 | Thêm `davclnt.dll,DavSetCookie` khi tiến trình cha không phải `svchost` của Windows |

**Mọi số dưới đây là trên dữ liệu đã biết.** Hai thay đổi được viết sau khi xem chính dữ liệu này, nên không phải kết quả độc lập. Số ca tấn công gồm cả hai log của vòng 4.

| | Bản 26 rule trước | Bản r2 | Bản r3 |
|---|---:|---:|---:|
| Ca tấn công bắt được | 105/111 | 106/111 | 107/111 |
| Ca lành tính bị báo nhầm | 24/314 | 19/314 | 19/314 |
| Tiến trình lành trong log tấn công bị báo | 0/371 | 0/371 | 0/371 |
| Tiến trình lành trên bảy máy Nextron bị báo | 66/94 | 66/94 | 1/94 |

- Không mất ca tấn công nào. Ca bắt thêm so với r2 là EX2-S002 (CVE-2023-23397, Outlook).
- Cảnh báo Nextron còn lại là bước sao lưu của Avira, chép một file `.exe` vào Program Files. R13 mô tả đúng hành vi này nên được giữ.
- Log lành tính đã có không chứa `DavSetCookie`. [Vòng 5](#vòng-5) có 36 tiến trình lành dùng lệnh này, không tiến trình nào bị báo.
- Hàm này vẫn lọt khi do `svchost` gọi: đó là cách Windows tự gọi khi mở WebDAV, nên chỉ nhìn tiến trình cha thì không tách được.
- Kẻ tấn công có quyền quản trị có thể giả một gói MSI để lách R13.

## Vòng 5

Vòng 5 (24/12/2026) chấm bản r3 một lần trên năm nguồn công khai chưa dùng: báo cáo sandbox của mã độc thật (MELD) và log Sysmon của BOTS v2 và v3, PAWS, Currentis, LMD. [Báo cáo đầy đủ](../reports/round5-20261224/README.md)

Đơn vị chính là *mẫu lệnh*: các lệnh chỉ khác nhau ở tên file, URL hoặc số được tính là một. Cách này tránh để một họ mã độc có hàng trăm mẫu lấn át kết quả.

| | Kết quả | Wilson 95% | Mục tiêu | |
|---|---:|---|---|---|
| Mẫu lệnh lạm dụng được bắt | **10/18 (55,6%)** | 33,7–75,4% | ≥ 85% | **Chưa đạt** |
| Mẫu lệnh lành tính bị báo nhầm | **5/20 (25%)** | 11,2–46,9% | ≤ 10% | **Chưa đạt** |

- **Bản r2 cho kết quả giống hệt** trên cả 895 tiến trình.
- Tính theo báo cáo, 219/237 báo cáo mã độc có ít nhất một cảnh báo đúng. Số này bị hai kiểu tấn công phổ biến chi phối nên không dùng để xét mục tiêu.
- **Bỏ sót nhiều nhất:** `shell32.dll,#44` (98 tiến trình; lệnh ngay trước đó vẫn bị báo) và HTA cục bộ không tạo tiến trình con (23 tiến trình, phần lớn là thư đòi tiền chuộc).
- **Báo nhầm nhiều nhất:** DLL của Symantec trong ProgramData (R1, 44 tiến trình) và hai tác vụ của Windows do `services.exe` khởi chạy (R15, 18 tiến trình). 62/64 báo nhầm nằm trong log BOTS v2 năm 2017.
- **Chưa đo được:** bản sửa R13 với bộ cài MSI, và báo nhầm của `mshta`, vì không nguồn nào chứa.
- Recall là cận dưới: báo cáo mã độc chỉ có thông tin tương đương Event ID 1.

Ba lỗi sau đó được sửa ở [bản r4](#bản-r4). [Các việc còn lại](../reports/round5-20261224/README.md#ứng-viên-cho-bản-sau)

## Bản r4

Bản r4 (24/12/2026) vẫn có 26 rule, sửa ba lỗi mà vòng 5 chỉ ra. [Bản khóa](../evaluation/detector-26-rules-r4/README.md)

| Rule | Thay đổi |
|---|---|
| R6 | Nhận thêm `shell32.dll,#44`, xét file đích giống như `Control_RunDLL` |
| R1 | DLL gọi qua `C:\PROGRA~1\` hoặc `C:\PROGRA~2\` xuống `low` khi tiến trình cha chạy từ đúng thư mục mà tên ngắn đó thường chỉ: `Program Files` với `~1`, `Program Files (x86)` với `~2` |
| R15 | `aepdu.dll,AePduRunUpdate` và `srrstr.dll,ExecuteScheduledSPPCreation` xuống `low` khi do `services.exe` gọi và thư mục hiện hành là thư mục hệ thống |

**Mọi số dưới đây là trên dữ liệu đã biết, kể cả vòng 5**, vì ba thay đổi được viết sau khi xem chính các lỗi của vòng đó. Bản r4 **chưa được chấm trên dữ liệu mới**.

| | Bản r3 | Bản r4 |
|---|---:|---:|
| Ca tấn công bắt được | 107/111 | 107/111 |
| Ca lành tính bị báo nhầm | 19/314 | 19/314 |
| Tiến trình lành trên bảy máy Nextron bị báo | 1/94 | 1/94 |
| Vòng 5: mẫu lệnh lạm dụng được bắt (MELD) | 10/18 | 12/18 |
| Vòng 5: tiến trình lạm dụng có cảnh báo (MELD) | 326/451 | 424/451 |
| Vòng 5: mẫu lệnh lành tính bị báo nhầm | 5/20 | 2/20 |
| Vòng 5: tiến trình lành bị báo nhầm | 64/328 | 45/328 |

- So từng ca với r3: không mất ca tấn công nào, không có báo nhầm mới, và chế độ luồng vẫn trùng ngoại tuyến. `tools/scoreboard.py` nay chấm cả vòng 5; nó tính thêm LMD nên in 13/19 và 427/454.
- **Ngay trên dữ liệu đã biết, r4 vẫn dưới mục tiêu bắt 85%:** 12/18 là 66,7%. Số báo cáo mã độc có cảnh báo vẫn là 219/237, vì cả 98 báo cáo chứa `#44` đã bị báo từ lệnh trước đó.
- **`PROGRA~2` không được coi hẳn là Program Files.** Một mẫu adware trong MELD chạy DLL từ `C:\PROGRA~2\` và chỉ R1 bắt được. Xét thêm tiến trình cha thì giữ được ca này, vì tiến trình cha là chính file mẫu.
- **Căn cứ của `#44` là log.** Cả 98 tiến trình trong MELD là lần chạy lại 32-bit, mở đúng file mà `Control_RunDLL` vừa mở. Chưa tìm thấy tài liệu của Microsoft về số này; ReactOS khai báo nó với tên [`Control_RunDLLNoFallback`](https://lists.reactos.org/hyperkitty/list/ros-diffs@reactos.org/thread/M2U4ECSPJZKQTYHQC2MP65IX6N4RTNUB).
- **Căn cứ của hai lệnh ở R15 không bằng nhau.** `srrstr` là tác vụ System Restore, theo một [câu trả lời trên Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/337002/what-exactly-is-the-task-registered-in-the-task-sc). `aepdu` chỉ dựa vào log BOTS v2: 9 lần trên 7 máy, đều do `services.exe` gọi.
- **Cái giá ở R15:** nếu kẻ tấn công thay hai DLL này ngay trong System32, lệnh chỉ còn được ghi ở mức `low`. Bản giả nằm ở vị trí đáng ngờ vẫn bị R1 hoặc R12 báo, khi log cho biết đường dẫn.
- Khi viết test cho r4, phát hiện một lỗ hổng có từ trước: công tắc `/d` che được nhiều rule Rundll32. Đã sửa ở [bản r5](#bản-r5).

## Bản r5

Bản r5 (24/12/2026) vẫn có 26 rule, chỉ sửa cách đọc lệnh `rundll32`. [Bản khóa](../evaluation/detector-26-rules-r5/README.md)

Windows tự chạy một số tác vụ với công tắc `/d` đứng trước tên DLL, ví dụ `rundll32.exe /d acproxy.dll,PerformAutochkOperations`. Đến bản r4, detector đọc `/d` thành một phần của tên DLL, nên chỉ cần thêm `/d` là che được các lệnh sau:

| Rule | Lệnh bị che ở r4 |
|---|---|
| R1 | DLL có đường dẫn đầy đủ ở vị trí đáng ngờ, và `mshtml,RunHTMLApplication` |
| M3 | Nhánh `rundll32` gọi `mshtml` với `about:` |
| R3–R9 | Mọi hàm mà các rule này theo dõi |
| R14 | `rundll32.exe /d` không kèm DLL |

Lỗi này còn làm R15 báo nhầm: DLL hệ thống đã biết gọi kèm `/d` ở mức `medium` thay vì `low`.

Bản r5 bỏ công tắc trước khi tách lệnh, nên lệnh có `/d` cho cùng kết quả với lệnh không có. Test kiểm điều này trên 21 lệnh, mỗi lệnh với bốn cách viết: `/d`, `/D`, `/d` kèm tab, và `/d` lặp hai lần.

- **Kết quả trên dữ liệu đã biết không đổi:** 107/111 ca tấn công, 19/314 ca lành; vòng 5 vẫn 12/18 và 2/20. Không cảnh báo nào khác r4 trên cả 1.672 ca và tiến trình.
- **Chưa có ca tấn công thật nào chứng minh lợi ích của bản vá.** Trong log đã có, `/d` chỉ xuất hiện ở hai tác vụ của Windows (`acproxy.dll`, `srrstr.dll`). Bằng chứng hiện nay là unit test.
- Chưa tìm thấy tài liệu của Microsoft về `/d`. Detector bỏ mọi công tắc gồm dấu `/` và một chữ cái; các cách viết khác, ví dụ `/d` viết liền với tên DLL, chưa được thử trên Windows thật.
- Bản vá không áp dụng được cho công tắc `-sta`, vì lệnh đó không ghi tên DLL. [Bản r6](#bản-r6) thêm rule riêng cho nó.
- Bản r5 **chưa được chấm trên dữ liệu mới**.

## Bản r6

Bản r6 (24/12/2026) thêm R17, tổng cộng **27 rule**. [Bản khóa](../evaluation/detector-27-rules-r6/README.md)

**R17** báo mức `medium` khi `rundll32` nạp một đối tượng COM đã đăng ký, ví dụ `rundll32.exe -sta {B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}`. Lệnh kiểu này không ghi tên DLL, nên các rule dựa vào tên DLL không khớp. [LOLBAS](https://lolbas-project.github.io/lolbas/Binaries/Rundll32/) xếp nó vào T1218.011; [SigmaHQ](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_registered_com_objects.yml) và [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1546.015/T1546.015.md) xếp vào T1546.015, chiếm quyền đối tượng COM.

R17 nhận các cách viết mà nguồn công khai ghi là chạy được:

| Cách viết | Nguồn |
|---|---|
| `-sta {CLSID}` | LOLBAS, Atomic Red Team test 1 |
| `-sta "AtomicTest"`, dùng ProgID thay cho CLSID | LOLBAS, Atomic Red Team test 4 |
| `/sta {CLSID}` | [bohops](https://bohops.com/2018/06/28/abusing-com-registry-structure-clsid-localserver32-inprocserver32/) |
| `-stagggg {CLSID}`, có chữ thừa sau `sta` | bohops |

- **Dữ liệu đã biết chưa kiểm được R17.** Không tiến trình `rundll32` nào dùng `-sta`, ở cả ca tấn công lẫn ca lành, nên mọi số giống hệt r5: 107/111, 19/314, vòng 5 là 12/18 và 2/20. Bằng chứng hiện nay là unit test. Một log Splunk (EX3-S215) có script chứa lệnh `rundll32.exe -sta "AtomicTest"`, nhưng không ghi sự kiện tạo `rundll32`.
- **Có thể báo nhầm.** Trên một máy Windows 10, bohops thấy một đối tượng COM được đăng ký chạy bằng `rundll32.exe /sta {fcc2867c-69ea-4d85-8058-7c214e611c97}`. Khi Windows khởi động đối tượng này, R17 sẽ báo. CLSID đó không được miễn trừ, vì kẻ tấn công có thể chiếm chính nó.
- **Chưa bao gồm `-localserver {CLSID}`**, công tắc có tác dụng tương tự (Atomic Red Team test 3). [Bản r7](#bản-r7) ghi công tắc này ở mức `low`.
- **Độ trễ ngang r5.** Đo xen kẽ năm lần mỗi bản trên cùng máy, trung vị p95 của r6 là 3,4–4,1 ms, của r5 là 3,3–4,1 ms.
- Bản r6 **chưa được chấm trên dữ liệu mới**.

## Bản r7

Bản r7 (24/12/2026) vẫn có 27 rule, chỉ mở rộng R17. [Bản khóa](../evaluation/detector-27-rules-r7/README.md)

**R17 ghi thêm `rundll32 -localserver` ở mức `low`**, tức là có ghi lại nhưng không báo động. Công tắc này cũng nạp một đối tượng COM đã đăng ký mà không ghi tên DLL. R17 nhận CLSID có hoặc không có ngoặc nhọn, theo hai lệnh mẫu công khai:

- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1546.015/T1546.015.md) test 3: `rundll32.exe -localserver {B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}`
- [Hexacorn](https://www.hexacorn.com/blog/2020/02/13/run-lola-bin-run/): `rundll32.exe -localserver 01234567-0123-0123-0123-0123456789ab`

**Lý do chọn mức `low`:**

- **Windows cũng tự dùng công tắc này.** [Một ghi nhận trên Windows 10](https://tnzsw.blogspot.com/2019/09/windows-what-is-this-rundll32-instance.html) thấy `DllHost.exe` chạy `rundll32.exe -localserver 22d8c27b-47a1-48d1-ad08-7da7abd79617` bằng tài khoản SYSTEM. Người phân tích kết luận đó là hoạt động của Windows.
- **SigmaHQ loại trừ công tắc này** trong [một rule về đuôi DLL lạ](../baseline-sigma/rules/proc_creation_win_rundll32_uncommon_dll_extension.yml).
- **Khi viết r7, chưa đo được báo nhầm.** Dữ liệu của nhóm lúc đó không có lệnh nào dùng công tắc này.

**Cái giá:** nếu log chỉ có Event ID 1, một ca tấn công bằng `-localserver` không tạo cảnh báo. Khi Event ID 7 cho thấy `rundll32` nạp DLL không có chữ ký từ thư mục người dùng, R12 vẫn báo `high`; tình huống này đã có unit test. [Vòng 6](#vòng-6) gặp ba ca tấn công như vậy, và cả ba đều không có cảnh báo.

**Dữ liệu đã biết:** kết quả giống hệt r6, tức 107/111 ca tấn công và 19/314 ca báo nhầm, vòng 5 là 12/18 và 2/20. Sau đó r7 được chấm trên dữ liệu mới ở [vòng 6](#vòng-6), và [bản r8](#bản-r8) chỉ còn giữ mức `low` cho CLSID của Windows.

## Vòng 6

Vòng 6 (24/12/2026) chấm bản r7 một lần trên năm file log công khai [tìm được cho R17](../reports/source-search-r17-20261224/README.md): bốn log chạy Atomic Red Team và một log ngày thường. [Báo cáo đầy đủ](../reports/round6-20261224/README.md)

| | Kết quả | |
|---|---:|---|
| `-sta` thành cảnh báo `medium` | 3/3 | Cả ba là tấn công |
| `-localserver` được ghi ở mức `low` | 4/4 | Ba tấn công, một của Windows |
| Mẫu lệnh lành tính bị báo nhầm | **0/14** | Wilson 95%: 0–21,5%, **chưa đủ dữ liệu** để ghi "đạt" |

- **Ba lần tấn công bằng `-localserver` không có cảnh báo.** Bản r3 chỉ báo một trong sáu lần gọi tấn công, r7 báo ba.
- **Đây không phải Recall:** các log tấn công chạy Atomic Red Team, chính nguồn mà R17 dựa vào.
- **Log ngày thường còn hẹp:** một máy, chỉ có Event ID 1, 4 và 5, không có `mshta`. Nó chỉ thử được 14/27 rule, và 12/14 mẫu lệnh đã gặp ở các vòng trước.
- Điểm yếu với `-localserver` được sửa ở [bản r8](#bản-r8). [Hai cách đã cân nhắc](../reports/round6-20261224/README.md#ứng-viên-cho-bản-sau)

## Bản r8

Bản r8 (24/12/2026) vẫn có 27 rule, chỉ đổi mức của R17 với công tắc `-localserver`. [Bản khóa](../evaluation/detector-27-rules-r8/README.md)

| Lệnh | r7 | r8 |
|---|---|---|
| `rundll32 -localserver 22d8c27b-47a1-48d1-ad08-7da7abd79617` | `low` | `low` |
| `rundll32 -localserver` với CLSID hoặc ProgID khác | `low` | **`medium`** |
| `rundll32 -sta` với mọi CLSID hoặc ProgID | `medium` | `medium` |

**Vì sao chỉ giữ `low` cho một CLSID:** mọi lần gọi lành tính đã thấy đều dùng CLSID này. Đó là [một máy Windows 10](https://tnzsw.blogspot.com/2019/09/windows-what-is-this-rundll32-instance.html), log ngày thường của vòng 6, và [ngoại lệ trong rule của SigmaHQ và Elastic](../reports/source-search-r17-20261224/README.md). Rule không xét tiến trình cha, vì danh sách đó dễ thiếu: log cho thấy `DllHost.exe`, còn các ngoại lệ trên nhắc thêm `explorer.exe` và Office.

**Kết quả trên dữ liệu đã biết:**

| | r7 | r8 |
|---|---:|---:|
| Ca tấn công bắt được, các bộ đến vòng 5 | 107/111 | 107/111 |
| Ca lành tính bị báo nhầm, các bộ đến vòng 5 | 19/314 | 19/314 |
| Lần gọi tấn công có cảnh báo, vòng 6 | 3/6 | **6/6** |
| Tiến trình lành tính bị báo nhầm, vòng 6 | 0/147 | 0/147 |

- **6/6 không phải kết quả mới.** Điều kiện này được viết sau khi xem chính các log đó. Bản r8 sau đó đã được chấm trên dữ liệu mới ở [vòng 7](#vòng-7) và [vòng 8](#vòng-8).
- Các bộ đến vòng 5 không đổi kết quả nào, vì không lệnh nào trong đó dùng `-localserver`.

**Giới hạn:**

- **Kẻ tấn công có thể đổi hướng đúng CLSID của Windows trong registry.** Khi đó lệnh chỉ có mức `low`. R12 vẫn báo `high` nếu Event ID 7 cho thấy `rundll32` nạp DLL không có chữ ký từ thư mục người dùng.
- **Có thể báo nhầm** phần mềm lành tính dùng `-localserver` với CLSID của chính nó. Chưa gặp trường hợp nào, nhưng dữ liệu còn ít.

## Vòng 7

Vòng 7 (25/12/2026) chấm bản r8 một lần trên 228 file log Windows của SL300 (AInception Dataset, 220 máy Windows, 728 máy-ngày bình thường), so với bản r3 trên cùng dữ liệu. [Báo cáo đầy đủ](../reports/round7-20261224/README.md)

| Hạng mục | Kết quả (`r8`) | Wilson 95% | So với `r3` | Nhận định |
|---|---:|---|---|---|
| Ngày bình thường: mẫu lệnh bị báo nhầm | **0/8** (`0/357` tiến trình) | 0,0–32,4% | 0/8 | Mục tiêu ≤ 10%, **chưa đủ dữ liệu** |
| Ngày tấn công: mẫu lệnh `abuse` được bắt | **chưa đo được** | – | chưa đo được | 0 tiến trình `abuse` |
| Ngày tấn công: nền lành tính bị báo nhầm | **0/4** (`0/144` tiến trình) | 0,0–49,0% | 0/4 | Không có cảnh báo hay mức `low` |
| `mshta` lành tính | **chưa đo được** | – | chưa đo được | 0 tiến trình `mshta` trên 220 máy |

- Toàn bộ 501 tiến trình `rundll32` đều là tác vụ nền/DCOM chuẩn của Windows; `r8` và `r3` cho kết quả giống hệt nhau.
- 18 bản ghi có nhãn thô `malicious=1` của tác giả đều là tác vụ `svchost.exe` (`Schedule`) không khớp `attack_log`, nên được gán `benign`.

## Vòng 8

Vòng 8 (25/12/2026, Gói 8B) chấm bản r8 một lần trên 5 nguồn công khai mới (`R8-CERBERUS`, `R8-PROVCON`, `R8-DECEPTIONPRO`, `R8-THCRULL-MAL`, `R8-THCRULL-BEN` — 1.872 file/báo cáo, 179 tiến trình target), tách riêng nhóm Sysmon/EDR và nhóm CAPEv2. [Báo cáo đầy đủ](../reports/round8-20261225/README.md)

| Nhóm | Nhãn | Mẫu lệnh (`r8`) | Wilson 95% | Tiến trình (`r8`) | So với `r3` | Nhận định |
|---|---|---:|---|---:|---|---|
| Sysmon/EDR | `abuse` | **2/2** | 34,2–100,0% | 2/2 | 2/2 | Mục tiêu ≥ 85%, **chưa đủ dữ liệu** |
| Sysmon/EDR | `benign` | **2/9** (22,2%) | 6,3–54,7% | 4/26 | 2/9 | Mục tiêu ≤ 10%, **chưa đạt / chưa đủ dữ liệu** |
| Sysmon/EDR | `unclear` | 0/1 | 0,0–79,4% | 0/60 | 0/1 | Tham khảo (`wallpaper.exe`), không tính Recall/FP |
| CAPEv2 (cận dưới) | `abuse` | **2/2** | 34,2–100,0% | 5/5 | 2/2 | Mục tiêu ≥ 85%, **chưa đủ dữ liệu** |
| CAPEv2 | `benign` | **0/5** | 0,0–43,5% | 0/86 | 0/5 | Mục tiêu ≤ 10%, **chưa đủ dữ liệu** |

- **Hai ca báo nhầm mới thật ở Sysmon/EDR (cả hai đều chưa gặp ở vòng 1–7):** `R6` báo nhầm `rstrui.exe` → `shell32.dll,Control_RunDLL <guid>.clsid` (`R8-CERBERUS`, 2/2 tiến trình) và `R1` báo nhầm `MsiExec.exe` → `AppData\Local\Temp\MSI*.tmp,zzzzInvokeManagedCustomActionOutOfProc` của ScreenConnect (`R8-DECEPTIONPRO`, 2/2 tiến trình).
- `R8-THCRULL-BEN` (`MicroSIPPortable`) có ca lành `url.dll,FileProtocolHandler https://www.microsip.org/...` và **không bị báo nhầm**.
- Trong các rule ít bằng chứng (`M6–M10, R2, R7, R9, R10, R12, R13, R17`), chỉ **`M10`** có thêm 1 ca mới (`R8-CERBERUS`). `mshta` lành tính vẫn **chưa đo được** (`0` tiến trình).
- So với `r3`: không có khác biệt trên dữ liệu Vòng 8 (cùng 11 tiến trình cảnh báo: `7` `abuse`, `4` `benign`).

## Tổng hợp r8 trên toàn bộ mẫu cục bộ

Ngày 25/12/2026, `tools/scoreboard.py` được mở rộng để chấm lại toàn bộ các bộ cục bộ (VM + Vòng 1–8, `2.445` dòng kết quả) của bản `r8` đối chiếu với **bản khóa `26-rules` v1**, tách riêng dữ liệu đã dùng sửa rule và dữ liệu mới của `r8`. [Báo cáo tổng hợp](../reports/consolidated-r8-20261225/README.md)

| Nhóm dữ liệu | Vai trò | `abuse` (`r8`) | `26-rules` v1 | `benign` (`r8`) | `26-rules` v1 |
|---|---|---:|---:|---:|---:|
| VM + Vòng 1–4 (ca/file) | Đã dùng sửa rule | **107/111** (96,4%) | 105/111 | **19/314** (6,1%) | 24/314 |
| Nền sạch log tấn công / 7 máy Nextron | Đã dùng sửa rule | – | – | **0/371** / **1/94** | 0/371 / 66/94 |
| Vòng 5–6 (mẫu lệnh / tiến trình) | Đã dùng sửa rule | **16/22** (`433/460`) | 11/22 (`330/460`) | **2/23** (`45/475`) | 5/23 (`64/475`) |
| Vòng 7–8 (mẫu lệnh / tiến trình) | **Chưa dùng sửa rule (`r8`)** | **4/4** (`7/7`) | 3/4 (`6/7`) | **2/16** (`4/613`) | 2/16 (`4/613`) |

- `0` ca tấn công bị mất, `0` báo nhầm mới, `0` lệch giữa chế độ luồng và ngoại tuyến so với `26-rules` v1.
- Trên Vòng 7–8, `r8` bắt thêm `1` ca so với `26-rules` v1 (`R8-CERBERUS` `mshta.exe ...\Temp\readme.hta`) nhờ nhánh `M10` thêm ở `r2`.
- Toàn corpus hiện còn **2 rule có `0` ca tấn công thật** (`M8`, `R9`), và **8 rule** chỉ có 1–3 ca ở tập Dev (`M5`, `M6`, `M7`, `M9`, `R2`, `R7`, `R10`, `R16`).

## Hiệu năng và đánh đổi

- **Độ trễ:** p95 từ 2,4 đến 2,9 ms cho một lô có cảnh báo, tối đa 6.287 sự kiện. Chưa tính Event ID 7, 11 và độ trễ của Windows Event Log.
- **Chế độ luồng:** kết quả trùng chế độ offline ở cả ba mức nhiễu.
- **Lượng log:** trên 67 file log tấn công đã biết, chỉ Event ID 1 (7,7% số bản ghi) đã bắt 62/67 file, bằng khi dùng đủ bốn loại. Event ID 3, 7 và 11 tăng số file có từ hai rule trở lên, từ 31 lên 37. [Chi tiết](../reports/tradeoff-20261220/README.md)

## Giới hạn

- Vòng 3 chỉ có 10 file tấn công hợp lệ; ba file chỉ gồm lệnh đã gặp trước đó, bỏ chúng thì còn 6/7.
- Các ca benign v3–v5 là kịch bản dựng trong VM. Log lành của vòng 4, 5 và 6 lấy từ các bộ công khai, chủ yếu thu trong lab. Chưa bộ nào là hoạt động thật của một tổ chức.
- Người viết rule cũng gán nhãn và soạn ca benign. Điều kiện của R15 được viết khi đã biết nhóm quản trị từ xa.
- Ca tấn công và ca benign đến từ hai nguồn khác nhau, nên không ghép thành một Precision hay F1.
- Một số nhánh rule mới chỉ có unit test. File Sigma là bản tham khảo, chưa kiểm chứng trên SIEM.
- HTA chỉ hiện cửa sổ, không có hành vi khác, vẫn bị bỏ sót.
- Báo nhầm của `mshta` mới chỉ đo trên ca dựng trong VM. Chưa có nguồn công khai nào chứa `mshta` lành tính.

## Dữ liệu nào có trong repository

Repository chứa code, rule, test, quy trình, nhãn, hash và số liệu tổng hợp. Log thô, kết quả từng ca của các bộ tháng 12 và log của bên thứ ba **không được đưa lên**, vì chứa tên máy, tài khoản và SID hoặc thuộc nguồn khác. Danh sách file và commit nguồn nằm trong `selection.json` của từng vòng.

Tên tài khoản và tên máy trong các file đã công bố được thay bằng `LabUser` và `LAB-VM`. Do đó hash của vài file cấu hình như `tools/heldout5/benign.json` không còn khớp `freeze.txt`; hash của mã detector vẫn khớp. Khi chạy lại trong VM, thay `LabUser` bằng tài khoản thật của VM.

Vì vậy, từ bản clone có thể chạy lại unit test, tập 76 capture và detector trên log mẫu, nhưng không chấm lại được các vòng tháng 12 nếu chưa tải hoặc thu lại log.

```bash
python3 -m pytest -q
python3 tools/replay_rule_baseline.py
python3 -m detector.detect --input samples/sysmon-synthetic.jsonl
```
