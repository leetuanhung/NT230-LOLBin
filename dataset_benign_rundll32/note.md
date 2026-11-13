# Dataset hành vi bình thường của rundll32

Thu ngày 13/11/2026 · chỉ dùng dữ liệu đã công bố sẵn · không dựng máy ảo, không tự sinh hành vi

## 1. Mục đích và phạm vi

- Dùng để đo tỉ lệ báo nhầm của hai rule rundll32 (R1, R2) trên hành vi bình thường **có thật**, thay vì trên các ca bình thường tự dựng.
- Chỉ chương trình `rundll32.exe` (ATT&CK T1218.011). Không thu `mshta.exe`.
- Mọi event trong folder này là hành vi bình thường; nhãn đến từ cách sinh ra dữ liệu gốc, không đến từ cảnh báo của detector.

## 2. Hai nguồn được lấy

**Nextron evtx-baseline, bản v0.8.5** — nguồn benign chính

- Trang nguồn: https://github.com/NextronSystems/evtx-baseline · giấy phép Apache-2.0.
- Bản chất: nhật ký Windows thu trên máy **chỉ chạy phần mềm lành** — cài vài bộ cài đặt và tương tác người dùng cơ bản, không có bước tấn công nào trong toàn bộ phiên thu. Chính tác giả công bố nó để đo báo nhầm cho rule Sigma.
- Bảy máy: Windows 7 x86, Windows 10 client, Windows 11 client (hai bản, 2022 và 2023), Windows Server 2022 độc lập, Server 2022 làm domain controller, Server 2022 trên Azure.
- Sysmon ở đây chạy cấu hình `sysmonconfig-trace.xml`, có ghi cả tạo tiến trình lẫn kết nối mạng.
- Bảy tệp nén tải từ release, mã băm SHA-256 và kích thước từng tệp ghi trong `manifest.json`.

**SOCBED, bộ dữ liệu đánh giá ACSAC 2021** — nguồn nền

- Trang nguồn: https://github.com/fkie-cad/socbed-eval-acsac-2021 · giấy phép MIT, Fraunhofer FKIE. Bản địa phương: `external/socbed-eval-acsac-2021/dataset.zip`.
- Lấy hai nhóm `host1_bestpractice` và `host2_bestpractice`, mỗi nhóm 10 lượt mô phỏng, tổng 20 lượt.
- Hai nhóm cấu hình log còn lại bị loại vì **không bật Sysmon** — chúng chỉ có nhật ký Security và PowerShell, nên không có dòng lệnh đầy đủ.
- Vì sao phần rundll32 ở đây dùng được làm hành vi bình thường, dù bộ dữ liệu có cả tấn công:
  - Chuỗi tấn công của SOCBED gồm khai thác SQL injection, phát tán qua thư và USB, tải và chạy meterpreter, mimikatz, trích mật khẩu băm, chụp màn hình, đổi hình nền, rút dữ liệu, ghi khóa tự khởi động. Đọc toàn bộ 20 nhật ký attack console: **không bước nào gọi rundll32**.
  - Toàn bộ event rundll32 thu được đều có tiến trình cha là tiến trình hệ thống (`svchost.exe`, `ie4uinit.exe`), không có cha nào thuộc chuỗi tấn công.

## 3. Định dạng

- `logs/` chứa 27 tệp JSONL; mỗi dòng là một event, các trường đúng theo bảng telemetry của ghi chú đồ án.
- Bản ghi tạo tiến trình giữ: `EventID`, `UtcTime`, `Computer`, `ProcessGuid`, `Image`, `OriginalFileName`, `CommandLine`, `IntegrityLevel`, `ParentProcessGuid`, `ParentImage`, `ParentCommandLine`.
- Bản ghi kết nối mạng giữ: `EventID`, `UtcTime`, `Computer`, `ProcessGuid`, `Image`, `Initiated`, `Protocol`, `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `DestinationHostname`.
- Ba loại event được giữ lại: tạo tiến trình mà chương trình chạy là `rundll32.exe`; tạo tiến trình mà **cha** là `rundll32.exe`; kết nối mạng do `rundll32.exe` tạo. Không giữ loại event khác.
- Một tệp là một đơn vị chạy: một lượt mô phỏng SOCBED, hoặc một máy baseline. Giữ ranh giới này để một lượt nhiều event vẫn tính một kết quả.
- Nhãn và nguồn gốc nằm trong `manifest.json`, **không nằm trong event**. Detector đọc `logs/`, không đọc `manifest.json`.

## 4. Thu được bao nhiêu

- 27 tệp, 1.289 event: 1.251 bản ghi tạo tiến trình rundll32, 15 bản ghi tiến trình con của rundll32, 23 bản ghi kết nối mạng.
- Chia theo nguồn: SOCBED 1.194 event trên 20 lượt; Nextron 95 event trên 7 máy.
- 84 dòng lệnh phân biệt, 15 tên máy, khoảng thời gian từ 16/06/2021 đến 06/11/2023.
- Tiến trình cha: `svchost.exe` 983 lần, `ie4uinit.exe` 200, `msiexec.exe` 66, `CompatTelRunner.exe` 1, `explorer.exe` 1.
- Mức toàn vẹn: Medium 603, High 370, System 158, Low 120.
- 23/23 kết nối mạng và 15/15 tiến trình con đều nối được về một tiến trình rundll32 có trong tập, theo cặp tên máy và mã định danh tiến trình. Nghĩa là các đặc trưng cần ghép hai event — có con, con sinh nhanh hay chậm, có kết nối mạng — đều đo được trên bộ này.
- Không event nào thiếu dòng lệnh, dòng lệnh cha, tiến trình cha, mã định danh tiến trình, tên tệp gốc, mức toàn vẹn, tên máy hay mốc thời gian.

## 5. Nhánh rule nào đã có hành vi bình thường đi qua

- **Gọi hàm xuất bằng số thứ tự** — 53 event, đều là `EDGEHTML.dll` gọi `#133` hoặc `#141` do `svchost.exe` khởi chạy. Nhánh này của R1 giờ có đối chứng bình thường thật.
- **Tệp mục tiêu có phần mở rộng không phải `.dll`** — 66 event, tất cả là custom action của bộ cài Avira: `msiexec.exe` gọi rundll32 lên một DLL tạm trong `C:\Windows\Installer` mang tên `.tmp`. Đây là ca gây áp lực mạnh nhất cho đặc trưng "phần mở rộng lạ".
- **Đối số là tệp trong thư mục người dùng** — 1 event thật: `explorer.exe` gọi `shell32.dll,OpenAs_RunDLL` lên một tệp `.msu` trong thư mục Downloads. Một event nữa khớp từ khóa chỉ vì tên custom action chứa chữ "AppData", không phải vì đường dẫn; không tính là đối chứng.
- **Kết nối ra địa chỉ công cộng** — 23 event tới ba địa chỉ Azure (`20.49.150.241`, `51.124.78.146`, `20.73.194.208`), đều cổng 443, đều do rundll32 **có đối số** tạo ra.
- Nhánh còn trống, không có event nào: script nhúng thẳng trong dòng lệnh; địa chỉ web trong dòng lệnh; đường dẫn UNC; DLL/CPL/OCX nằm trong thư mục người dùng ghi được; rundll32 chạy không đối số.
- Hệ quả trực tiếp: **rule tương quan R2 vẫn chưa đo được** trên bộ này, vì nó cần đúng tổ hợp không đối số cộng kết nối ra ngoài, và tổ hợp đó không xuất hiện trong hành vi bình thường đã công bố.

## 6. Nguồn đã xét và vì sao không lấy

- **OTRF/Security-Datasets** (MIT): rà toàn bộ 733 tệp trong repo, không có nhóm nào là dữ liệu lành hay dữ liệu nền; mỗi bộ là một lượt tấn công, nên event ngoài bước tấn công không có nhãn theo từng event.
- **splunk/attack_data** (Apache-2.0) và **sbousseaden/EVTX-ATTACK-SAMPLES** (GPL-3.0): là dữ liệu tấn công, trong đó có cả ca lạm dụng chính rundll32. Đưa vào tập bình thường là tự làm bẩn nhãn.
- **bazz-066/cerberus-trace** (Apache-2.0): có cột nhãn lành/độc hẳn hoi, nhưng **không có cột dòng lệnh** — mà R1 sống bằng dòng lệnh, nên bộ này không trả lời được câu hỏi nào của đồ án.
- **fkie-cad/amides** (GPL-3.0): có corpus dòng lệnh lành, nhưng sinh từ chính SOCBED và chỉ còn chuỗi dòng lệnh, mất tiến trình cha lẫn kết nối mạng. Trùng nguồn, thiếu trường.
- **DARPA OpTC**: nhiều hành vi bình thường nhất trong các bộ công khai, nhưng đã bị tiền xử lý thành dạng đồ thị, không còn là bản ghi Sysmon gốc nên không khớp định dạng đầu vào.

## 7. Giới hạn phải nói rõ khi dùng bộ này

- **Phân phối lệch nặng.** Một dòng lệnh duy nhất (`AppXDeploymentExtensions.OneCore.dll,ShellRefresh`) chiếm 786 trên 1.251 event, tức gần 63%; dòng thứ hai chiếm 16%. Đếm báo nhầm theo từng event sẽ bị con số này chi phối. Nên báo theo dòng lệnh phân biệt và theo từng nhánh rule.
- **Đây là máy phòng thí nghiệm và máy mẫu, không phải máy người dùng trong doanh nghiệp thật.** Tỉ lệ báo nhầm đo trên bộ này là chỉ số nội bộ, không suy rộng ra môi trường thật.
- **Hai nguồn có phân phối khác hẳn nhau** (một nguồn là mô phỏng người dùng lặp 20 lượt, một nguồn là cài phần mềm trên 7 máy). Nên báo kết quả riêng từng nguồn trước khi gộp.
- **Dữ liệu thuộc giai đoạn 2021–2023**, trên Windows 7, 10, 11 và Server 2022. Hành vi rundll32 của bản Windows mới hơn có thể khác.
- **Không có hành vi bình thường cho ba nhánh còn trống ở mục 5.** Chưa có dữ liệu thì phần báo cáo tương ứng phải ghi là chưa đo được, không ghi là không báo nhầm.

## 8. Cách tái tạo

- Tải bảy tệp nén từ release v0.8.5 của evtx-baseline, chỉ giải nén kênh Sysmon trong mỗi tệp; đối chiếu SHA-256 với `manifest.json` trước khi dùng.
- SOCBED lấy từ `dataset.zip` trong repo địa phương; SHA-256 cũng ghi trong `manifest.json`.
- Đọc nhật ký EVTX bằng `python-evtx` 0.8.1 trong môi trường Python riêng. Để không phải dựng XML cho cả nhật ký, mỗi khối 64 KB được lọc trước bằng cách tìm chuỗi `rundll32` dạng UTF-16; chỉ khối có chuỗi đó mới được phân tích. Khối trong EVTX tự chứa bảng chuỗi riêng nên phép lọc này không bỏ sót.
- SOCBED đọc từ trường `message` của winlogbeat, nơi giữ đủ các trường Sysmon; tên máy lấy từ `winlog.computer_name`.
- Ba script dùng để trích và lắp bộ dữ liệu nằm trong `tools/`.
