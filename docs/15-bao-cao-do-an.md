# Phát hiện lạm dụng LOLBins: mshta.exe và rundll32.exe từ telemetry Sysmon

> **Trạng thái:** bản nháp báo cáo đồ án, cập nhật 20/12/2026 cho bản detector 26 rule, tổng hợp từ tài liệu và số liệu trong chính repository này. Các ô `[Điền ...]` là chỗ cần người dùng bổ sung, không phải nội dung đã có. Mọi con số trong báo cáo đều lấy từ file nguồn được ghi ngay dưới bảng hoặc trong câu.

## Thông tin đồ án

| Hạng mục | Nội dung |
|---|---|
| Trường / Khoa | [Điền tên trường] — [Điền tên khoa] |
| Giảng viên hướng dẫn | [Điền họ tên GVHD] |
| Sinh viên thực hiện | [Điền họ tên sinh viên] — MSSV [Điền MSSV] |
| Lớp / Niên khóa | [Điền lớp] — [Điền niên khóa] |
| Năm học | [Điền năm học] |
| Mã đề tài | LOLBins Abuse Detection (nhóm T1218) |

## Tóm tắt

Báo cáo trình bày một quy trình phát hiện lạm dụng hai binary hợp pháp của Windows là `mshta.exe` (MITRE ATT&CK T1218.005) và `rundll32.exe` (T1218.011), dựa trên telemetry Sysmon thu trong máy ảo có snapshot. Nhóm xây dựng **26 rule** giải thích được, gồm M1–M10 cho Mshta và R1–R16 cho Rundll32. Các rule dùng bốn loại sự kiện: tạo tiến trình, kết nối mạng, nạp DLL và tạo file. Detector chạy ở ba chế độ: ngoại tuyến trên file JSONL, theo luồng có giữ ngữ cảnh, và đọc trực tiếp kênh Sysmon trong Windows VM.

Trên tập phát triển 76 capture (34 mô phỏng, 42 benign), bản hiện tại đạt TP 34, FP 0, TN 42, FN 0. Tập này đã được dùng để điều chỉnh rule nên con số đó không đo khả năng tổng quát hóa. Bộ held-out v2, thu sau khi đóng băng một bản 12 rule trước đó, cho TP 4, FP 1, TN 5, FN 0 trên 10 ca hợp lệ. Vì chỉ có 4 ca tấn công, khoảng tin cậy 95% của Recall là 51–100%. Trên 110 ca benign mở rộng, bản hiện tại báo nhầm 4 ca (3,64%); bộ này đã được xem khi chỉnh rule.

Đối chiếu với ATT&CK v20.1, detector phủ phần lớn hành vi được mô tả của T1218.005 và T1218.011 ở mức logic rule. Trên phần benign của held-out v3, thu sau khi đóng băng bản 21 rule, FPR là **18,37%** (9/49; khoảng tin cậy 95%: 9,98–31,36%), **không đạt mục tiêu 10%**. Trên 39 file log tấn công công khai, bản 21 rule bắt 30 (Recall 76,9%).

Sau đó nhóm lặp lại hai vòng: sửa rule, khóa detector, rồi chấm một lần trên dữ liệu mới. Bản 23 rule bắt 15/18 file log tấn công và báo nhầm 12/50 ca lành tính. **Bản cuối 26 rule bắt 9/10 file log tấn công mới** (90%; khoảng tin cậy 95%: 59,6–98,2%) và **báo nhầm 8/50 ca lành tính mới** (16%; 8,3–28,5%), trong đó 0/25 ca thường ngày. Mẫu tấn công còn nhỏ nên chưa khẳng định được mục tiêu Recall 85%, và FPR vẫn **chưa đạt** mục tiêu 10%. Các giới hạn khác là một số rule chưa có ca thật, hướng Logistic Regression mới dừng ở thiết kế, và các file Sigma chưa được kiểm chứng trên backend SIEM.

---

## Chương 1 — Mở đầu

### 1.1. Bối cảnh

LOLBin (Living Off the Land Binary) là các chương trình hợp pháp có sẵn trong Windows nhưng có thể bị lạm dụng để thực thi, dàn xếp tải payload hoặc né tránh phát hiện dựa trên chữ ký tệp. Vì binary là thành phần hệ thống, việc chỉ thấy `mshta.exe` hay `rundll32.exe` xuất hiện không đủ kết luận có tấn công. Giá trị phát hiện nằm ở ngữ cảnh: tổ hợp binary, tham số, tiến trình cha, chuỗi tiến trình con và kết nối mạng đi kèm.

Đề bài gốc (lưu tại [docs/00-de-bai-goc.md](00-de-bai-goc.md)) yêu cầu chọn hai LOLBin, tạo tối thiểu ba kịch bản quản trị lành tính và ba PoC/biến thể có kiểm soát, thu process và network telemetry, áp dụng detector bằng rule hoặc machine learning, rồi đánh giá bằng TP, FP, FN, TN, Precision, Recall, F1 và FPR.

### 1.2. Mục tiêu

Mục tiêu của đồ án gồm bốn phần. Thứ nhất, xây dựng dataset telemetry có nhãn độc lập với detector, lưu đầy đủ process tree, command line và quan hệ parent–child. Thứ hai, thiết kế detector rule baseline giải thích được, không phụ thuộc vào tên marker hay mã run. Thứ ba, đánh giá định lượng trước và sau khi giảm false positive, đồng thời kiểm tra chế độ xử lý luồng. Thứ tư, đóng gói công cụ và hướng dẫn để người khác tái lập trên cùng dữ liệu.

### 1.3. Phạm vi và nguyên tắc an toàn

Toàn bộ thí nghiệm chỉ diễn ra trong Windows VM do nhóm kiểm soát, có snapshot và rollback. Marker dùng trong mô phỏng là vô hại; không có payload phá hoại, C2 Internet, đánh cắp thông tin xác thực, exfiltration, persistence ngoài phạm vi hay phát tán mẫu. Nguyên tắc này được ghi tại [SAFETY.md](../SAFETY.md) và nhắc lại trong [docs/06-threat-model.md](06-threat-model.md). Báo cáo không mô tả lệnh tấn công cụ thể; phần thực thi chỉ dừng ở mức mô tả thiết kế và bằng chứng.

### 1.4. Đóng góp

Đóng góp thực nghiệm gồm: bộ 76 capture có SHA-256 trong manifest đánh giá; hai bộ held-out và một bộ 123 ca benign mở rộng thu bằng detector đóng băng; 26 rule Python có unit test; các vòng điều chỉnh rule có phân tích nguyên nhân false positive; phép so sánh với rule SigmaHQ; bảng đối chiếu với MITRE ATT&CK; bộ xử lý luồng giữ ngữ cảnh theo GUID với cửa sổ tương quan; công cụ replay và benchmark tái lập bảng kết quả; hai ca kiểm thử trong VM (Alert Demo và Detector ON OFF). Đóng góp phương pháp là cách tách ba lớp dữ liệu (telemetry gốc, kết quả detector, journal ground truth) để tránh rò rỉ nhãn vào quyết định cảnh báo.

### 1.5. Cấu trúc báo cáo

Chương 2 trình bày cơ sở lý thuyết về LOLBin và các lớp phát hiện. Chương 3 mô tả phương pháp, kiến trúc pipeline và định nghĩa chỉ số. Chương 4 trình bày thiết kế thực nghiệm và dataset. Chương 5 mô tả detector và 26 rule. Chương 6 tổng hợp kết quả đánh giá. Chương 7 trình bày kiểm thử và tái lập. Chương 8 nêu hạn chế và hướng phát triển. Chương 9 kết luận. Phụ lục A–D chứa bảng run_id, lệnh tái lập, checklist an toàn và bảng đối chiếu nguồn số liệu.

---

## Chương 2 — Cơ sở lý thuyết

### 2.1. LOLBin và bài toán phát hiện

LOLBin không phải malware; chúng là công cụ hợp pháp bị dùng sai. Hệ quả là mọi rule chỉ dựa trên tên binary sẽ tạo false positive lớn trong môi trường thật, nơi quản trị viên hợp pháp cũng gọi các binary này. Tài liệu [docs/05-the-gioi-detect-lolbins.md](05-the-gioi-detect-lolbins.md) tổng hợp bốn lớp phát hiện thường gặp: luật theo command line, luật theo quan hệ parent–child, tương quan process với network, và lớp bổ sung identity/prevalence/investigation. Báo cáo này ánh xạ ba lớp đầu vào detector, còn lớp thứ tư được dùng khi phân tích false positive.

Cần phân biệt *detection* và *prevention*. Detection ghi nhận, cảnh báo để analyst điều tra; prevention chặn bằng policy như Application Control hay ASR. Báo cáo không tuyên bố rule có khả năng chặn.

### 2.2. mshta.exe

`mshta.exe` là trình chạy Microsoft HTML Application (HTA): một tệp HTML kèm script (VBScript/JScript) được thực thi như ứng dụng. Các dấu hiệu ngữ cảnh thường dùng để phân biệt dùng hợp pháp và lạm dụng gồm: tham số chứa URL hoặc UNC, script inline (`javascript:`, `vbscript:`), HTA ở vùng người dùng ghi được, tiến trình con bất thường (CMD, PowerShell, `rundll32`, `regsvr32`), giao thức `about:` chứa script, hoặc tham số `-Embedding`/`/Embedding` liên quan COM activation. Trong đồ án, các dấu hiệu này được cài đặt thành M1–M8 (Chương 5).

### 2.3. rundll32.exe

`rundll32.exe` gọi một hàm export trong DLL theo cú pháp `rundll32 <dll>,<export> <args>`; export có thể viết bằng tên hoặc bằng số thứ tự (`#141`). Lạm dụng thường lợi dụng các cặp DLL/export hợp pháp có sẵn (ví dụ nhóm `url.dll`, `pcwutl.dll`, `zipfldr.dll`, `shell32.dll`, `desk.cpl`, cài đặt INF qua `advpack`/`setupapi`, ClickOnce qua `dfshim.dll`, hoặc ghi bộ nhớ tiến trình qua `comsvcs.dll`) để mở tệp, chạy script hoặc tải nội dung. Detector của đồ án cài đặt R1–R13 cho các nhóm hành vi này, đồng thời thêm R2 tương quan với kết nối mạng.

### 2.4. Ánh xạ MITRE ATT&CK

`mshta.exe` thuộc T1218.005 (Mshta) và `rundll32.exe` thuộc T1218.011 (Rundll32), cùng nhóm *System Binary Proxy Execution*. Theo ATT&CK v20.1 (truy cập ngày 19/12/2026), cả hai thuộc tactic Stealth (TA0005). Ánh xạ này chỉ đúng theo hành vi, không đúng cho mọi lần chạy hợp pháp; [docs/00-de-bai-goc.md](00-de-bai-goc.md) nhắc rõ điều này. Vì vậy detector không cảnh báo theo tên binary mà theo tổ hợp bằng chứng. Mức phủ từng hành vi được trình bày ở mục 6.12.

### 2.5. Từ rule sang machine learning

Ba họ phương pháp phát hiện là rule, anomaly và supervised learning. Rule dễ giải thích, nhanh triển khai, nhưng phụ thuộc người viết và dễ bỏ sót biến thể. Anomaly (Isolation Forest, LOF, One-Class SVM) không cần nhãn nhưng khó giải thích và thường nhiều false positive. Supervised (Logistic Regression) tận dụng nhãn scenario nhưng dễ overfit nếu tập nhỏ và phải chia train/test đúng. Tài liệu [docs/10-ghi-chu-tong-quan-do-an.md](10-ghi-chu-tong-quan-do-an.md) chọn rule baseline trước, dự kiến Logistic Regression trên cùng bộ feature; trạng thái hiện tại của phần ML được nêu ở Chương 8.

---

## Chương 3 — Phương pháp và kiến trúc

### 3.1. Nguyên tắc thiết kế

Ba nguyên tắc chi phối toàn bộ quy trình. Một là **nhãn độc lập**: nhãn `benign` hoặc `simulated_abuse` đến từ thiết kế scenario và bằng chứng chạy, không lấy cảnh báo của detector làm ground truth. Hai là **không rò rỉ nhãn**: detector không đọc `label`, `run_id`, tên marker hay tên thư mục để quyết định. Ba là **tách lớp dữ liệu**: telemetry gốc, kết quả detector, và journal thí nghiệm là ba loại tệp riêng, không trộn.

### 3.2. Telemetry đầu vào

Nguồn chính là Sysmon. Event ID 1 (process creation) cung cấp `UtcTime`, `Computer`, `ProcessGuid`, `Image`, `OriginalFileName`, `CommandLine`, `IntegrityLevel`, `ParentProcessGuid`, `ParentImage`, `ParentCommandLine`. Event ID 3 (network connection) cung cấp `UtcTime`, `Computer`, `ProcessGuid`, `Image`, `Initiated`, `Protocol`, `SourceIp/Port`, `DestinationIp/Port`, `DestinationHostname`. `ProcessGuid` ổn định hơn PID nên được dùng làm khóa nối sự kiện cha–con và sự kiện mạng. Event ID 7 (image load) cung cấp `ImageLoaded`, `Signed` và `SignatureStatus`; Event ID 11 (file create) cung cấp `TargetFilename`. Event ID 22 (DNS query) cung cấp `QueryName`, chỉ dùng làm bằng chứng kèm theo. Event ID 3 mặc định tắt trong nhiều cấu hình Sysmon; vì thế không thấy EID 3 không đồng nghĩa không có kết nối, và detector ghi rõ trường thiếu thay vì suy diễn (xem [docs/10-ghi-chu-tong-quan-do-an.md](10-ghi-chu-tong-quan-do-an.md) mục 5).

### 3.3. Pipeline và sơ đồ kiến trúc

Pipeline chuẩn gồm: scenario có nhãn → chạy trong VM → Sysmon ghi EID 1, 3, 7, 11 → xuất JSONL → detector đọc telemetry và sinh alert → evaluator đối chiếu journal để gán TP/TN/FP/FN. Sơ đồ dưới đây mô tả kiến trúc này cùng ranh giới an toàn của lab.

```mermaid
flowchart LR
    A["Scenario có nhãn<br/>benign hoặc simulated_abuse"] --> B["Windows VM<br/>snapshot và rollback"]
    B --> C["Sysmon<br/>Event ID 1, 3, 7, 11, 22"]
    C --> D["Xuất JSONL<br/>RUN_ID-sysmon.jsonl"]
    D --> E["Detector<br/>offline, stream hoặc live"]
    E --> F["Kết quả<br/>features, alerts, status"]
    F --> G["Evaluator<br/>so khớp journal"]
    J["Journal ground truth<br/>do người vận hành xác nhận"] --> G
    G --> H["TP, FP, FN, TN<br/>P, R, F1, FPR"]
    style A fill:#eef,stroke:#446
    style J fill:#efe,stroke:#363
```

*Sơ đồ 3.1 — Kiến trúc pipeline. Nguồn: [docs/02-phuong-phap-va-kien-truc.md](02-phuong-phap-va-kien-truc.md) và [docs/11-quy-trinh-thu-log-detect-evaluate.md](11-quy-trinh-thu-log-detect-evaluate.md) mục 1–2.*

### 3.4. Đơn vị dữ liệu và gán nhãn

Bốn mức định danh được dùng: `scenario_id` (một kiểu hành vi), `variant_id` (biến thể có chủ đích), `run_id` (một lần chạy) và process event/subtree (telemetry của run). Mỗi kịch bản mô phỏng được đánh giá bằng đúng một capture đại diện; một lượt benign Rundll32 được tính theo từng file capture. Cách đếm này được chốt trong [docs/12-ket-qua-danh-gia-rule.md](12-ket-qua-danh-gia-rule.md) mục "Bộ dữ liệu và cách đếm", và là cơ sở để mọi bảng ở Chương 6 cộng đúng 76 đơn vị.

Nhãn `simulated_abuse` không đồng nghĩa malware thật. Với Mshta, nhãn benign dựa trên chức năng HTA đã kiểm tra; với Rundll32, các tiến trình chọn từ SOCBED được xem là benign theo nhật ký thí nghiệm và ngữ cảnh, nhưng bộ dữ liệu gốc không cung cấp nhãn xác nhận cho từng tiến trình. Đây là điểm cần nêu khi diễn giải kết quả.

### 3.5. Định nghĩa chỉ số

Với mỗi đơn vị: TP là kịch bản mô phỏng có ít nhất một cảnh báo trên tiến trình mục tiêu hoặc hậu duệ nối bằng `Computer`, `ProcessGuid` và `ParentProcessGuid`; FN là không có cảnh báo liên quan; FP là lượt benign có ít nhất một tiến trình mục tiêu bị cảnh báo; TN là không bị cảnh báo. Công thức: Precision = TP/(TP+FP), Recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN), FPR = FP/(FP+TN). Nguồn định nghĩa tham chiếu scikit-learn, ghi tại docs/02. Khi mẫu số bằng 0, báo cáo ghi "không xác định" thay vì ngầm coi là kết quả tốt.

### 3.6. Công cụ

Detector và evaluator viết bằng Python chuẩn, không cần thư viện ngoài ở chế độ offline. Bộ công cụ gồm `tools/capture-run.ps1` và `tools/export-sysmon.ps1` (thu log trong VM), `tools/review_run.py` (rà event và GUID trước khi gán nhãn), `tools/vm_lab.py` (tự chạy scenario qua QEMU Guest Agent), `tools/atomic_vm_lab.py` (chạy một Atomic test local-only trong allowlist), `tools/replay_rule_baseline.py` (tái lập bảng trước/sau), `tools/benchmark_stream.py` (đối chiếu offline và stream), `tools/summarize_runs.py` (tổng hợp nhiều run). Mỗi `run_id` chỉ dùng một lần và công cụ từ chối ghi đè run cũ.

---

## Chương 4 — Thiết kế thực nghiệm

### 4.1. Môi trường lab

Lab dùng Windows 10/11 VM tên `Win11-Malware` với ba mốc snapshot ban đầu: `01-clean-windows`, `02-sysmon-installed`, `03-scenario-ready` (chi tiết trong [docs/11-quy-trinh-thu-log-detect-evaluate.md](11-quy-trinh-thu-log-detect-evaluate.md) mục 2). Sysmon được cấu hình ghi Event ID 1, và Event ID 3 được bật khi cần kiểm tra R2. Các bộ thu tháng 12 dùng snapshot `06` (held-out v1), `07` (held-out v2) và `08` (benign mở rộng); ở ba snapshot này Event ID 3 **không được ghi** (mục 4.5). Cấu hình mới có đủ bốn loại sự kiện là [sysmon-lab-config.xml](../tools/sysmon-lab-config.xml); Sysmon 15.22 trong VM đã chấp nhận cấu hình này và phần benign của held-out v3 được thu bằng nó (snapshot `09`). VM không chứa dữ liệu thật; mạng được kiểm soát, chỉ dùng dịch vụ nội bộ. Sơ đồ quy trình thu thập dưới đây mô tả thứ tự thao tác và các điểm kiểm tra an toàn.

```mermaid
flowchart TD
    S1["Snapshot 01-clean-windows"] --> S2["Cài Sysmon<br/>ghi Event ID 1 và 3"]
    S2 --> S3["Snapshot 02-sysmon-installed"]
    S3 --> S4["Snapshot 03-scenario-ready"]
    S4 --> T1["capture-run.ps1<br/>RunId, Label, Description"]
    T1 --> T2{"Thực hiện đúng<br/>một scenario"}
    T2 -->|"benign"| T3["Hành vi quản trị hợp lệ"]
    T2 -->|"simulated_abuse"| T4["Marker vô hại<br/>trong VM"]
    T3 --> T5["export-sysmon.ps1<br/>xuất JSONL theo cửa sổ thời gian"]
    T4 --> T5
    T5 --> T6["Chuyển về host<br/>review_run.py"]
    T6 --> T7["Journal ground truth<br/>xác nhận sau review"]
    T7 --> T8["Detector và evaluator"]
    T8 --> T9["Rollback snapshot<br/>trước lượt kế tiếp"]
```

*Sơ đồ 4.1 — Quy trình thu thập và rollback. Nguồn: docs/11 mục 2–8, 11; [detector/README.md](../detector/README.md).*

### 4.2. Thiết kế benign

Nguyên tắc là thu benign trước để hiểu hành vi bình thường, tránh viết rule kiểu "thấy mshta/rundll32 là báo động" ([docs/09-viec-can-lam-tiep-theo.md](09-viec-can-lam-tiep-theo.md) mốc 3). Hai tập benign được dùng:

| Nhóm | Số capture | Nguồn | Ghi chú |
|---|---:|---|---|
| Rundll32 — Nextron | 7 | NextronSystems/evtx-baseline (Apache-2.0) | Log nền Windows client/server |
| Rundll32 — SOCBED | 20 | fkie-cad/socbed-eval-acsac-2021 (MIT) | Nhãn benign theo ngữ cảnh, không có nhãn xác nhận từng tiến trình |
| Mshta — HTA cục bộ | 12 | Nhóm tự thu trong VM | Mở HTA lành tính từ đĩa |
| Mshta — HTTP loopback | 3 | Nhóm tự thu trong VM | HTA lành tính qua HTTP loopback |

*Bảng 4.1 — Thành phần benign. Nguồn: [docs/12-ket-qua-danh-gia-rule.md](12-ket-qua-danh-gia-rule.md) mục "Bộ dữ liệu và cách đếm"; [README.md](../README.md) mục "Dữ liệu và quyền riêng tư".*

### 4.3. Thiết kế mô phỏng

Có 26 PoC gốc: 16 cho Rundll32 và 10 cho Mshta, chủ yếu dựa trên catalog Atomic Red Team nhưng chỉ chạy trong allowlist local-only. Mỗi PoC được thiết kế để tạo một chuỗi tiến trình quan sát được, với marker vô hại xác nhận thực thi. Chỉ tiêu đề và mục đích của PoC được mô tả trong báo cáo; lệnh cụ thể không đưa vào tài liệu công khai.

Bên cạnh PoC, tám biến thể có kiểm soát kiểm tra độ bền của rule trước thay đổi nhỏ:

| Binary | run_id | Thay đổi so với lượt đối chứng | Cảnh báo trước → sau |
|---|---|---|---|
| Rundll32 | `VAR-R7-ORD-01` | Gọi export bằng ordinal thay tên hàm | R1 → R1 |
| Rundll32 | `VAR-R1-NAME-01` | Đổi tên module, giữ nội dung và thư mục | R1 → R1 |
| Rundll32 | `VAR-R3-PATH-01` | Đổi thư mục module, cả hai đều user-writable | R1 → R1 |
| Rundll32 | `VAR-R8-PARENT-01` | Đổi tiến trình cha từ CMD sang PowerShell | R1 → R1 |
| Mshta | `VAR-M-H1-NAME-01` | Đổi tên tệp HTA, giữ nội dung | M1 + M2 → M2 trên CMD con |
| Mshta | `VAR-M-H2-PATH-01` | Đổi thư mục chứa HTA | M1 + M2 → M2 trên CMD con |
| Mshta | `VAR-M-H3-PARENT-01` | Đổi tiến trình cha từ PowerShell sang CMD | M1 + M2 → M2 trên CMD con |
| Mshta | `VAR-M-H4A-API-01` | Đổi API mở tiến trình con từ `Run` sang `ShellExecute` | M1 + M2 → M2 trên CMD con |

*Bảng 4.2 — Tám biến thể. Nguồn: docs/12 mục "Biến thể đã đánh giá"; manifest đánh giá.*

### 4.4. Tập đánh giá 76 capture

Tập đánh giá cuối cùng gồm 76 capture, được liệt kê đầy đủ trong [evaluation/baseline-76-v1/manifest.json](../evaluation/baseline-76-v1/manifest.json) với SHA-256 của từng file (tính sau khi chuẩn hóa CRLF thành LF). Cấu trúc:

| Nhóm | Mô phỏng | Benign | Tổng |
|---|---:|---:|---:|
| Rundll32 | 16 PoC + 4 biến thể = 20 | 27 | 47 |
| Mshta | 10 PoC + 4 biến thể = 14 | 15 | 29 |
| **Tổng** | **34** | **42** | **76** |

*Bảng 4.3 — Thành phần 76 capture. Nguồn: docs/12; manifest (trường `cases`, tổng 76).*

Manifest còn ghi hai phiên bản detector được so sánh: `before = 05773b1…` và `after = b201880…`, cùng `snapshot_manifest_sha256 = 59b29d4b…`. Đây là căn cứ để công cụ replay lấy đúng hai phiên bản mã từ Git.

### 4.5. Các bộ dữ liệu bổ sung

Sau khi có bảng 76 capture, nhóm thu thêm ba bộ. Nhãn được định trước theo kịch bản, detector được đóng băng bằng SHA-256 trước lượt chạy đầu, và ca không thực thi được ghi là bị loại, không tính TN hay FN.

| Bộ | Đã thu | Hợp lệ | Thành phần hợp lệ | Detector đóng băng |
|---|---:|---:|---|---|
| Held-out v1 | 12 | 11 | 4 mô phỏng, 7 benign | `ea1824f` (12 rule) |
| Held-out v2 | 12 | 10 | 4 mô phỏng, 6 benign | 12 rule sau khi thêm ngữ cảnh loopback |
| Benign mở rộng | 123 | 110 | 110 benign | Cùng bản với held-out v2 |

*Bảng 4.4 — Ba bộ bổ sung. Nguồn: [held-out v1](../reports/heldout-20261210-rerun/README-rerun.md), [held-out v2](../reports/heldout2-20261210/README.md), [benign mở rộng](../reports/benign-expansion-20261210/summary.md).*

Ở held-out v1, ca P03 ban đầu lỗi mạng nên được chạy lại; ca V01 bị loại vì HTA không thực thi. Ở held-out v2, A4 bị Windows từ chối và A5 có chạy `rundll32` nhưng payload không thực thi. Trong benign mở rộng, 13 ca bị loại chủ yếu do thiếu kết nối mạng hoặc thiếu ứng dụng trong VM.

**Giới hạn phát hiện sau khi thu:** cấu hình Sysmon của VM để `NetworkConnect` ở chế độ include nhưng không có điều kiện nào, nên cả ba bộ không có bản ghi Event ID 3. Event ID 7 cũng không được ghi và Event ID 11 không được xuất. Vì vậy ba bộ này chỉ đánh giá các nhánh dựa trên Event ID 1, không nói gì về R2, nhánh kết nối của M1, M7, M8, R12 và R13.

### 4.6. Quy trình một run

Mỗi run tạo các tệp: `raw/runs/RUN_ID/RUN_ID-sysmon.jsonl` (telemetry gốc), metadata run, `reports/runs/RUN_ID/RUN_ID-results.jsonl` (output detector), journal (ground truth) và `RUN_ID-evaluation.json` (TP/TN/FP/FN của run). Trong repo hiện có 40 thư mục `raw/runs/` và 39 thư mục `reports/runs/`; chỉ 16 run có file evaluation riêng, phần còn lại lưu results và review. Điều này phản ánh lịch sử phát triển: bảng 76 capture được đo bằng replay tập trung, không phải bằng cách cộng 76 evaluation rời.

---

## Chương 5 — Detector

### 5.1. Kiến trúc ba chế độ

Detector có ba chế độ dùng chung logic rule. **Offline** (`detector/detect.py`) đọc file JSONL, xuất một dòng cho mỗi Event ID 1 với `features`, `alerts`, `status`, `missing_fields`. **Streaming** (`detector/stream.py`) xử lý theo thứ tự đến, lập chỉ mục theo `(Computer, ProcessGuid)` và có thể cập nhật hoặc thu hồi cảnh báo khi bằng chứng đến muộn. **Live** (`detector/live.py`) đọc trực tiếp kênh Sysmon Operational trong Windows VM, lưu bookmark và ngữ cảnh vào SQLite để tiếp tục đọc sau khi dừng. Cả ba dùng chung hàm đánh giá từng tiến trình, nên kết quả phải nhất quán. Chương 6 kiểm tra điều này bằng benchmark.

Tham số của chế độ luồng: R2 dùng cửa sổ 60 giây theo `UtcTime`; bộ xử lý giữ sự kiện tiến trình một giờ, chấp nhận sự kiện đến chậm tối đa 10 giây so với sự kiện mới nhất, giới hạn 50.000 bản ghi; trạng thái quá hạn được loại khi thời gian sự kiện tiến lên. Với Event ID 7 và 11, bộ xử lý chỉ giữ bản ghi có khả năng tạo cảnh báo, vì hai loại này phát sinh rất nhiều. Cảnh báo M1, M7, M8, R12, R13 không bị thu hồi khi bản ghi bằng chứng hết hạn. Thống kê ghi số bản ghi trùng, quá trễ và bị loại do giới hạn bộ đệm. Output là JSONL với `alert_id`, thao tác `upsert` hoặc `retract`, và evidence.

### 5.2. Đặc trưng

Detector trích đặc trưng từ `Image`, `OriginalFileName`, `CommandLine`, `ParentImage`, `ParentCommandLine` và liên kết GUID. Các nhóm đặc trưng chính: loại binary, có URL/UNC, có inline script, phân loại đường dẫn (system, user-writable, UNC), kiểu export (tên hoặc ordinal), đuôi tệp mục tiêu, nhóm API/DLL, chuỗi `about:`, tham số COM embedding, quan hệ cha–con, thời gian tạo tiến trình con và sự kiện mạng. Cùng những đặc trưng này được dùng làm bằng chứng trong alert và là cơ sở cho schema F01–F15 dự kiến của Logistic Regression (Chương 8).

### 5.3. Hai mươi sáu rule

"Vị trí đáng ngờ" trong bảng gồm thư mục người dùng, UNC, NTFS stream và vị trí bất thường (gốc ổ đĩa, ổ khác, thư mục kiểu `C:\PerfLogs`, file đặt thẳng trong `C:\Windows` và các thư mục con ghi được của nó).

| Rule | Điều kiện tóm tắt | Event ID |
|---|---|---|
| M1 | `mshta` có URL (URL loopback cần thêm ngữ cảnh), script inline, HTA qua UNC, hoặc HTA ở thư mục người dùng kết nối IP công cộng trong 60 giây | 1, 3 |
| M2 | `mshta` tạo child thuộc nhóm theo dõi hoặc child từ user profile | 1 |
| M3 | `about:` URI chứa HTML script tag | 1 |
| M4 | File khác `.hta` ở user/UNC, HTA có path tương đối, hoặc file ở vị trí bất thường | 1 |
| M5 | Tham số đầu là `-Embedding` hoặc `/Embedding` | 1 |
| M6 | `mshta` bị đổi tên hoặc chạy ngoài thư mục hệ thống | 1 |
| M7 | `mshta` nạp `scrobj.dll` hoặc DLL từ vị trí đáng ngờ | 7 |
| M8 | `mshta` ghi file thực thi hoặc script trong 60 giây | 11 |
| M9 | `mshta` có tiến trình cha là ứng dụng Office hoặc OneNote | 1 |
| M10 | `mshta` có tiến trình cha là WMI, dịch vụ, WinRM, MMC hoặc spooler | 1 |
| R1 | `rundll32` gọi script inline, `RunHTMLApplication`, hoặc module ở vị trí đáng ngờ | 1 |
| R2 | `rundll32` không có arguments và kết nối IP công cộng trong 60 giây | 1, 3 |
| R3 | API mở chương trình (`pcwutl`, `zipfldr`) hoặc `RegisterOCX` với target bất thường | 1 |
| R4 | API cài INF nhận target `.inf` | 1 |
| R5 | API mở file hoặc URL (`url`, `ieframe`, `shdocvw`, `ShellExec_RunDLL`, `shimgvw`, `scrobj`, `mshtml`) nhận target đáng ngờ | 1 |
| R6 | Control_RunDLL/AsUser nhận target khác CPL, hoặc CPL ở vị trí đáng ngờ | 1 |
| R7 | InstallScreenSaver nhận target `.scr` | 1 |
| R8 | `comsvcs.dll` MiniDump có arguments | 1 |
| R9 | ClickOnce qua `dfshim.dll` nhận URL, UNC, Temp hoặc Public | 1 |
| R10 | `rundll32` bị đổi tên hoặc chạy ngoài thư mục hệ thống | 1 |
| R11 | `rundll32` tạo child là trình thông dịch, LOLBin hoặc file ở thư mục người dùng | 1 |
| R12 | `rundll32` nạp DLL từ vị trí đáng ngờ | 7 |
| R13 | `rundll32` ghi file thực thi, script hoặc memory dump trong 60 giây | 11 |
| R14 | `rundll32` chạy không có arguments, dù có kết nối mạng hay không | 1 |
| R15 | `rundll32` có tiến trình cha là WMI, dịch vụ, WinRM, MMC hoặc spooler | 1 |
| R16 | `rundll32` gọi DLL không có đường dẫn và thiếu export, hoặc module có đuôi không phải thư viện | 1 |

*Bảng 5.1 — Hai mươi sáu rule. Nguồn: [detector/README.md](../detector/README.md); bản Sigma tham khảo tại `rules/`.*

Các API được khớp theo tên, theo hậu tố A/W hoặc theo ordinal. Ordinal được đọc từ bảng export của Windows 11 build 26100 trong VM và thay đổi theo bản Windows, nên một ordinal không khớp không có nghĩa là vô hại. Module được chuẩn hóa trước khi phân loại, ví dụ bỏ tiền tố `\\?\` và gộp `..`.

Luồng quyết định dưới đây mô tả cách một sự kiện đi qua các nhánh rule. Sơ đồ chỉ thể hiện logic, không phải mã nguồn.

```mermaid
flowchart TD
    E1["Event ID 1<br/>process creation"] --> N["Chuẩn hóa trường<br/>và tính feature"]
    N --> Q{"Binary?"}
    Q -->|"mshta.exe"| M1["M1: URL / inline script / UNC"]
    Q -->|"mshta.exe"| M2["M2: child thuộc nhóm theo dõi"]
    Q -->|"mshta.exe"| M3["M3: about URI có HTML script"]
    Q -->|"mshta.exe"| M4["M4: target không phải .hta<br/>path tương đối hoặc bất thường"]
    Q -->|"mshta.exe"| M5["M5: tham số -Embedding"]
    Q -->|"mshta.exe"| M6["M6: đổi tên hoặc sai thư mục"]
    Q -->|"rundll32.exe"| R1["R1: inline script hoặc module user-writable / UNC"]
    Q -->|"rundll32.exe"| R3["R3: pcwutl hoặc zipfldr proxy"]
    Q -->|"rundll32.exe"| R4["R4: cài INF đúng cặp API"]
    Q -->|"rundll32.exe"| R5["R5: url.dll mở file hoặc script"]
    Q -->|"rundll32.exe"| R6["R6: shell32 control panel bất thường"]
    Q -->|"rundll32.exe"| R7["R7: desk.cpl screensaver .scr"]
    Q -->|"rundll32.exe"| R8["R8: comsvcs MiniDump"]
    Q -->|"rundll32.exe"| R9["R9: ClickOnce"]
    Q -->|"rundll32.exe"| R10["R10: đổi tên hoặc sai thư mục"]
    Q -->|"rundll32.exe"| R11["R11: child đáng ngờ"]
    Q -->|"khác"| NO["Không cảnh báo"]
    E3["Event ID 3<br/>network connection"] --> R2["R2: tương quan 60 giây<br/>với rundll32 không arguments"]
    E7["Event ID 7<br/>image load"] --> I7["M7, R12: DLL từ vị trí đáng ngờ"]
    E11["Event ID 11<br/>file create"] --> I11["M8, R13: ghi file thực thi,<br/>script hoặc dump"]
    M1 --> AGG["Gộp alert theo alert_id<br/>rule_id, level, evidence"]
    M2 --> AGG
    M3 --> AGG
    M4 --> AGG
    M5 --> AGG
    R1 --> AGG
    R2 --> AGG
    R3 --> AGG
    R4 --> AGG
    R5 --> AGG
    R6 --> AGG
    R7 --> AGG
    M6 --> AGG
    R8 --> AGG
    R9 --> AGG
    R10 --> AGG
    R11 --> AGG
    M9["M9: cha là Office/OneNote"] --> AGG
    R14["R14: không có arguments"] --> AGG
    M10["M10, R15: cha là kênh quản trị từ xa"] --> AGG
    R16["R16: lời gọi DLL thiếu thông tin"] --> AGG
    I7 --> AGG
    I11 --> AGG
    AGG --> LV{"Dấu hiệu yếu<br/>đứng một mình?"}
    LV -->|"không"| OUT["alerts: upsert hoặc retract"]
    LV -->|"có"| LOW["low_signals: chỉ ghi lại"]
```

*Sơ đồ 5.1 — Luồng quyết định của 26 rule. Nguồn: detector/README.md; [docs/13-detector-theo-luong.md](13-detector-theo-luong.md).*

### 5.4. Alert và mức độ

Mỗi alert ghi `rule_id`, `level`, `match_reason` và `evidence`. Mức `medium` dùng khi bằng chứng đơn lẻ (ví dụ URL trong arguments); `high` dùng khi có chuỗi cha–con Mshta xác minh bằng GUID, khi R2 ghép được kết nối, khi R8 khớp, khi binary bị đổi tên, khi DLL từ vị trí đáng ngờ không có chữ ký hợp lệ, hoặc khi `rundll32` ghi memory dump. Trong chế độ luồng, M2 có thể nâng từ `medium` lên `high` dưới cùng `alert_id` nếu bản ghi cha đến sau; nếu bản ghi cha cho thấy cha là chương trình khác, detector thu hồi cảnh báo tạm. Cơ chế này cho phép giữ ngữ cảnh mà không phát trùng.

Từ bản 26 rule có thêm mức `low`. Một dấu hiệu yếu đứng một mình được ghi trong `low_signals`, tách khỏi `alerts`, và **không tính là cảnh báo** trong mọi phép đo của báo cáo này.

| Rule | Chỉ là tín hiệu `low` khi |
|---|---|
| M1 | HTA từ IP private hoặc UNC nội bộ, không có child đáng ngờ, kết nối công cộng hay tín hiệu khác. Ổ chia sẻ quản trị (`C$`) vẫn cảnh báo |
| M2 | Child là `cmd /c` chạy đúng một lệnh `ipconfig`, `ping`, `hostname` hoặc `ver` |
| M4 | Trang `.htm`/`.html` trong thư mục người dùng, ngoài Temp và Public |
| R1, R12 | DLL được nạp có chữ ký hợp lệ **và** tên file trùng `OriginalFileName`. DLL hệ thống bị đổi tên vẫn cảnh báo |
| R7 | File `.scr` nằm trong System32 hoặc SysWOW64 |
| R9 | URL ClickOnce trỏ tới máy nội bộ |
| R15 | Module là DLL hệ thống đã biết và tiến trình cha không phải spooler |

*Bảng 5.2 — Điều kiện hạ xuống mức `low`.*

### 5.5. Các vòng điều chỉnh rule

Vòng thứ nhất điều chỉnh R1. Nguyên nhân báo nhầm là feature `rundll_export_style=ordinal`: các lượt SOCBED gọi ordinal trên `EDGEHTML.dll` trong ngữ cảnh dịch vụ `wsappx`, và chỉ riêng ordinal đã đủ kích hoạt. Bản sửa giữ ordinal làm bằng chứng nhưng không dùng ordinal làm điều kiện duy nhất; R1 chỉ cảnh báo khi có inline script hoặc module ở user-writable/UNC.

Vòng thứ hai điều chỉnh M1. Nguyên nhân là `target_path_class=user_writable` và `has_url` đều xuất hiện khi mở HTA hợp lệ. Bản sửa giữ đường dẫn HTA cục bộ trong features nhưng M1 chỉ cảnh báo với URL, inline script hoặc HTA qua UNC. Hệ quả là 12 HTA cục bộ hết báo nhầm, trong khi hai PoC Mshta #6 và #9 vẫn được phát hiện nhờ nhánh URL và UNC.

Vòng thứ ba (10/12/2026) xử lý ba báo nhầm loopback còn lại. URL loopback hoặc tên host nội bộ chỉ tạo M1 khi có tiến trình con đáng ngờ, kết nối tới IP công cộng hoặc tín hiệu khác của Mshta. URL chứa IP private vẫn cảnh báo để không bỏ lỡ ca P03, đổi lại có thể báo nhầm ứng dụng HTA nội bộ. Việc ghép sự kiện cũng được siết: `Computer` và `ProcessGuid` phải trùng và khác rỗng.

Vòng thứ tư (19/12/2026) mở rộng độ phủ sau khi đối chiếu MITRE, nâng từ 12 lên 21 rule. Phần dòng lệnh chuyển từ danh sách cặp tên cố định sang một bảng API có chuẩn hóa đường dẫn. Phần nạp DLL và tạo file được thêm vì chỉ xem dòng lệnh thì không biết DLL nào thực sự được nạp. Nhóm không thêm rule "`rundll32` có arguments kết nối ra ngoài", vì dữ liệu benign có 23 kết nối như vậy. Vòng này có tham khảo ca A5 của held-out v2 và số nền của bộ benign mở rộng, nên hai bộ đó không còn độc lập với bản 21 rule.

Vòng thứ năm (19/12/2026) thêm R14 và M9 sau khi xem chín ca bỏ sót trên log tấn công công khai. Nhóm không vá cả chín ca. `rundll32` không tham số được chọn vì không xuất hiện trong khoảng 1.400 tiến trình benign đã có và không phụ thuộc tên hàm. Điều kiện "mọi HTA trong Temp" bị loại vì khớp hai ca benign. Các hàm đơn lẻ như `LockWorkStation` không được thêm, vì có thể được gọi hợp lệ. Sau vòng này, hai đợt log công khai và benign v3 trở thành dữ liệu phát triển.

Vòng thứ sáu (19/12/2026) xuất phát từ việc xem lại 9 ca bị lọt và 30 ca báo nhầm trên toàn bộ dữ liệu đã có. Về độ phủ, nhóm nhìn vào **cách tiến trình được khởi chạy** thay vì thêm tên hàm: tiến trình cha là kênh quản trị (M10, R15), lời gọi DLL thiếu thông tin (R16) và HTA mở từ cache trình duyệt (M4). Về báo nhầm, phần lớn đến từ một dấu hiệu yếu đứng một mình, nên các dấu hiệu đó chuyển sang mức `low`. Ba hướng bị loại: học danh sách cặp DLL và hàm quen thuộc (106/110 ca benign bị coi là lạ), bỏ R4 (mất 4 PoC) và thêm từng hàm còn lọt (người dùng và Windows vẫn gọi hợp lệ). Cái giá đã biết là ca P03 của held-out v1, một HTA từ IP private không kèm hành vi nào khác, chỉ còn ở mức `low`. Sau vòng này, dữ liệu vòng 2 cũng trở thành dữ liệu phát triển.

**Bổ sung ngày 22/12/2026: Event ID 22 làm bằng chứng.** MITRE gợi ý nguồn log này cho cả hai kỹ thuật ([DET0506](https://attack.mitre.org/detectionstrategies/DET0506), [DET0475](https://attack.mitre.org/detectionstrategies/DET0475)). Khi một rule đã khớp, detector ghi thêm tên miền mà tiến trình đã truy vấn. Event này không tạo cảnh báo và không đổi mức độ, nên số rule vẫn là 26 và các kết quả ở chương 6 giữ nguyên. Kiểm tra hồi quy trên 1.372 file log đã có cho thấy cảnh báo giống hệt bản đã khóa ([kết quả](../reports/dns-evidence-20261222/README.md)).

### 5.6. Sigma

Thư mục `rules/` chứa M1–M10, R1, R3–R16 dưới dạng YAML tham khảo và đặc tả tương quan cho R2. Đây là bản gần đúng: Sigma chưa có chuẩn hóa đường dẫn, giới hạn thời gian và ngữ cảnh như bản Python. Các file này chưa được chuyển đổi và kiểm chứng trên backend SIEM; chúng đóng vai trò tài liệu diễn đạt luật, không phải artifact đã chạy trong sản phẩm.

---

## Chương 6 — Kết quả đánh giá

### 6.1. Cách đọc kết quả

Chương này có ba loại kết quả với độ tin cậy khác nhau. Mục 6.2–6.8 là **đánh giá phát triển**: cùng tập log được dùng để phân tích lỗi và kiểm tra bản sửa. Mục 6.9 là **held-out** đối với đúng phiên bản detector đã đóng băng khi thu, và phần log công khai chấm bằng bản đóng băng. Mục 6.10 đo riêng báo nhầm trên benign mở rộng. Các tỷ lệ phản ánh những kịch bản đã chọn, không đại diện cho môi trường doanh nghiệp.

| Phiên bản | Nội dung | Dùng ở |
|---|---|---|
| A | 12 rule, sau khi sửa R1 và M1 (`b201880`, đến `ea1824f`) | 6.2–6.4, held-out v1 |
| B | 12 rule, M1 có ngữ cảnh loopback (10/12/2026) | Held-out v2, benign mở rộng, so sánh Sigma |
| C | 21 rule (19/12/2026) | 6.5, 6.6, 6.10, 6.12, benign v3, hai đợt log tấn công công khai |
| D | 23 rule (19/12/2026) | Vòng 2 ở mục 6.9 và 6.10 |
| E | 26 rule và mức `low` (19/12/2026), **bản hiện tại** | Vòng 3, đánh giá cuối ở mục 6.9 và 6.10 |

*Bảng 6.0 — Năm phiên bản detector trong chương này.*

Phiên bản D được chạy lại trên 76 capture, held-out v1, v2, 110 ca benign mở rộng và benign v3. Số TP, FP, TN, FN giống hệt phiên bản C ([kết quả chạy lại](../reports/rules23-20261219/evaluation.json)), nên các bảng của C đúng cho cả hai.

Phiên bản E cũng được chạy lại trên dữ liệu đã biết ([kết quả](../reports/rules26-20261219/evaluation.json)). Tập 76 capture giữ nguyên TP 34, FP 0, TN 42, FN 0. Held-out v1 có **một ca chuyển thành bỏ sót** (P03, nay chỉ ở mức `low`), held-out v2 hết báo nhầm, và benign mở rộng giảm từ 8 xuống 4 báo nhầm trên 110 ca. Các số này chỉ kiểm tra hồi quy, không phải kết quả độc lập.

### 6.2. Kết quả trước và sau khi giảm FP

| Bộ rule | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Rundll32 trước sửa | 20 | 15 | 0 | 12 | 57,14% | 100% | 72,73% | 55,56% |
| Rundll32 sau sửa | **20** | **0** | **0** | **27** | **100%** | **100%** | **100%** | **0%** |
| Mshta trước sửa | 14 | 15 | 0 | 0 | 48,28% | 100% | 65,12% | 100% |
| Mshta sau sửa | **14** | **3** | **0** | **12** | **82,35%** | **100%** | **90,32%** | **20%** |

*Bảng 6.1 — Kết quả 76 capture. Nguồn: docs/12 mục "Kết quả trước và sau khi giảm FP"; đối chiếu `published_counts` trong manifest.*

Sau sửa, tổng thể đạt 34 TP, 3 FP, 0 FN, 39 TN trên 76 đơn vị. Hai bản sửa không làm mất phát hiện nào: Recall giữ 100% ở cả hai nhánh. Điều này quan trọng vì một bản sửa chỉ giảm FP nhưng tăng FN sẽ không được chấp nhận.

Bảng trên so sánh trước và sau khi tạo phiên bản A. Kết quả trên cùng tập phát triển qua ba phiên bản:

| Phiên bản | TP | FP | FN | TN | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| A | 34 | 3 | 0 | 39 | 91,89% | 100% | 7,14% |
| B | 34 | 0 | 0 | 42 | 100% | 100% | 0% |
| C (hiện tại) | 34 | 0 | 0 | 42 | 100% | 100% | 0% |

*Bảng 6.1b — Tập phát triển qua ba phiên bản. Nguồn: [upgrade-evaluation.json](../reports/upgrade-20261210/upgrade-evaluation.json), [stream-replay.json](../reports/rules21-20261219/stream-replay.json).*

### 6.3. Phân rã false positive

| Nhóm benign | Số lượt | FP trước | TN trước | FP sau | TN sau |
|---|---:|---:|---:|---:|---:|
| Rundll32 — Nextron | 7 | 0 | 7 | 0 | 7 |
| Rundll32 — SOCBED | 20 | 15 | 5 | 0 | 20 |
| Mshta — HTA cục bộ | 12 | 12 | 0 | 0 | 12 |
| Mshta — HTTP loopback | 3 | 3 | 0 | 3 | 0 |

*Bảng 6.2 — Phân rã FP theo nguồn benign. Nguồn: docs/12 cùng mục.*

Trước sửa, 15 capture SOCBED có tổng cộng **53 tiến trình mục tiêu bị báo nhầm**; bảng chính đếm 15 FP vì đơn vị là capture. Với Mshta, ba FP còn lại của phiên bản A đều là HTA lành tính mở qua HTTP loopback; phiên bản B đã loại chúng bằng điều kiện ngữ cảnh (mục 5.5). Số lượt có cảnh báo ngay trên tiến trình gốc giảm từ 10 xuống 8 trong các PoC Mshta và từ 4 xuống 0 trong các biến thể, nhưng sáu kịch bản vẫn là TP nhờ cảnh báo trên tiến trình con đã nối GUID.

### 6.4. Kết quả từng PoC

| PoC | Capture đại diện | Rule trước | Rule sau |
|---|---|---|---|
| POC-R01 | POC-R01-01 | R1 | R1 |
| POC-R02 | POC-R02-01 | R1 | R1 |
| POC-R03 | POC-R03-01 | R1 | R1 |
| POC-R04 | POC-R04-01 | R4 | R4 |
| POC-R05 | POC-R05-01 | R4 | R4 |
| POC-R06 | POC-R06-01 | R4 | R4 |
| POC-R07 | POC-R07-01 | R4 | R4 |
| POC-R08 | POC-R08-01 | M1, M2, R5 | M2, R5 |
| POC-R09 | POC-R09-01 | R3 | R3 |
| POC-R10 | POC-R10-COMMA-01 | R1 | R1 |
| POC-R11 | POC-R11-01 | R1 | R1 |
| POC-R12 | POC-R12-01 | R6 | R6 |
| POC-R13 | POC-R13-01 | R7 | R7 |
| POC-R14 | RUNDLL-BASE-03 | R1 | R1 |
| POC-R15 | POC-R15-01 | R5 | R5 |
| POC-R16 | POC-R16-01 | R3 | R3 |
| POC-M01 | POC-M01-01 | M1 | M1 |
| POC-M02 | POC-M02-01 | M1 | M1 |
| POC-M03 | POC-M03-01 | M1, M2 | M2 |
| POC-M04 | POC-M04-01 | M2, M5 | M2, M5 |
| POC-M05 | POC-M05-01 | M1, M2 | M2 |
| POC-M06 | POC-M06-01 | M1 | M1 |
| POC-M07 | POC-M07-01 | M3 | M3 |
| POC-M08 | POC-M08-01 | M3 | M3 |
| POC-M09 | POC-M09-01 | M1 | M1 |
| POC-M10 | POC-M10-01 | M3 | M3 |

*Bảng 6.3 — Rule khớp cho 26 PoC. Nguồn: docs/12 mục "Kết quả từng PoC". ID nhóm theo bộ Atomic nên một lượt có thể khớp rule của binary khác trong cùng chuỗi.*

Cả 26 PoC đều có cảnh báo liên quan trong hai lần replay. Bảng cho thấy bản sửa M1 làm mất cảnh báo trên tiến trình gốc của POC-M03 và POC-M05, nhưng M2 trên tiến trình con vẫn giữ chúng là TP. POC-R08 mất M1 nhưng còn M2 và R5 — đây là ví dụ về việc một chuỗi có nhiều mảnh bằng chứng độc lập.

### 6.5. Chế độ luồng

Ba mức nhiễu được chạy lại trên cùng 76 capture, với 0, 1 và 4 bản sao của bộ benign:

| Mức | Sự kiện | Lượt nhận | TP | FP | FN | TN | Cảnh báo trùng | Bộ nhớ Python đỉnh |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Không thêm benign | 475 | 503 | 34 | 0 | 0 | 0 | 0 | 0,27 MiB |
| 42 capture benign | 1.928 | 2.042 | 34 | 0 | 0 | 42 | 0 | 0,92 MiB |
| Lặp benign 4 lần | 6.287 | 6.657 | 34 | 0 | 0 | 168 | 0 | 4,00 MiB |

*Bảng 6.4 — Benchmark offline và streaming của bản 26 rule. Nguồn: [stream-replay.json](../reports/rules26-20261219/stream-replay.json). Lần đo của phiên bản A nằm tại [stream-replay-2026-11-27.json](../reports/stream-replay-2026-11-27.json).*

Ở cả ba mức, kết quả offline và stream trùng nhau: `missing_rule_matches=0`, `extra_rule_matches=0`, `level_mismatches=0`. p95 thời gian xử lý một lô có cảnh báo lần lượt là 2,426 ms, 2,868 ms và 2,801 ms; các số này phụ thuộc máy chạy. Bộ nhớ là phần cấp phát phía Python trong đoạn replay, không phải toàn bộ tiến trình. Dữ liệu này không có Event ID 7 và 11, nên độ trễ và bộ nhớ khi bật hai loại đó chưa được đo; sự trùng khớp của chúng mới được kiểm tra bằng unit test. Độ trễ từ Windows Event Log đến cảnh báo cũng chưa được đo.

### 6.6. Kịch bản gộp và demo

Kịch bản gộp trộn 15 tiến trình Mshta lành tính và 105 tiến trình Rundll32 lành tính với năm chuỗi Sysmon mô phỏng, giữ ngữ cảnh cha/mạng, căn thời gian và phát xen kẽ. Kết quả của bản hiện tại trên máy phân tích: **5/5 chuỗi được phát hiện, TP 5, FP 0, TN 120, FN 0** (phiên bản A có FP 3, TN 117 do ba lượt HTTP loopback); 31 tiến trình lành tính nằm trong khoảng thời gian của các chuỗi mô phỏng; đầu vào gồm 132 bản ghi nguồn và 140 lượt nhận sau khi thêm bản ghi lặp. Nguồn: [mixed-stream.json](../reports/rules26-20261219/mixed-stream.json) và docs/13 mục "Kịch bản hỗn hợp gộp".

Hai lượt demo trong VM được thực hiện bằng phiên bản A và chưa chạy lại bằng bản hiện tại: lượt đầy đủ có 120 tiến trình lành tính, 5/5 chuỗi, 6 cảnh báo đúng và 3 cảnh báo nhầm M1 (tổng 9); lượt quay loại ba ca loopback khỏi đầu vào, giữ 117 tiến trình lành tính, vẫn 5/5 chuỗi với 6 cảnh báo đúng và 0 cảnh báo nhầm. Nguồn: [docs/14-hai-ca-kiem-thu-detector.md](14-hai-ca-kiem-thu-detector.md) mục 1.

### 6.7. Kiểm chứng live trong VM

Ca thứ nhất kiểm tra đọc bù khi detector dừng. Detector đang chạy đọc thêm 33 sự kiện, bookmark tiến từ `20034` đến `20067`; sau khi dừng, bookmark lưu trong SQLite là `20077` với bộ đếm `accepted` 115. Trong thời gian dừng, Sysmon ghi Event ID 1 của Notepad với `RecordId=20081` lúc 15:38:15 giờ VM (UTC+7). Sau khi bật lại cùng tệp SQLite, bookmark tiến đến `20275` và `accepted` tăng lên 312, xác nhận bộ đọc đã đi qua đoạn log phát sinh khi dừng. Ca này chứng minh đường thu và khả năng tiếp tục đọc, không đo chất lượng cảnh báo.

Ca thứ hai kiểm tra phát cảnh báo sau khi bật lại. Checkpoint lưu ở `22903` với `accepted=72`. Sau khi bật lại, detector in `action=upsert`, `rule_id=M2`, `level=high` cho sự kiện chuỗi `mshta.exe → cmd.exe /c calc.exe`, kèm `relationship=verified_guid`. Báo cáo không khẳng định số hiệu Atomic test cụ thể vì dòng lệnh tiến trình cha chưa đủ để xác nhận. Nguồn: docs/13 mục "Kiểm chứng trong VM D05"; docs/14 mục 2.

### 6.8. Kết quả pilot lịch sử

Ngoài đánh giá 76 capture, repo còn giữ kết quả pilot của một phiên bản pipeline và tập run khác: 16 run hợp lệ, 1 run bị loại (`B02-01`, lý do `run_not_successful`), TP 9, FP 0, TN 4, FN 3, Precision 1,0, Recall 0,75, F1 0,857, FPR 0. Nguồn: [reports/pilot-evaluation.json](../reports/pilot-evaluation.json). Đây là mốc lịch sử, không dùng để so sánh trực tiếp với bảng 76 capture vì khác đơn vị và khác tập dữ liệu.

### 6.9. Kết quả held-out

| Bộ | Phiên bản khi thu | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Held-out v1 (11 ca) | A | 4 | 3 | 0 | 4 | 57,14% | 100% | 72,73% | 42,86% |
| Held-out v2 (10 ca) | B | 4 | 1 | 0 | 5 | 80% | 100% | 88,89% | 16,67% |

*Bảng 6.5 — Kết quả trên bộ chưa dùng để chỉnh phiên bản tương ứng. Nguồn: [heldout-evaluation-11.json](../reports/heldout-20261210-rerun/heldout-evaluation-11.json), [heldout2-evaluation.json](../reports/heldout2-20261210/heldout2-evaluation.json).*

Ba báo nhầm của v1 đều là HTA loopback, và chính kết quả này dẫn tới phiên bản B. Báo nhầm duy nhất của v2 là B3, một HTA lành tính mở qua IP private. Mỗi bộ chỉ có 4 ca mô phỏng hợp lệ, nên Recall 100% có khoảng tin cậy Wilson 95% là 51–100%. FPR của v2 có khoảng 3,0–56,4%. Hai khoảng này quá rộng để kết luận về hiệu năng thực tế.

Ca A5 cần nêu riêng. Tiến trình `rundll32` có chạy và phiên bản B không cảnh báo, nhưng ca bị loại vì payload không thực thi. Nếu tính ca này là mô phỏng hợp lệ, Recall của v2 giảm còn 80%. Bản hiện tại đã cảnh báo A5 bằng R5, nhưng đó là kết quả sau khi sửa theo chính ca này.

**Recall của bản 21 rule trên log tấn công công khai.** Held-out v3 chưa có ca mô phỏng, nên nhóm đo Recall trên log do bên khác thu: EVTX-ATTACK-SAMPLES, EVTX-to-MITRE-Attack và Splunk attack_data. Có hai đợt, mỗi đợt chốt danh sách file và cách chấm **trước khi tải**. Đợt 1 chọn file có tên chứa hai binary (29 file, 20 hợp lệ). Đợt 2 quét rộng hơn (287 file, 19 hợp lệ), gồm log IcedID, TrickBot, Conti và Cobalt Strike. Vì log đợt 2 lẫn hoạt động bình thường, từng tiến trình được gán nhãn và khóa bằng SHA-256 trước khi chấm, và chỉ cảnh báo trên chuỗi tiến trình tấn công mới được tính.

| Nhóm | TP | FN | Recall | Khoảng tin cậy Wilson 95% |
|---|---:|---:|---:|---|
| Đợt 1 | 16 | 4 | 80,0% | 58,4–91,9% |
| Đợt 2 | 14 | 5 | 73,7% | 51,2–88,2% |
| **Gộp, bản C** | **30** | **9** | **76,9%** | **61,7–87,4%** |
| Gộp, file có Mshta | 7 | 2 | 77,8% | 45,3–93,7% |
| Gộp, file có Rundll32 | 28 | 7 | 80,0% | 64,1–90,0% |
| Gộp, bản A và B | 16 | 23 | 41,0% | 27,1–56,6% |

*Bảng 6.5b — Recall trên log tấn công công khai. Một số file có cả hai binary nên dòng Mshta và Rundll32 cộng lại lớn hơn 39. Nguồn: [đợt 1](../reports/external-attacks-20261219/README.md), [đợt 2](../reports/external-attacks2-20261219/README.md).*

| Ca bỏ sót | Đợt | Vì sao không có cảnh báo |
|---|---|---|
| `rundll32` không tham số, sinh từ `WINWORD.exe` giả | 1 | Không rule nào xét riêng rundll32 thiếu tham số |
| `rundll32` không tham số, sinh từ `notepad` bị tiêm mã, kết nối IP riêng | 2 | R2 cần kết nối tới IP công cộng |
| HTA trong cache trình duyệt, kết nối IP riêng cổng 4443 | 1 | M1 cần URL từ xa hoặc IP công cộng |
| HTA do OneNote mở từ thư mục Temp | 2 | HTA cục bộ, log không có kết nối hay tiến trình con |
| File đuôi `.dba` nạp bằng đường dẫn tương đối | 1 | Rule không cảnh báo module này; log không có Event ID 7 |
| `user32.dll,UpdatePerUserSystemParameters` | 1 | Hàm chưa có trong rule |
| `user32.dll,LockWorkStation` | 2 | Hàm chưa có trong rule |
| `apphelp.dll,ShimFlushCache` | 2 | Hàm chưa có trong rule |
| `davclnt.dll,DavSetCookie` | 2 | Hàm chưa có trong rule |

*Bảng 6.5c — Chín ca bỏ sót.*

Kết quả thấp hơn 34/34 trên tập phát triển và thấp hơn mục tiêu 85% đặt ra cho held-out v3. Rule không được sửa sau khi xem kết quả. Trong log đợt 2 có 35 tiến trình Rundll32 bình thường của Windows, và detector không cảnh báo tiến trình nào.

Cần đọc con số với bốn lưu ý. Kỹ thuật trong các bộ này đã công khai và rule được viết có tham khảo MITRE, LOLBAS. Nhóm đã biết EVTX-ATTACK-SAMPLES và Splunk attack_data từ tháng 11 khi chọn bộ benign, dù repo không có dấu vết dùng chúng để viết rule. Người gán nhãn đợt 2 biết rule. Một file được tính là bắt được khi có ít nhất một cảnh báo đúng, không phải khi mọi tiến trình tấn công đều bị cảnh báo.

Nếu bỏ 4 ca đợt 1 trùng lệnh với tập phát triển, kết quả gộp là 26/35, tức 74,3%.

**Vòng 2: bản 23 rule.** Sau khi thêm R14 và M9, nhóm khóa detector, quy trình và danh sách dữ liệu rồi chấm đúng một lần. Phần tấn công lấy từ 489 file log Splunk và OTRF chưa dùng; 18 file có tiến trình Mshta hoặc Rundll32 tham gia tấn công.

| Nhóm | Bản D (23 rule) | Recall | Khoảng tin cậy Wilson 95% | Bản C, cùng dữ liệu |
|---|---:|---:|---|---:|
| **Tất cả** | **15/18** | **83,3%** | **60,8–94,2%** | 13/18 |
| File có Mshta | 5/5 | 100% | 56,6–100% | 5/5 |
| File có Rundll32 | 10/13 | 76,9% | 49,7–91,8% | 8/13 |

*Bảng 6.5d — Recall của bản 23 rule trên dữ liệu mới. Nguồn: [kết quả vòng 2](../reports/round2-20261219/README.md).*

Cả hai ca bắt thêm đều nhờ R14. M9 khớp một ca nhưng M1 đã bắt ca đó, nên chưa chứng minh được giá trị riêng. Ba ca bỏ sót gồm hai ca `rundll32 evil.dll` (DLL tương đối, không có export) và một ca giả tiến trình cha `spoolsv` với lệnh hợp lệ. Năm ca chỉ gồm lệnh đã gặp ở dữ liệu trước; bỏ chúng thì còn 10/13. Khoảng tin cậy của C và D chồng lên nhau nhiều, nên mức tăng chưa đủ mẫu để khẳng định chắc chắn.

**Vòng 3: đánh giá cuối của bản 26 rule.** Sau vòng sửa thứ sáu, nhóm lại khóa detector, quy trình và danh sách trước khi tải 187 file log Splunk chưa dùng, khóa nhãn rồi chấm một lần. Chỉ 10 file có Mshta hoặc Rundll32 tham gia tấn công.

| Nhóm | Bản E (26 rule) | Recall | Khoảng tin cậy Wilson 95% | Bản D, cùng dữ liệu |
|---|---:|---:|---|---:|
| **Tất cả** | **9/10** | **90%** | **59,6–98,2%** | 8/10 |
| File có Mshta | 6/7 | 85,7% | 48,7–97,4% | 5/7 |
| File có Rundll32 | 5/5 | 100% | 56,6–100% | 5/5 |

*Bảng 6.5e — Recall của bản 26 rule trên dữ liệu mới. Nguồn: [kết quả vòng 3](../reports/round3-20261219/README.md).*

Ca bắt thêm nhờ M10 (`mmc` sinh `mshta`). M9 là rule duy nhất bắt một ca PowerPoint sinh `mshta`. Ca bỏ sót là LockBit dùng `mshta` mở ghi chú đòi tiền chuộc, vì HTA này không để lại dấu vết nào khác. Ba file chỉ gồm lệnh đã gặp ở dữ liệu trước; bỏ chúng thì còn 6/7. Detector không cảnh báo tiến trình nào trong 173 tiến trình bình thường của các log này.

### 6.10. Báo nhầm trên benign mở rộng

| Phiên bản | FP | TN | FPR | Khoảng tin cậy Wilson 95% |
|---|---:|---:|---:|---|
| B (đóng băng khi thu) | 7 | 103 | 6,36% | 3,12–12,56% |
| C (hiện tại, chạy lại) | 8 | 102 | 7,27% | 3,73–13,70% |

*Bảng 6.6 — FPR trên 110 ca hợp lệ. Nguồn: [evaluation.json của B](../reports/benign-expansion-20261210/evaluation.json), [evaluation.json của C](../reports/rules21-20261219/evaluation.json).*

| Nguyên nhân | Số ca | Rule |
|---|---:|---|
| HTA lành tính mở qua IP private | 3 | M1 |
| HTA loopback có tiến trình con `cmd` hợp lệ | 1 | M1, M2 |
| `FileProtocolHandler` mở `notepad.exe` hoặc HTA lành tính | 2 | R5, R11 |
| `ShellExec_RunDLL` mở `cmd` hợp lệ (chỉ ở phiên bản C) | 1 | R5, R11 |
| Cài screensaver của Windows | 1 | R7 |

*Bảng 6.7 — Tám báo nhầm của bản hiện tại.*

Một báo nhầm tăng thêm là cái giá của việc theo dõi `ShellExec_RunDLL`. Nhiều ca trong bộ này được cố ý chọn để thử giới hạn của rule. Bộ này không có ca ClickOnce, không có ca chạy `rundll32` từ thư mục người dùng và không có Event ID 3, 7, 11. Vì vậy FPR trên **không bao gồm** báo nhầm có thể có của R2, R9, R12, R13, M7, M8, nhánh kết nối của M1 và nhánh đường dẫn tương đối của R1.

**Held-out v3, phần benign.** Để lấp khoảng trống này, nhóm đóng băng bản 21 rule và danh sách 53 ca bằng SHA-256, rồi thu bằng cấu hình Sysmon có đủ bốn loại sự kiện. Có 49 ca hợp lệ, chứa 120 bản ghi Event ID 1, 18 Event ID 3, 2.740 Event ID 7 và 126 Event ID 11. Bốn ca bị loại vì thiếu bằng chứng thực thi hoặc không có tiến trình mục tiêu.

| Nhóm | FP | TN | FPR | Khoảng tin cậy Wilson 95% |
|---|---:|---:|---:|---|
| Mshta | 5 | 12 | 29,41% | 13,28–53,13% |
| Rundll32 | 4 | 28 | 12,50% | 4,97–28,07% |
| **Tổng** | **9** | **40** | **18,37%** | **9,98–31,36%** |

*Bảng 6.7b — FPR của bản 21 rule trên benign v3. Nguồn: [evaluation-benign.json](../reports/heldout3-20261219/evaluation-benign.json), [freeze.txt](../reports/heldout3-20261219/freeze.txt).*

| Ca báo nhầm | Rule |
|---|---|
| HTA trên máy chủ IP riêng; HTA từ ổ chia sẻ; HTA cục bộ gọi dịch vụ ở IP công cộng | M1 |
| HTA của IT chạy `ipconfig` | M2 |
| HTA cài đặt ghi file `.cmd` | M8 |
| DLL của ứng dụng trong AppData; DLL trong `C:\CongTy\bin` | R1, R12 |
| Quản trị viên cài file INF | R4 |
| ClickOnce từ máy chủ nội bộ | R9 |

*Bảng 6.7c — Chín báo nhầm trên benign v3.*

Mục tiêu đặt trước là FPR không quá 10%, và kết quả **không đạt**. Rule không được sửa sau khi xem kết quả này. Cần đọc con số với hai lưu ý: người soạn ca biết rule nên đã chọn nhiều tình huống gần ranh giới, và địa chỉ IP công cộng trong một ca được gán ngay trong VM. Vì vậy 18,37% không phải tỷ lệ của một văn phòng thật. Kết quả ngoại tuyến và luồng trùng nhau trên cả 49 ca. Chín báo nhầm chủ yếu là phần mềm nội bộ làm đúng hành vi mà rule theo dõi, nên khi triển khai cần danh sách cho phép riêng của tổ chức.

**Benign v4, bản 23 rule.** Cùng lần chấm cuối, nhóm thu 50 ca lành tính mới và chia sẵn hai nhóm trước khi chạy. Cả 50 ca hợp lệ.

| Nhóm | FP | TN | FPR | Khoảng tin cậy Wilson 95% |
|---|---:|---:|---:|---|
| Thường ngày | 0 | 31 | 0% | 0,0–11,0% |
| Sát ranh giới của rule | 12 | 7 | 63,2% | 41,0–80,8% |
| **Tổng** | **12** | **38** | **24,0%** | **14,3–37,4%** |

*Bảng 6.7d — FPR của bản 23 rule trên benign v4. Nguồn: [evaluation-benign.json](../reports/round2-20261219/evaluation-benign.json).*

FPR chung vẫn **không đạt** mục tiêu 10%. Con số này phụ thuộc tỷ lệ hai nhóm do nhóm tự chọn, nên hai dòng riêng có ý nghĩa hơn: detector im lặng với cách dùng thông thường, nhưng khó phân biệt phần mềm nội bộ làm đúng hành vi mà rule theo dõi. Bản C báo nhầm 11 ca trên cùng bộ; ca tăng thêm là người dùng gõ `rundll32` trong hộp Run (R14). Trong log tấn công của lần chấm này còn có 132 tiến trình Rundll32 bình thường, và không tiến trình nào bị cảnh báo.

**Benign v5, bản 26 rule.** Ở vòng 3, nhóm thu thêm 50 ca mới và chia sẵn ba nhóm trước khi chạy. Cả 50 ca hợp lệ.

| Nhóm | FP | TN | FPR | Khoảng tin cậy Wilson 95% | Bản D, cùng dữ liệu |
|---|---:|---:|---:|---|---:|
| Thường ngày | 0 | 25 | 0% | 0,0–13,3% | 0/25 |
| Sát ranh giới của rule | 6 | 8 | 42,9% | 21,4–67,4% | 12/14 |
| Quản trị từ xa | 2 | 9 | 18,2% | 5,1–47,7% | 0/11 |
| **Tổng** | **8** | **42** | **16,0%** | **8,3–28,5%** | 12/50 |

*Bảng 6.7e — FPR của bản 26 rule trên benign v5. Nguồn: [evaluation-benign.json](../reports/round3-20261219/evaluation-benign.json).*

Trên cùng dữ liệu, báo nhầm giảm từ 12 xuống 8 ca, nhưng vẫn **chưa đạt** mục tiêu 10%. Mức `low` giúp nhóm sát ranh giới, còn M10 và R15 tạo ra hai báo nhầm mới ở nhóm quản trị từ xa. Điều kiện hạ mức của R15 được viết khi đã biết nhóm này, nên nhóm quản trị không hoàn toàn độc lập. Mười lăm ca khác chỉ có tín hiệu `low`.

**Lượng telemetry và khả năng phát hiện.** Nhóm chạy lại bản 26 rule trên 67 file log tấn công đã có nhãn, mỗi lần bỏ bớt loại sự kiện. Chỉ với Event ID 1 (7,7% số bản ghi), detector bắt 62/67 file, bằng khi dùng đủ bốn loại; thêm Event ID 3, 7 và 11 làm số file có từ hai rule trở lên tăng từ 31 lên 37. Đây là phân tích sau trên dữ liệu đã biết ([nguồn](../reports/tradeoff-20261220/README.md)).

### 6.11. So sánh với SigmaHQ

Mười một rule SigmaHQ liên quan được chạy trên cùng 97 ca (76 phát triển, 11 v1, 10 v2) và so với phiên bản B. Một ca được tính là có cảnh báo nếu bất kỳ rule nào khớp.

| Hệ | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SigmaHQ (11 rule) | 41 | 28 | 1 | 27 | 59,42% | 97,62% | 73,87% | 50,91% |
| Đồ án (phiên bản B) | 42 | 1 | 0 | 54 | 97,67% | 100% | 98,82% | 1,82% |

*Bảng 6.8 — So sánh trên 97 ca. Nguồn: [sigma-baseline](../reports/sigma-baseline-20261210/summary.md).*

Phép so sánh này có lợi cho đồ án, vì 87 trong 97 ca đã được dùng để điều chỉnh rule, còn rule SigmaHQ được giữ nguyên. Rule SigmaHQ được chấm bằng bộ chuyển đổi tự viết, không phải SIEM. Kết quả cho thấy ngữ cảnh giúp giảm báo nhầm trên tập này, không chứng minh detector tốt hơn SigmaHQ nói chung.

### 6.12. Đối chiếu với MITRE ATT&CK

Bảng dưới đối chiếu bản hiện tại với hành vi trong mô tả của [T1218.005](https://attack.mitre.org/techniques/T1218/005/) và [T1218.011](https://attack.mitre.org/techniques/T1218/011/) (ATT&CK v20.1). Cột bằng chứng phân biệt capture từ máy Windows với unit test trên event giả lập.

| Kỹ thuật | Hành vi | Mức phủ | Rule | Bằng chứng |
|---|---|---|---|---|
| T1218.005 | HTA từ URL | Có | M1 | Capture |
| T1218.005 | Script inline, gồm scriptlet từ xa | Có | M1, M7 | Capture |
| T1218.005 | HTA cục bộ | Một phần: cần hành vi tiếp theo hoặc vị trí bất thường | M1, M2, M4, M8 | Capture cho M2; unit test cho phần còn lại |
| T1218.005 (ví dụ thực tế) | Đổi tên `mshta` | Có | M6 | Unit test |
| T1218.011 | `javascript:` với `RunHTMLApplication` | Có | R1, M3 | Capture |
| T1218.011 | `Control_RunDLL`, `Control_RunDLLAsUser` | Có ở vị trí đáng ngờ hoặc target khác CPL | R6 | Capture |
| T1218.011 | ClickOnce | Một phần: URL, UNC, Temp, Public | R9 | Unit test |
| T1218.011 | DLL hệ thống bị lợi dụng | Một phần: theo bảng API | R3, R5 | Capture cho `zipfldr`, `url`; unit test cho phần còn lại |
| T1218.011 | Gọi bằng ordinal, export có hậu tố W/A | Có với API trong bảng và module ở vị trí đáng ngờ | R1, R3–R9 | Capture cho ordinal; unit test cho hậu tố |
| T1218.011 | Ngụy trang tên, đuôi hoặc đường dẫn DLL | Có ở vị trí đáng ngờ | R1, R12 | Capture cho đuôi lạ; unit test cho phần còn lại |
| T1218.011 (ví dụ thực tế) | `comsvcs.dll` MiniDump | Có | R8, R13 | Capture công khai OTRF |
| T1218.011 (ví dụ thực tế) | Đổi tên `rundll32` | Có | R10 | Unit test |
| T1218.011 (ví dụ thực tế) | Không arguments, kết nối ra ngoài | Có | R2 | Unit test |

*Bảng 6.9 — Mức phủ ATT&CK, lập ở bản 21 rule và còn đúng cho bản 26 rule; R2 được bổ sung R14 cho trường hợp không có kết nối mạng. Nguồn: [ma trận độ phủ](../coverage/matrix.md), [test_mitre_gap_rules.py](../tests/test_mitre_gap_rules.py).*

Hai phân tích của MITRE cũng được dùng làm mốc. AN1308 gợi ý theo dõi DLL lạ được `rundll32` nạp, tương ứng R12. AN1397 gợi ý nối `mshta` với file được tạo, kết nối mạng và tiến trình con, tương ứng M8, M1 và M2.

Những trường hợp **chưa phát hiện** gồm: HTA cục bộ ở thư mục người dùng không có hành vi tiếp theo; shortcut `.url` ở thư mục thường; `davclnt.dll`; `rundll32` có arguments kết nối ra ngoài; ordinal của API trên bản Windows khác build 26100. Vì phần lớn nhánh mới chỉ có unit test, đồ án **không tuyên bố đã kiểm chứng toàn bộ** hai kỹ thuật này. Các kỹ thuật con khác của T1218 nằm ngoài phạm vi, vì đề bài yêu cầu chọn hai LOLBin.

---

## Chương 7 — Kiểm thử và tái lập

### 7.1. Unit test

Toàn bộ test chạy bằng pytest trên Python 3.14.4 (repo yêu cầu Python 3.10 trở lên), pytest 9.0.2:

```text
108 passed, 377 subtests passed
```

Không có test fail. Bản tải từ GitHub dự kiến báo 103 đạt và 5 bỏ qua, vì bốn test cần file PPTX và một test cần log OTRF, các file này chỉ giữ cục bộ. Mười file test bao phủ detector offline, evaluator, bằng chứng DNS, các nhánh rule Mshta, Rundll32 handler, executable proxy, chế độ stream và các nhánh bổ sung theo MITRE: `tests/test_detector.py`, `tests/test_evaluate.py`, `tests/test_stream.py`, `tests/test_mshta_rules.py`, `tests/test_rundll32_handlers.py`, `tests/test_executable_proxy.py`, `tests/test_mitre_gap_rules.py`, `tests/test_score_external_attacks.py`, `tests/test_dns_evidence.py`, `tests/test_slide_numbers.py`, cùng fixtures trong `tests/fixtures/`. Lệnh chạy:

```bash
python3 -m pytest -q
# hoặc theo README:
python3 -m unittest discover -s tests -v
```

Báo cáo ghi nhận môi trường thực thi là Python 3.14.4; README của repo ghi yêu cầu 3.10+, nên cần chạy lại trên đúng phiên bản môi trường nộp nếu nhà trường quy định cụ thể.

### 7.2. Tái lập bảng 76 capture

Điều kiện: bản clone Git có đủ lịch sử chứa commit `05773b1` và `b201880`, Python 3.10+. Công cụ lấy hai phiên bản detector từ Git và xác minh SHA-256 của từng capture theo manifest; với log trong Git, SHA-256 được tính sau chuẩn hóa CRLF thành LF. Từ thư mục gốc:

```bash
python3 tools/replay_rule_baseline.py
python3 tools/replay_rule_baseline.py --output ket-qua-moi.json
```

Lệnh thứ hai lưu thêm JSON theo kịch bản và rule khớp; công cụ từ chối ghi đè file đã tồn tại. Nguồn: docs/12 mục "Tái lập bảng kết quả từ repo".

### 7.3. Tái lập benchmark luồng

```bash
python3 tools/benchmark_stream.py
```

Công cụ đối chiếu bản offline và stream trên cùng luồng, tính kết quả theo nhãn kịch bản từ manifest, và in thống kê bản ghi trùng, đến lệch thứ tự, quá hạn. Kết quả của bản 26 rule nằm tại `reports/rules26-20261219/stream-replay.json`.

Hai bộ held-out và bộ benign mở rộng được chấm lại bằng detector hiện tại với lệnh:

```bash
python3 tools/evaluate_current_detector.py
```

Lệnh này cần các thư mục `raw/` tương ứng, chưa có trên nhánh `main` công khai.

### 7.4. Kiểm chứng trong VM

Ba đường kiểm chứng độc lập được ghi tài liệu: (1) thu thủ công bằng `capture-run.ps1` + `export-sysmon.ps1`; (2) tự động qua `tools/vm_lab.py RUN_ID` khi QEMU Guest Agent đã cấu hình; (3) chạy một Atomic test local-only qua `tools/atomic_vm_lab.py ART-R02 T1218.011-2`. Ngoài ra có hai script thử log nhiễu (`tools/test-interleaved-stream.ps1`, `tools/test-mixed-benign-stream.ps1`) — theo docs/13, phần xử lý mới được xác minh trên máy phân tích với dữ liệu giả lập, còn việc thu 120 tiến trình lành tính trong VM sẽ được xác minh khi chạy script thứ hai. Báo cáo giữ nguyên phân biệt này, không coi là đã hoàn tất.

### 7.5. Checklist bàn giao

Theo docs/11 mục 13, một run chỉ được coi là hợp lệ khi: run ID duy nhất; chỉ một scenario trong run; có mục đích, nhãn dự kiến và thời gian; raw Sysmon JSONL giữ nguyên; đã review event và GUID mục tiêu; detector chạy mà không đọc label; journal được xác nhận sau review; evaluator tạo outcome đúng đơn vị run; log nhạy cảm không đưa lên repo công khai; metric được mô tả đúng phạm vi pilot. Trong repo hiện tại, checklist này vẫn ở dạng `[ ]` dù phần lớn nội dung đã được thực hiện — đây là điểm cần cập nhật trước khi nộp.

### 7.6. Trạng thái repository

Mốc công khai là commit `ea1824f` trên nhánh `main` (27 commit, 27/11/2026), ứng với phiên bản A. Các phiên bản sau và kết quả tháng 12 được công bố ngày 20/12/2026 dưới dạng code, rule, test, quy trình, nhãn, hash và số liệu tổng hợp. Log thô và kết quả từng ca của các bộ tháng 12 chỉ giữ cục bộ theo [CONTRIBUTING.md](../CONTRIBUTING.md), vì chúng chứa tên máy, tài khoản và SID.

---

## Chương 8 — Hạn chế và hướng phát triển

### 8.1. Recall của bản hiện tại dựa trên ít ca

Đây là hạn chế quan trọng nhất. Recall 90% của bản 26 rule chỉ dựa trên 10 file log công khai, nên khoảng tin cậy rất rộng (59,6–98,2%) và chưa khẳng định được là đạt mục tiêu 85%. Recall và FPR đến từ hai nguồn khác nhau nên không được ghép thành một Precision. Các ca còn lọt rơi vào bốn nhóm: DLL tương đối không rõ nguồn, hàm hệ thống chưa có trong danh sách, HTA cục bộ không để lại dấu vết khác, và tiến trình cha bị giả mạo. Hướng khắc phục: thu thêm tối thiểu 15 ca mô phỏng hợp lệ cho mỗi binary trong cùng môi trường với benign, theo [hướng dẫn held-out v3](../tools/heldout3/README.md), và không sửa rule theo dữ liệu vòng 3 rồi dùng lại chính nó để chấm.

### 8.2. Báo nhầm với phần mềm nội bộ

Trên benign v5, 6 trong 14 ca sát ranh giới và 2 trong 11 ca quản trị từ xa bị báo nhầm, gồm HTA nội bộ chạy file lệnh, DLL không ký trong AppData, cài font bằng INF và công cụ triển khai từ xa. Từ bản 26 rule, HTA qua IP private không kèm hành vi khác chỉ còn ở mức `low`; đổi lại, ca P03 không còn được báo động. Khi triển khai, tổ chức có ứng dụng HTA nội bộ cần danh sách cho phép riêng. Hướng khắc phục: thu thêm benign từ ứng dụng nội bộ thật trước khi đổi điều kiện.

### 8.3. Machine learning F01–F15 chưa huấn luyện

README nêu rõ phiên bản nộp dùng detector theo rule; Logistic Regression chỉ được giữ trong tài liệu nghiên cứu. Trong repo không có `sklearn`, không có script train, không có model và không có dataset processed dạng CSV/Parquet. Schema F01–F15 trong docs/10 mục 10 là **dự kiến**, gồm các đặc trưng như `is_mshta`, `is_rundll32`, `filename_mismatch`, `non_system_binary_path`, `has_url`, `has_inline_script`, `target_in_user_writable_path`, `is_ordinal_export`, `unusual_target_extension`, `cmd_length`, `special_char_ratio`, `suspicious_parent`, `spawns_suspicious_child`, `child_spawn_speed`, `has_network_connection`. Tài liệu ghi rõ tại docs/10: "Logistic Regression chưa được huấn luyện hoặc đánh giá. Vì vậy không được mô tả bộ 15 feature bên dưới là mô hình đã hoàn thành." Hướng phát triển: xuất feature từ chính detector, chia train/test theo scenario (không theo event), fit scaler chỉ trên train, và báo cáo song song rule và ML trên cùng tập test.

### 8.4. Sigma chưa kiểm chứng trên SIEM

Các file trong `rules/` là YAML tham khảo. Chưa có bước chuyển đổi sang backend cụ thể (Splunk, Elastic, Sentinel) và chưa đo false positive trên dữ liệu SIEM thật. Do đó không thể tuyên bố rule Sigma tương đương detector Python về hành vi. Hướng phát triển: chọn một backend, viết test case chuyển đổi, so sánh alert trên cùng log.

### 8.5. Nhiều rule chưa có bằng chứng từ capture của nhóm

Trong 76 capture phát triển, R2, M4, M6, R8, R9, R10 không khớp ca nào. Trên log tấn công công khai (mục 6.9), R2, R8 và M4 đã khớp ca thật; M7, R12 và R13 cũng có thêm ca khớp ngoài OTRF và benign. R10 chỉ khớp một log có đường dẫn bị ghi hai dấu `\\`, nên chưa được coi là bằng chứng. M8 vẫn chỉ có capture OTRF và một báo nhầm trên benign v3; M6 và R9 chưa khớp ca tấn công thật nào. M9 khớp một ca OneNote trong dữ liệu phát triển, một ca Word mà M1 cũng bắt và một ca PowerPoint mà chỉ M9 bắt ở vòng 3; M10 cũng có một ca thật ở vòng 3; VM không có Office nên chưa đo được báo nhầm của nó. Cấu hình Sysmon của ba bộ tháng 12 không ghi Event ID 3, nên các nhánh dùng kết nối mạng cũng chưa được đo thêm. Nhánh đường dẫn tương đối của R1 dùng một danh sách tên DLL hệ thống không đầy đủ và có thể báo nhầm DLL ngoài danh sách. Event ID 7 có khối lượng lớn; chi phí thu thập khi triển khai chưa được đo. Hướng phát triển: thu capture cho từng nhánh và báo cáo precision/recall theo rule.

### 8.6. Giới hạn dữ liệu và nhãn

Bộ benign nhỏ và ít ngữ cảnh so với môi trường doanh nghiệp; 20 capture SOCBED không có nhãn benign xác nhận cho từng tiến trình, chỉ dựa trên nhật ký thí nghiệm và ngữ cảnh. Marker vô hại chỉ mô phỏng một phần hành vi, nên kết quả không chứng minh phát hiện mọi mã độc dùng LOLBin. Ngoài ra, một số run chỉ có `results.jsonl` và `review.json` mà không có evaluation JSON (16/39 thư mục run), nên việc tổng hợp theo run cần dùng bảng replay tập trung thay vì cộng thủ công.

**Event ID 22 chưa có dữ liệu lành tính.** Các bộ log lành tính dùng để đánh giá không có bản ghi DNS, và phần lớn ca dùng IP hoặc `localhost`. Vì vậy nhóm chỉ dùng tên miền làm bằng chứng, chưa đặt rule cảnh báo riêng. Cấu hình Sysmon và script thu đã ghi được Event ID 22 trong VM với năm ca thử vô hại, nhưng số ca này chỉ đủ kiểm tra chức năng. Với `rundll32`, truy vấn DNS có thể do tiến trình khác thực hiện, ví dụ `spoolsv.exe`, nên không nối được qua `ProcessGuid`. Hướng phát triển: thu thêm ca lành tính có truy vấn tên miền cho mỗi binary, rồi đo báo nhầm trước khi thêm rule.

### 8.7. Hình ảnh và tài liệu

Các ảnh chụp trong `reports/` là bằng chứng của từng lượt chạy, phần lớn chỉ thấy màn hình khóa vì kịch bản chạy ở session 0; repo chưa có ảnh minh họa dùng cho báo cáo. Ba sơ đồ Mermaid trong báo cáo này là bản nháp đầu tiên; trước khi nộp cần render và kiểm tra hiển thị, đồng thời bổ sung sơ đồ process tree thực tế từ một capture đại diện nếu giảng viên yêu cầu bằng chứng trực quan.

### 8.8. Môi trường và phiên bản

Test được chạy trên Python 3.14.4, trong khi tài liệu repo ghi 3.10+. Cần xác nhận phiên bản Python mà nhà trường hoặc máy chấm dùng, và lưu lại phiên bản pytest/PyYAML. Nếu nộp kèm video demo, cần kiểm tra video không lộ thông tin máy hoặc dữ liệu cá nhân theo SAFETY.md.

---

## Chương 9 — Kết luận

Đồ án đã hoàn thành một quy trình phát hiện lạm dụng hai LOLBin từ telemetry Sysmon, với dataset 76 capture có manifest và SHA-256, các bộ held-out, 110 ca benign mở rộng hợp lệ, 26 rule giải thích được, evaluator theo run và công cụ tái lập. Yêu cầu của đề bài về số kịch bản, telemetry, detector và chỉ số đều được đáp ứng.

Trên tập phát triển, bản hiện tại đạt TP 34, FP 0, TN 42, FN 0, và chế độ luồng khớp hoàn toàn với bản ngoại tuyến ở ba mức nhiễu. Trên 39 file log tấn công công khai đầu tiên, bản 21 rule đạt Recall 76,9%, còn bản 12 rule đạt 41,0%. Bản 26 rule, chấm một lần trên dữ liệu mới, bắt 9/10 file (khoảng tin cậy 95%: 59,6–98,2%) và báo nhầm 8/50 ca lành tính (16%), không có ca thường ngày nào. Các vòng dùng bộ dữ liệu khác nhau nên không nối thành một đường tăng liên tục. Phiên bản 12 rule trước đó đạt Precision 80% và Recall 100% trên held-out v2, nhưng chỉ với 4 ca mô phỏng. So với ATT&CK, logic rule đã phủ phần lớn hành vi được mô tả, trong đó nhiều nhánh mới chỉ được kiểm tra bằng unit test.

Kết quả có giá trị như một baseline rule có thể giải thích và tái lập, không phải một hệ thống đã được chứng minh trong môi trường thật. Việc cần làm trước tiên là thu thêm ca mô phỏng cho held-out v3 để đo Recall và báo nhầm trên cùng một bộ có đủ bốn loại sự kiện. Sau đó là thu benign cho ClickOnce và thư mục người dùng, kiểm chứng M6, M8 và R9 trên ca thật, và nếu còn thời gian thì hiện thực hóa schema F01–F15 để so sánh rule với ML trên cùng đơn vị đánh giá.

---

## Phụ lục A — Danh mục 76 run_id

Nguồn: [evaluation/baseline-76-v1/manifest.json](../evaluation/baseline-76-v1/manifest.json), trường `cases` (76 phần tử). Mỗi tên dưới đây là một capture đại diện; SHA-256 chi tiết xem trong manifest.

| Nhóm | Số case | Danh sách run_id |
|---|---:|---|
| Rundll32 — simulated_abuse | 20 | `POC-R01-01`, `POC-R02-01`, `POC-R03-01`, `POC-R04-01`, `POC-R05-01`, `POC-R06-01`, `POC-R07-01`, `POC-R08-01`, `POC-R09-01`, `POC-R10-COMMA-01`, `POC-R11-01`, `POC-R12-01`, `POC-R13-01`, `RUNDLL-BASE-03`, `POC-R15-01`, `POC-R16-01`, `VAR-R7-ORD-01`, `VAR-R1-NAME-01`, `VAR-R3-PATH-01`, `VAR-R8-PARENT-01` |
| Mshta — simulated_abuse | 14 | `POC-M01-01` … `POC-M10-01` (10), `VAR-M-H1-NAME-01`, `VAR-M-H2-PATH-01`, `VAR-M-H3-PARENT-01`, `VAR-M-H4A-API-01` |
| Rundll32 — benign (Nextron) | 7 | `nextron_win10-client`, `nextron_win11-client`, `nextron_win2022-ad`, `nextron_win11-client-2023`, `nextron_win2022-azure`, `nextron_win2022-standalone`, `nextron_win7-x86` |
| Rundll32 — benign (SOCBED) | 20 | `socbed_host1_bestpractice_it01` … `it10`, `socbed_host2_bestpractice_it01` … `it10` |
| Mshta — benign | 15 | `BEN-M01-01` … `BEN-M12-01` (12), `BEN-M-URL01-01`, `BEN-M-URL02-01`, `BEN-M-URL03-01` |

*Bảng A.1 — 76 case theo nhóm. Nguồn: manifest đánh giá; đối chiếu docs/12.*

## Phụ lục B — Lệnh tái lập

```bash
# 1. Kiểm tra môi trường (Python 3.10+)
python3 --version

# 2. Chạy toàn bộ test
python3 -m pytest -q
# hoặc
python3 -m unittest discover -s tests -v

# 3. Chạy detector trên dữ liệu mẫu
python3 -m detector.detect --input samples/sysmon-synthetic.jsonl

# 4. Tái lập bảng trước/sau trên 76 capture
python3 tools/replay_rule_baseline.py

# 5. Benchmark offline so với streaming
python3 tools/benchmark_stream.py

# 5b. Chấm held-out và benign mở rộng bằng detector hiện tại
python3 tools/evaluate_current_detector.py

# 6. Chạy kịch bản gộp và demo (trên máy phân tích)
python3 tools/test_dataset_mixed_stream.py

# 7. Trong Windows VM: thu log thủ công
#    .\capture-run.ps1 -RunId B02-01 -Label benign -Description "..."
#    .\export-sysmon.ps1 -OutputPath .\run-sysmon.jsonl -StartTime (Get-Date).AddHours(-1)
# 8. Trong Windows VM: đọc Sysmon trực tiếp
python3 -m detector.live --state live-sysmon.sqlite

# 9. Tổng hợp nhiều run
python3 tools/summarize_runs.py
```

Điều kiện tái lập bảng 76 capture: clone Git có đủ lịch sử chứa `05773b1` và `b201880`; SHA-256 được tính sau chuẩn hóa CRLF→LF. Xem docs/12 mục "Tái lập bảng kết quả từ repo".

## Phụ lục C — Checklist an toàn

Dựa trên [SAFETY.md](../SAFETY.md) và docs/11 mục 13:

- [ ] Chỉ dùng VM do nhóm kiểm soát, đã kiểm tra snapshot và rollback.
- [ ] Chỉ dùng marker vô hại; không payload phá hoại, C2 Internet, credential theft, exfiltration hay persistence ngoài phạm vi.
- [ ] Kiểm tra cấu hình mạng, xác nhận cô lập thực tế thay vì chỉ tin nhãn "host-only".
- [ ] Không chạy mô phỏng trên máy làm việc hằng ngày.
- [ ] Trước khi chạy: ghi mục đích, thời gian, run ID; kiểm tra phạm vi tác động.
- [ ] Sau khi chạy: xuất log và nhật ký trước rollback; phân biệt hoàn tất, bị chặn, lỗi.
- [ ] Nếu thấy hành vi ngoài dự kiến: dừng, cô lập VM, ghi nhận và trao đổi với GVHD.
- [ ] Không đưa tên máy, tài khoản, dữ liệu cá nhân hoặc log nhạy cảm vào báo cáo công khai.
- [ ] Run ID duy nhất; mỗi run chỉ một scenario; journal xác nhận sau review.
- [ ] Detector chạy không đọc label; metric mô tả đúng phạm vi pilot.

## Phụ lục D — Đối chiếu nguồn số liệu

| Số liệu | Giá trị | Nguồn |
|---|---|---|
| Tổng capture | 76 (34 mô phỏng, 42 benign) | `evaluation/baseline-76-v1/manifest.json`; docs/12 |
| Rundll32 | 16 PoC + 4 biến thể + 27 benign | docs/12 mục "Bộ dữ liệu"; manifest |
| Mshta | 10 PoC + 4 biến thể + 15 benign | docs/12; manifest |
| TP/FP/FN/TN trước/sau | Bảng 6.1 | docs/12 mục "Kết quả trước và sau"; manifest `published_counts` |
| Phân rã FP | Bảng 6.2 | docs/12 cùng mục |
| 53 tiến trình báo nhầm SOCBED | 53 | docs/12 |
| Streaming 3 mức | Bảng 6.4 | `reports/rules26-20261219/stream-replay.json` |
| Held-out v1 (phiên bản A) | TP 4, FP 3, TN 4, FN 0 | `reports/heldout-20261210-rerun/heldout-evaluation-11.json` |
| Held-out v2 (phiên bản B) | TP 4, FP 1, TN 5, FN 0 | `reports/heldout2-20261210/heldout2-evaluation.json` |
| Benign mở rộng (B / C) | 7 / 8 FP trên 110 ca | `reports/benign-expansion-20261210/evaluation.json`; `reports/rules21-20261219/evaluation.json` |
| Log tấn công công khai, đợt 1 (C, đóng băng) | TP 16, FN 4 trên 20 file | `reports/external-attacks-20261219/evaluation.json` |
| Log tấn công công khai, đợt 2 (C, đóng băng) | TP 14, FN 5 trên 19 file | `reports/external-attacks2-20261219/evaluation.json` |
| Log tấn công vòng 3 (E, đóng băng) | TP 9, FN 1 trên 10 file | `reports/round3-20261219/evaluation.json` |
| Benign v5 (E, đóng băng) | 8 FP trên 50 ca | `reports/round3-20261219/evaluation-benign.json` |
| Dữ liệu đã biết, chạy lại bằng E | v1: FN 1; v2: FP 0; benign mở rộng: FP 4/110 | `reports/rules26-20261219/evaluation.json` |
| Đánh đổi telemetry (E) | 62/67 ở cả ba mức | `reports/tradeoff-20261220/evaluation.json` |
| Log tấn công vòng 2 (D, đóng băng) | TP 15, FN 3 trên 18 file | `reports/round2-20261219/evaluation.json` |
| Benign v4 (D, đóng băng) | 12 FP trên 50 ca | `reports/round2-20261219/evaluation-benign.json` |
| Benign v3 (C, đóng băng) | 9 FP trên 49 ca | `reports/heldout3-20261219/evaluation-benign.json` |
| So sánh SigmaHQ | Bảng 6.8 | `reports/sigma-baseline-20261210/summary.md` |
| Pilot | TP 9, FP 0, TN 4, FN 3; P 1,0; R 0,75; F1 0,857; FPR 0 | `reports/pilot-evaluation.json` |
| Kịch bản gộp | 5/5 chuỗi; TP 5, FP 0, TN 120, FN 0 | `reports/rules26-20261219/mixed-stream.json` |
| Demo (phiên bản A) | 120 benign: 9 cảnh báo; 117 benign: 6 cảnh báo | docs/14 |
| Live VM | Bookmark 20034→20067→20077→20275; accepted 115→312 | docs/13 mục "Kiểm chứng trong VM D05" |
| Detector ON OFF | Checkpoint 22903; M2 high, verified_guid | docs/14 mục 2 |
| Unit test | 108 passed, 377 subtests, 0 fail | lần chạy `python3 -m pytest -q` ngày 22/12/2026 |
| Phiên bản detector so sánh | `05773b1` và `b201880` | manifest; docs/12 |
| Mốc công khai trước bản cập nhật | `ea1824f` | Git |

*Bảng D.1 — Bảng đối chiếu nguồn. Mọi số liệu trong báo cáo đều truy được về các file trên; không có số liệu ước lượng hoặc tự sinh.*
