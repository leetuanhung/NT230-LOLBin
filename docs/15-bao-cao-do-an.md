# Phát hiện lạm dụng LOLBins: mshta.exe và rundll32.exe từ telemetry Sysmon

> **Trạng thái:** bản nháp báo cáo đồ án, tổng hợp từ tài liệu và số liệu đã công bố trong chính repository này. Các ô `[Điền ...]` là chỗ cần người dùng bổ sung, không phải nội dung đã có. Mọi con số trong báo cáo đều lấy từ file nguồn được ghi ngay dưới bảng hoặc trong câu.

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

Báo cáo trình bày một quy trình phát hiện lạm dụng hai binary hợp pháp của Windows là `mshta.exe` (MITRE ATT&CK T1218.005) và `rundll32.exe` (T1218.011), dựa trên telemetry Sysmon Event ID 1 và Event ID 3 thu trong máy ảo có snapshot. Nhóm xây dựng 12 rule giải thích được, chia thành hai họ M1–M5 cho Mshta và R1–R7 cho Rundll32, chạy ở ba chế độ: ngoại tuyến trên file JSONL, theo luồng có giữ ngữ cảnh, và đọc trực tiếp kênh Sysmon trong Windows VM. Bộ đánh giá gồm 76 capture đại diện: 20 capture Rundll32 mô phỏng (16 PoC và 4 biến thể), 14 capture Mshta mô phỏng (10 PoC và 4 biến thể), 27 capture benign Rundll32 từ hai bộ công khai và 15 capture benign Mshta tự thu. Trên tập phát triển này, sau khi điều chỉnh R1 và M1, Rundll32 đạt TP 20, FP 0, TN 27 (Precision, Recall và F1 đều 100%, FPR 0%), Mshta đạt TP 14, FP 3, TN 12 (Precision 82,35%, Recall 100%, F1 90,32%, FPR 20%). Ba false positive còn lại đều là HTA lành tính mở qua HTTP loopback. Detector theo luồng cho kết quả khớp hoàn toàn với bản ngoại tuyến trên cùng đầu vào, không sinh cảnh báo trùng. Báo cáo cũng nêu rõ các giới hạn: đánh giá trên tập phát triển chưa có held-out, ba FP loopback chưa có đối chứng, hướng Logistic Regression với schema F01–F15 mới dừng ở thiết kế, và các file Sigma chưa được kiểm chứng trên backend SIEM.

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

Đóng góp thực nghiệm gồm: bộ 76 capture có SHA-256 trong manifest đánh giá; 12 rule Python có unit test; hai vòng điều chỉnh rule (R1 và M1) có phân tích nguyên nhân false positive; bộ xử lý luồng giữ ngữ cảnh theo GUID với cửa sổ tương quan; công cụ replay và benchmark tái lập bảng kết quả; hai ca kiểm thử trong VM (Alert Demo và Detector ON OFF). Đóng góp phương pháp là cách tách ba lớp dữ liệu (telemetry gốc, kết quả detector, journal ground truth) để tránh rò rỉ nhãn vào quyết định cảnh báo.

### 1.5. Cấu trúc báo cáo

Chương 2 trình bày cơ sở lý thuyết về LOLBin và các lớp phát hiện. Chương 3 mô tả phương pháp, kiến trúc pipeline và định nghĩa chỉ số. Chương 4 trình bày thiết kế thực nghiệm và dataset. Chương 5 mô tả detector và 12 rule. Chương 6 tổng hợp kết quả đánh giá. Chương 7 trình bày kiểm thử và tái lập. Chương 8 nêu hạn chế và hướng phát triển. Chương 9 kết luận. Phụ lục A–D chứa bảng run_id, lệnh tái lập, checklist an toàn và bảng đối chiếu nguồn số liệu.

---

## Chương 2 — Cơ sở lý thuyết

### 2.1. LOLBin và bài toán phát hiện

LOLBin không phải malware; chúng là công cụ hợp pháp bị dùng sai. Hệ quả là mọi rule chỉ dựa trên tên binary sẽ tạo false positive lớn trong môi trường thật, nơi quản trị viên hợp pháp cũng gọi các binary này. Tài liệu [docs/05-the-gioi-detect-lolbins.md](05-the-gioi-detect-lolbins.md) tổng hợp bốn lớp phát hiện thường gặp: luật theo command line, luật theo quan hệ parent–child, tương quan process với network, và lớp bổ sung identity/prevalence/investigation. Báo cáo này ánh xạ ba lớp đầu vào detector, còn lớp thứ tư được dùng khi phân tích false positive.

Cần phân biệt *detection* và *prevention*. Detection ghi nhận, cảnh báo để analyst điều tra; prevention chặn bằng policy như Application Control hay ASR. Báo cáo không tuyên bố rule có khả năng chặn.

### 2.2. mshta.exe

`mshta.exe` là trình chạy Microsoft HTML Application (HTA): một tệp HTML kèm script (VBScript/JScript) được thực thi như ứng dụng. Các dấu hiệu ngữ cảnh thường dùng để phân biệt dùng hợp pháp và lạm dụng gồm: tham số chứa URL hoặc UNC, script inline (`javascript:`, `vbscript:`), HTA ở vùng người dùng ghi được, tiến trình con bất thường (CMD, PowerShell, `rundll32`, `regsvr32`), giao thức `about:` chứa script, hoặc tham số `-Embedding`/`/Embedding` liên quan COM activation. Trong đồ án, các dấu hiệu này được cài đặt thành M1–M5 (Chương 5).

### 2.3. rundll32.exe

`rundll32.exe` gọi một hàm export trong DLL theo cú pháp `rundll32 <dll>,<export> <args>`; export có thể viết bằng tên hoặc bằng số thứ tự (`#141`). Lạm dụng thường lợi dụng các cặp DLL/export hợp pháp có sẵn (ví dụ nhóm `url.dll`, `pcwutl.dll`, `zipfldr.dll`, `shell32.dll`, `desk.cpl`, hoặc cài đặt INF qua `advpack`/`setupapi`) để mở tệp, chạy script hoặc tải nội dung. Detector của đồ án cài đặt R1–R7 cho các nhóm hành vi này, đồng thời thêm R2 tương quan với kết nối mạng.

### 2.4. Ánh xạ MITRE ATT&CK

`mshta.exe` thuộc T1218.005 (Mshta) và `rundll32.exe` thuộc T1218.011 (Rundll32), cùng nhóm *System Binary Proxy Execution*. Ánh xạ này chỉ đúng theo hành vi, không đúng cho mọi lần chạy hợp pháp; [docs/00-de-bai-goc.md](00-de-bai-goc.md) nhắc rõ điều này. Vì vậy detector không cảnh báo theo tên binary mà theo tổ hợp bằng chứng.

### 2.5. Từ rule sang machine learning

Ba họ phương pháp phát hiện là rule, anomaly và supervised learning. Rule dễ giải thích, nhanh triển khai, nhưng phụ thuộc người viết và dễ bỏ sót biến thể. Anomaly (Isolation Forest, LOF, One-Class SVM) không cần nhãn nhưng khó giải thích và thường nhiều false positive. Supervised (Logistic Regression) tận dụng nhãn scenario nhưng dễ overfit nếu tập nhỏ và phải chia train/test đúng. Tài liệu [docs/10-ghi-chu-tong-quan-do-an.md](10-ghi-chu-tong-quan-do-an.md) chọn rule baseline trước, dự kiến Logistic Regression trên cùng bộ feature; trạng thái hiện tại của phần ML được nêu ở Chương 8.

---

## Chương 3 — Phương pháp và kiến trúc

### 3.1. Nguyên tắc thiết kế

Ba nguyên tắc chi phối toàn bộ quy trình. Một là **nhãn độc lập**: nhãn `benign` hoặc `simulated_abuse` đến từ thiết kế scenario và bằng chứng chạy, không lấy cảnh báo của detector làm ground truth. Hai là **không rò rỉ nhãn**: detector không đọc `label`, `run_id`, tên marker hay tên thư mục để quyết định. Ba là **tách lớp dữ liệu**: telemetry gốc, kết quả detector, và journal thí nghiệm là ba loại tệp riêng, không trộn.

### 3.2. Telemetry đầu vào

Nguồn chính là Sysmon. Event ID 1 (process creation) cung cấp `UtcTime`, `Computer`, `ProcessGuid`, `Image`, `OriginalFileName`, `CommandLine`, `IntegrityLevel`, `ParentProcessGuid`, `ParentImage`, `ParentCommandLine`. Event ID 3 (network connection) cung cấp `UtcTime`, `Computer`, `ProcessGuid`, `Image`, `Initiated`, `Protocol`, `SourceIp/Port`, `DestinationIp/Port`, `DestinationHostname`. `ProcessGuid` ổn định hơn PID nên được dùng làm khóa nối sự kiện cha–con và sự kiện mạng. Event ID 3 mặc định tắt trong nhiều cấu hình Sysmon; vì thế không thấy EID 3 không đồng nghĩa không có kết nối, và detector ghi rõ trường thiếu thay vì suy diễn (xem [docs/10-ghi-chu-tong-quan-do-an.md](10-ghi-chu-tong-quan-do-an.md) mục 5).

### 3.3. Pipeline và sơ đồ kiến trúc

Pipeline chuẩn gồm: scenario có nhãn → chạy trong VM → Sysmon ghi EID 1/3 → xuất JSONL → detector đọc telemetry và sinh alert → evaluator đối chiếu journal để gán TP/TN/FP/FN. Sơ đồ dưới đây mô tả kiến trúc này cùng ranh giới an toàn của lab.

```mermaid
flowchart LR
    A["Scenario có nhãn<br/>benign hoặc simulated_abuse"] --> B["Windows VM<br/>snapshot và rollback"]
    B --> C["Sysmon<br/>Event ID 1 và 3"]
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

Lab dùng Windows 10/11 VM tên `Win11-Malware` với ba mốc snapshot: `01-clean-windows`, `02-sysmon-installed`, `03-scenario-ready` (chi tiết trong [docs/11-quy-trinh-thu-log-detect-evaluate.md](11-quy-trinh-thu-log-detect-evaluate.md) mục 2). Sysmon được cấu hình ghi Event ID 1, và Event ID 3 được bật khi cần kiểm tra R2. VM không chứa dữ liệu thật; mạng được kiểm soát, chỉ dùng dịch vụ nội bộ. Sơ đồ quy trình thu thập dưới đây mô tả thứ tự thao tác và các điểm kiểm tra an toàn.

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

### 4.5. Quy trình một run

Mỗi run tạo các tệp: `raw/runs/RUN_ID/RUN_ID-sysmon.jsonl` (telemetry gốc), metadata run, `reports/runs/RUN_ID/RUN_ID-results.jsonl` (output detector), journal (ground truth) và `RUN_ID-evaluation.json` (TP/TN/FP/FN của run). Trong repo hiện có 40 thư mục `raw/runs/` và 39 thư mục `reports/runs/`; chỉ 16 run có file evaluation riêng, phần còn lại lưu results và review. Điều này phản ánh lịch sử phát triển: bảng 76 capture được đo bằng replay tập trung, không phải bằng cách cộng 76 evaluation rời.

---

## Chương 5 — Detector

### 5.1. Kiến trúc ba chế độ

Detector có ba chế độ dùng chung logic rule. **Offline** (`detector/detect.py`) đọc file JSONL, xuất một dòng cho mỗi Event ID 1 với `features`, `alerts`, `status`, `missing_fields`. **Streaming** (`detector/stream.py`) xử lý theo thứ tự đến, lập chỉ mục theo `(Computer, ProcessGuid)` và có thể cập nhật hoặc thu hồi cảnh báo khi bằng chứng đến muộn. **Live** (`detector/live.py`) đọc trực tiếp kênh Sysmon Operational trong Windows VM, lưu bookmark và ngữ cảnh vào SQLite để tiếp tục đọc sau khi dừng. Cả ba dùng chung hàm đánh giá từng tiến trình, nên kết quả phải nhất quán; Chương 6 kiểm tra điều này bằng benchmark.

Tham số của chế độ luồng: R2 dùng cửa sổ 60 giây theo `UtcTime`; bộ xử lý giữ sự kiện tiến trình một giờ, chấp nhận sự kiện đến chậm tối đa 10 giây so với sự kiện mới nhất, giới hạn 50.000 bản ghi; trạng thái quá hạn được loại khi thời gian sự kiện tiến lên. Thống kê ghi số bản ghi trùng, quá trễ và bị loại do giới hạn bộ đệm. Output là JSONL với `alert_id`, thao tác `upsert` hoặc `retract`, và evidence.

### 5.2. Đặc trưng

Detector trích đặc trưng từ `Image`, `OriginalFileName`, `CommandLine`, `ParentImage`, `ParentCommandLine` và liên kết GUID. Các nhóm đặc trưng chính: loại binary, có URL/UNC, có inline script, phân loại đường dẫn (system, user-writable, UNC), kiểu export (tên hoặc ordinal), đuôi tệp mục tiêu, nhóm API/DLL, chuỗi `about:`, tham số COM embedding, quan hệ cha–con, thời gian tạo tiến trình con và sự kiện mạng. Cùng những đặc trưng này được dùng làm bằng chứng trong alert và là cơ sở cho schema F01–F15 dự kiến của Logistic Regression (Chương 8).

### 5.3. Mười hai rule

| Rule | Điều kiện tóm tắt | Trường chính |
|---|---|---|
| M1 | `mshta` có URL, `javascript:`/`vbscript:` inline hoặc HTA qua UNC | Image, OriginalFileName, CommandLine |
| M2 | `mshta` tạo child thuộc nhóm theo dõi hoặc child từ user profile | Image, ParentImage, ParentProcessGuid, ProcessGuid, Computer |
| M3 | `about:` URI chứa HTML script tag, trong Mshta hoặc đúng cú pháp Rundll32/MSHTML/RunHTMLApplication | EID 1, parsed `html_*` |
| M4 | Target filesystem đầu tiên khác `.hta` ở user/UNC, hoặc HTA có path tương đối | EID 1, parsed `mshta_source_*` |
| M5 | Mshta có first argument `-Embedding` hoặc `/Embedding` | EID 1, `mshta_com_activation` |
| R1 | `rundll32` gọi inline script hoặc module từ user-writable/UNC | Image, OriginalFileName, CommandLine, ParentImage |
| R2 | `rundll32` không có arguments và tạo kết nối tới IP công cộng trong 60 giây | EID 1 + EID 3, UtcTime, DestinationIp/Port |
| R3 | Đúng cặp `pcwutl.dll/LaunchApplication` hoặc `zipfldr.dll/RouteTheCall` với target đọc được | Image, OriginalFileName, CommandLine |
| R4 | Đúng cặp API cài INF, đúng vị trí target và đuôi `.inf` | EID 1, module/export/arguments |
| R5 | `url.dll` OpenURL/FileProtocolHandler nhận script/executable ở target đầu tiên | EID 1, target extension |
| R6 | `shell32` Control_RunDLL/AsUser nhận target khác CPL, hoặc CPL ở user path/UNC | EID 1, target/path class |
| R7 | `desk.cpl` InstallScreenSaver nhận target `.scr` | EID 1, target extension |

*Bảng 5.1 — Mười hai rule. Nguồn: [detector/README.md](../detector/README.md) mục "Mười hai rule trong Python"; đặc tả Sigma tại `rules/`.*

Luồng quyết định dưới đây mô tả cách một sự kiện đi qua các nhánh rule. Sơ đồ chỉ thể hiện logic, không phải mã nguồn.

```mermaid
flowchart TD
    E1["Event ID 1<br/>process creation"] --> N["Chuẩn hóa trường<br/>và tính feature"]
    N --> Q{"Binary?"}
    Q -->|"mshta.exe"| M1["M1: URL / inline script / UNC"]
    Q -->|"mshta.exe"| M2["M2: child thuộc nhóm theo dõi"]
    Q -->|"mshta.exe"| M3["M3: about URI có HTML script"]
    Q -->|"mshta.exe"| M4["M4: target không phải .hta<br/>hoặc path tương đối"]
    Q -->|"mshta.exe"| M5["M5: tham số -Embedding"]
    Q -->|"rundll32.exe"| R1["R1: inline script hoặc module user-writable / UNC"]
    Q -->|"rundll32.exe"| R3["R3: pcwutl hoặc zipfldr proxy"]
    Q -->|"rundll32.exe"| R4["R4: cài INF đúng cặp API"]
    Q -->|"rundll32.exe"| R5["R5: url.dll mở file hoặc script"]
    Q -->|"rundll32.exe"| R6["R6: shell32 control panel bất thường"]
    Q -->|"rundll32.exe"| R7["R7: desk.cpl screensaver .scr"]
    Q -->|"khác"| NO["Không cảnh báo"]
    E3["Event ID 3<br/>network connection"] --> R2["R2: tương quan 60 giây<br/>với rundll32 không arguments"]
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
    AGG --> OUT["upsert hoặc retract<br/>JSONL output"]
```

*Sơ đồ 5.1 — Luồng quyết định của 12 rule. Nguồn: detector/README.md; [docs/13-detector-theo-luong.md](13-detector-theo-luong.md).*

### 5.4. Alert và mức độ

Mỗi alert ghi `rule_id`, `level`, `match_reason` và `evidence`. Mức `medium` dùng khi bằng chứng đơn lẻ (ví dụ URL trong arguments); `high` dùng khi có chuỗi cha–con xác minh bằng GUID. Trong chế độ luồng, M2 có thể nâng từ `medium` lên `high` dưới cùng `alert_id` nếu bản ghi cha đến sau; nếu bản ghi cha cho thấy cha là chương trình khác, detector thu hồi cảnh báo tạm. Cơ chế này cho phép giữ ngữ cảnh mà không phát trùng.

### 5.5. Hai vòng giảm false positive

Vòng thứ nhất điều chỉnh R1. Nguyên nhân báo nhầm là feature `rundll_export_style=ordinal`: các lượt SOCBED gọi ordinal trên `EDGEHTML.dll` trong ngữ cảnh dịch vụ `wsappx`, và chỉ riêng ordinal đã đủ kích hoạt. Bản sửa giữ ordinal làm bằng chứng nhưng không dùng ordinal làm điều kiện duy nhất; R1 chỉ cảnh báo khi có inline script hoặc module ở user-writable/UNC.

Vòng thứ hai điều chỉnh M1. Nguyên nhân là `target_path_class=user_writable` và `has_url` đều xuất hiện khi mở HTA hợp lệ. Bản sửa giữ đường dẫn HTA cục bộ trong features nhưng M1 chỉ cảnh báo với URL, inline script hoặc HTA qua UNC. Hệ quả là 12 HTA cục bộ hết báo nhầm, trong khi hai PoC Mshta #6 và #9 vẫn được phát hiện nhờ nhánh URL và UNC.

### 5.6. Sigma

Thư mục `rules/` chứa M1–M5, R1, R3–R7 dưới dạng YAML tham khảo và đặc tả tương quan cho R2. Các file này chưa được chuyển đổi và kiểm chứng trên backend SIEM; chúng đóng vai trò tài liệu diễn đạt luật, không phải artifact đã chạy trong sản phẩm.

---

## Chương 6 — Kết quả đánh giá

### 6.1. Cách đọc kết quả

Toàn bộ kết quả dưới đây là **đánh giá phát triển**: cùng tập log được dùng để phân tích lỗi và kiểm tra bản sửa. Chưa có kết quả trên tập kiểm thử độc lập. Các tỷ lệ phản ánh 76 kịch bản và nguồn đã chọn, không đại diện cho môi trường doanh nghiệp.

### 6.2. Kết quả trước và sau khi giảm FP

| Bộ rule | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Rundll32 trước sửa | 20 | 15 | 0 | 12 | 57,14% | 100% | 72,73% | 55,56% |
| Rundll32 sau sửa | **20** | **0** | **0** | **27** | **100%** | **100%** | **100%** | **0%** |
| Mshta trước sửa | 14 | 15 | 0 | 0 | 48,28% | 100% | 65,12% | 100% |
| Mshta sau sửa | **14** | **3** | **0** | **12** | **82,35%** | **100%** | **90,32%** | **20%** |

*Bảng 6.1 — Kết quả 76 capture. Nguồn: docs/12 mục "Kết quả trước và sau khi giảm FP"; đối chiếu `published_counts` trong manifest.*

Sau sửa, tổng thể đạt 34 TP, 3 FP, 0 FN, 39 TN trên 76 đơn vị. Hai bản sửa không làm mất phát hiện nào: Recall giữ 100% ở cả hai nhánh. Điều này quan trọng vì một bản sửa chỉ giảm FP nhưng tăng FN sẽ không được chấp nhận.

### 6.3. Phân rã false positive

| Nhóm benign | Số lượt | FP trước | TN trước | FP sau | TN sau |
|---|---:|---:|---:|---:|---:|
| Rundll32 — Nextron | 7 | 0 | 7 | 0 | 7 |
| Rundll32 — SOCBED | 20 | 15 | 5 | 0 | 20 |
| Mshta — HTA cục bộ | 12 | 12 | 0 | 0 | 12 |
| Mshta — HTTP loopback | 3 | 3 | 0 | 3 | 0 |

*Bảng 6.2 — Phân rã FP theo nguồn benign. Nguồn: docs/12 cùng mục.*

Trước sửa, 15 capture SOCBED có tổng cộng **53 tiến trình mục tiêu bị báo nhầm**; bảng chính đếm 15 FP vì đơn vị là capture. Với Mshta, ba FP còn lại đều là HTA lành tính mở qua HTTP loopback — nhánh URL của M1 vẫn khớp, và đây là false positive đã biết, chưa có đối chứng để loại bỏ mà không mất khả năng phát hiện PoC dùng URL. Số lượt có cảnh báo ngay trên tiến trình gốc giảm từ 10 xuống 8 trong các PoC Mshta và từ 4 xuống 0 trong các biến thể, nhưng sáu kịch bản vẫn là TP nhờ cảnh báo trên tiến trình con đã nối GUID.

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

| Mức | Sự kiện | Lượt nhận | TP | FP | FN | TN | Cảnh báo trùng | RAM Python đỉnh |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Không thêm benign | 475 | 503 | 34 | 0 | 0 | 0 | 0 | 0,31 MiB |
| 42 capture benign | 1.928 | 2.042 | 34 | 3 | 0 | 39 | 0 | 1,06 MiB |
| Lặp benign 4 lần | 6.287 | 6.657 | 34 | 12 | 0 | 156 | 0 | 4,15 MiB |

*Bảng 6.4 — Benchmark offline và streaming. Nguồn: [reports/stream-replay-2026-11-27.json](../reports/stream-replay-2026-11-27.json); bảng tóm tắt tại docs/13 mục "Chạy lại thí nghiệm".*

Ở cả ba mức, kết quả offline và stream trùng nhau: `missing_rule_matches=0`, `extra_rule_matches=0`, `level_mismatches=0`. Mười hai FP ở mức tải cao là bốn bản sao của ba FP loopback đã biết, không phải lỗi mới. Có một cập nhật cảnh báo khi đủ bằng chứng ở mức 42 capture (trường `updates=1`, M2 parent field đến muộn). p95 thời gian xử lý một lô có cảnh báo lần lượt là 2,782 ms, 2,011 ms và 1,607 ms; số RAM là bộ nhớ cấp phát phía Python trong đoạn replay, gồm cả dữ liệu đối chiếu cảnh báo, không phải toàn bộ tiến trình. Độ trễ từ Windows Event Log đến cảnh báo chưa được đo.

### 6.6. Kịch bản gộp và demo

Kịch bản gộp trộn 15 tiến trình Mshta lành tính và 105 tiến trình Rundll32 lành tính với năm chuỗi Sysmon mô phỏng, giữ ngữ cảnh cha/mạng, căn thời gian và phát xen kẽ. Kết quả trên máy phân tích: **5/5 chuỗi được phát hiện, TP 5, FP 3, TN 117, FN 0**; ba FP đều là lượt HTTP loopback đã biết; 31 tiến trình lành tính nằm trong khoảng thời gian của các chuỗi mô phỏng; đầu vào gồm 132 bản ghi nguồn và 140 lượt nhận sau khi thêm bản ghi lặp. Nguồn: docs/13 mục "Kịch bản hỗn hợp gộp".

Hai lượt demo trong VM cho kết quả: lượt đầy đủ có 120 tiến trình lành tính, 5/5 chuỗi, 6 cảnh báo đúng và 3 cảnh báo nhầm M1 (tổng 9); lượt quay loại ba ca loopback khỏi đầu vào, giữ 117 tiến trình lành tính, vẫn 5/5 chuỗi với 6 cảnh báo đúng và 0 cảnh báo nhầm. Nguồn: [docs/14-hai-ca-kiem-thu-detector.md](14-hai-ca-kiem-thu-detector.md) mục 1.

### 6.7. Kiểm chứng live trong VM

Ca thứ nhất kiểm tra đọc bù khi detector dừng. Detector đang chạy đọc thêm 33 sự kiện, bookmark tiến từ `20034` đến `20067`; sau khi dừng, bookmark lưu trong SQLite là `20077` với bộ đếm `accepted` 115. Trong thời gian dừng, Sysmon ghi Event ID 1 của Notepad với `RecordId=20081` lúc 15:38:15 giờ VM (UTC+7). Sau khi bật lại cùng tệp SQLite, bookmark tiến đến `20275` và `accepted` tăng lên 312, xác nhận bộ đọc đã đi qua đoạn log phát sinh khi dừng. Ca này chứng minh đường thu và khả năng tiếp tục đọc, không đo chất lượng cảnh báo.

Ca thứ hai kiểm tra phát cảnh báo sau khi bật lại. Checkpoint lưu ở `22903` với `accepted=72`. Sau khi bật lại, detector in `action=upsert`, `rule_id=M2`, `level=high` cho sự kiện chuỗi `mshta.exe → cmd.exe /c calc.exe`, kèm `relationship=verified_guid`. Báo cáo không khẳng định số hiệu Atomic test cụ thể vì dòng lệnh tiến trình cha chưa đủ để xác nhận. Nguồn: docs/13 mục "Kiểm chứng trong VM D05"; docs/14 mục 2.

### 6.8. Kết quả pilot lịch sử

Ngoài đánh giá 76 capture, repo còn giữ kết quả pilot của một phiên bản pipeline và tập run khác: 16 run hợp lệ, 1 run bị loại (`B02-01`, lý do `run_not_successful`), TP 9, FP 0, TN 4, FN 3, Precision 1,0, Recall 0,75, F1 0,857, FPR 0. Nguồn: [reports/pilot-evaluation.json](../reports/pilot-evaluation.json). Đây là mốc lịch sử, không dùng để so sánh trực tiếp với bảng 76 capture vì khác đơn vị và khác tập dữ liệu.

---

## Chương 7 — Kiểm thử và tái lập

### 7.1. Unit test

Toàn bộ test chạy bằng pytest trên Python 3.14.4 (repo yêu cầu Python 3.10 trở lên), pytest 9.0.2:

```text
55 passed, 180 subtests passed in 0.44s
```

Không có test fail hay skip. Sáu file test bao phủ detector offline, evaluator, các nhánh rule Mshta, Rundll32 handler, executable proxy và chế độ stream: `tests/test_detector.py`, `tests/test_evaluate.py`, `tests/test_stream.py`, `tests/test_mshta_rules.py`, `tests/test_rundll32_handlers.py`, `tests/test_executable_proxy.py`, cùng fixtures trong `tests/fixtures/`. Lệnh chạy:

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

Công cụ đối chiếu bản offline và stream trên cùng luồng, tính kết quả theo nhãn kịch bản từ manifest, và in thống kê bản ghi trùng, đến lệch thứ tự, quá hạn. Kết quả mẫu nằm tại `reports/stream-replay-2026-11-27.json`. Nguồn: docs/13 mục "Chạy lại thí nghiệm".

### 7.4. Kiểm chứng trong VM

Ba đường kiểm chứng độc lập được ghi tài liệu: (1) thu thủ công bằng `capture-run.ps1` + `export-sysmon.ps1`; (2) tự động qua `tools/vm_lab.py RUN_ID` khi QEMU Guest Agent đã cấu hình; (3) chạy một Atomic test local-only qua `tools/atomic_vm_lab.py ART-R02 T1218.011-2`. Ngoài ra có hai script thử log nhiễu (`tools/test-interleaved-stream.ps1`, `tools/test-mixed-benign-stream.ps1`) — theo docs/13, phần xử lý mới được xác minh trên máy phân tích với dữ liệu giả lập, còn việc thu 120 tiến trình lành tính trong VM sẽ được xác minh khi chạy script thứ hai. Báo cáo giữ nguyên phân biệt này, không coi là đã hoàn tất.

### 7.5. Checklist bàn giao

Theo docs/11 mục 13, một run chỉ được coi là hợp lệ khi: run ID duy nhất; chỉ một scenario trong run; có mục đích, nhãn dự kiến và thời gian; raw Sysmon JSONL giữ nguyên; đã review event và GUID mục tiêu; detector chạy mà không đọc label; journal được xác nhận sau review; evaluator tạo outcome đúng đơn vị run; log nhạy cảm không đưa lên repo công khai; metric được mô tả đúng phạm vi pilot. Trong repo hiện tại, checklist này vẫn ở dạng `[ ]` dù phần lớn nội dung đã được thực hiện — đây là điểm cần cập nhật trước khi nộp.

### 7.6. Trạng thái repository

Bản clone được khảo sát có 27 commit trên nhánh `main`, HEAD `ea1824fe` (tác giả Qusy64, 27/11/2026, "Consolidate Rundll32 test 14 into the baseline dataset"), nhiều hơn 24 commit so với commit `64bd535` của bản cũ. Kích thước working tree 4,4 MB không tính `.git`. Các thư mục `teach/`, `templates/`, `wiki/` có trong bản cũ nhưng không còn ở bản mới; bản mới bổ sung `evaluation/`, hai thư mục dataset benign, `raw/catalog/` và các rule/bài test mới.

---

## Chương 8 — Hạn chế và hướng phát triển

### 8.1. Đánh giá trên tập phát triển, chưa có held-out

Đây là hạn chế quan trọng nhất. Cùng 76 capture đã được dùng để phân tích lỗi và kiểm tra hai bản sửa R1/M1, nên kết quả 100% và 90,32% không chứng minh khả năng xử lý kịch bản chưa gặp. Theo docs/12 mục "Phạm vi kiểm chứng và tiến độ", chưa có kết quả trên tập kiểm thử độc lập. Hướng khắc phục: freeze một tập scenario mới trước khi tinh chỉnh, giữ các lần lặp của cùng scenario ở cùng một phía, và công bố rõ tập nào đã dùng để sửa rule.

### 8.2. Ba FP HTTP loopback chưa có đối chứng

M1 vẫn cảnh báo ba lượt HTA lành tính mở qua HTTP loopback. Nhóm chưa tìm được đối chứng đủ mạnh để loại nhánh URL mà không mất khả năng phát hiện PoC dùng URL. Đây là false positive đã biết, được ghi trong mọi bảng kết quả; không nên che giấu bằng cách loại ba case khỏi mẫu. Hướng khắc phục: bổ sung benign loopback đa dạng (hostname nội bộ, port khác, HTA có chữ ký hoặc nguồn quản trị), rồi đo lại trước khi thay đổi điều kiện M1.

### 8.3. Machine learning F01–F15 chưa huấn luyện

README nêu rõ phiên bản nộp dùng detector theo rule; Logistic Regression chỉ được giữ trong tài liệu nghiên cứu. Trong repo không có `sklearn`, không có script train, không có model và không có dataset processed dạng CSV/Parquet. Schema F01–F15 trong docs/10 mục 10 là **dự kiến**, gồm các đặc trưng như `is_mshta`, `is_rundll32`, `filename_mismatch`, `non_system_binary_path`, `has_url`, `has_inline_script`, `target_in_user_writable_path`, `is_ordinal_export`, `unusual_target_extension`, `cmd_length`, `special_char_ratio`, `suspicious_parent`, `spawns_suspicious_child`, `child_spawn_speed`, `has_network_connection`. Tài liệu ghi rõ tại docs/10: "Logistic Regression chưa được huấn luyện hoặc đánh giá. Vì vậy không được mô tả bộ 15 feature bên dưới là mô hình đã hoàn thành." Hướng phát triển: xuất feature từ chính detector, chia train/test theo scenario (không theo event), fit scaler chỉ trên train, và báo cáo song song rule và ML trên cùng tập test.

### 8.4. Sigma chưa kiểm chứng trên SIEM

Các file trong `rules/` là YAML tham khảo. Chưa có bước chuyển đổi sang backend cụ thể (Splunk, Elastic, Sentinel) và chưa đo false positive trên dữ liệu SIEM thật. Do đó không thể tuyên bố rule Sigma tương đương detector Python về hành vi. Hướng phát triển: chọn một backend, viết test case chuyển đổi, so sánh alert trên cùng log.

### 8.5. R2 chưa được đo ngoài dữ liệu giả lập

R2 đã có unit test với sự kiện mạng giả lập, nhưng bộ đánh giá hiện chưa đo được R2 trên ca khớp ngoài bộ giả lập, cũng chưa đo FP cho mọi nhánh M2–M5 và R2–R7. Bảng 76 capture chỉ đánh giá theo kịch bản, không tách riêng hiệu năng từng rule. Hướng phát triển: thu thêm capture có EID 3 thật trong VM, gắn nhãn cho từng nhánh rule và báo cáo precision/recall theo rule.

### 8.6. Giới hạn dữ liệu và nhãn

Bộ benign nhỏ và ít ngữ cảnh so với môi trường doanh nghiệp; 20 capture SOCBED không có nhãn benign xác nhận cho từng tiến trình, chỉ dựa trên nhật ký thí nghiệm và ngữ cảnh. Marker vô hại chỉ mô phỏng một phần hành vi, nên kết quả không chứng minh phát hiện mọi mã độc dùng LOLBin. Ngoài ra, một số run chỉ có `results.jsonl` và `review.json` mà không có evaluation JSON (16/39 thư mục run), nên việc tổng hợp theo run cần dùng bảng replay tập trung thay vì cộng thủ công.

### 8.7. Hình ảnh và tài liệu

Repo không chứa file ảnh hay sơ đồ (0 file `.png`, `.svg`, `.drawio`, `.mmd`). Ba sơ đồ Mermaid trong báo cáo này là bản nháp đầu tiên; trước khi nộp cần render và kiểm tra hiển thị, đồng thời bổ sung sơ đồ process tree thực tế từ một capture đại diện nếu giảng viên yêu cầu bằng chứng trực quan.

### 8.8. Môi trường và phiên bản

Test được chạy trên Python 3.14.4, trong khi tài liệu repo ghi 3.10+. Cần xác nhận phiên bản Python mà nhà trường hoặc máy chấm dùng, và lưu lại phiên bản pytest/PyYAML. Nếu nộp kèm video demo, cần kiểm tra video không lộ thông tin máy hoặc dữ liệu cá nhân theo SAFETY.md.

---

## Chương 9 — Kết luận

Đồ án đã hoàn thành một quy trình phát hiện lạm dụng hai LOLBin từ telemetry Sysmon, với dataset 76 capture có manifest và SHA-256, 12 rule giải thích được, evaluator theo run, và công cụ tái lập. Trên tập phát triển, sau hai vòng điều chỉnh R1 và M1, Rundll32 đạt TP 20/FP 0/TN 27 và Mshta đạt TP 14/FP 3/TN 12, Recall 100% ở cả hai nhánh. Detector theo luồng khớp hoàn toàn với bản ngoại tuyến trên ba mức nhiễu, không sinh cảnh báo trùng, với p95 xử lý lô có cảnh báo dưới 3 ms và bộ nhớ Python đỉnh 4,15 MiB ở mức tải cao nhất. Hai ca kiểm chứng trong VM xác nhận khả năng đọc bù sau khi dừng và phát cảnh báo M2 `high` với quan hệ cha–con xác minh bằng GUID.

Kết quả có giá trị như một baseline rule có thể giải thích và tái lập, không phải một hệ thống đã được chứng minh trong môi trường thật. Ba false positive HTTP loopback, việc đánh giá trên tập phát triển, phần Logistic Regression chưa huấn luyện và các file Sigma chưa kiểm chứng trên SIEM là những giới hạn phải nêu cùng kết quả. Hướng tiếp theo ưu tiên là xây tập held-out trước khi tinh chỉnh, bổ sung benign loopback, đo R2 ngoài dữ liệu giả lập, và nếu còn thời gian thì hiện thực hóa schema F01–F15 để so sánh rule với ML trên cùng đơn vị đánh giá.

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
| Streaming 3 mức | Bảng 6.4 | `reports/stream-replay-2026-11-27.json`; docs/13 |
| Pilot | TP 9, FP 0, TN 4, FN 3; P 1,0; R 0,75; F1 0,857; FPR 0 | `reports/pilot-evaluation.json` |
| Kịch bản gộp | 5/5 chuỗi; TP 5, FP 3, TN 117, FN 0 | docs/13 |
| Demo | 120 benign: 9 cảnh báo; 117 benign: 6 cảnh báo | docs/14 |
| Live VM | Bookmark 20034→20067→20077→20275; accepted 115→312 | docs/13 mục "Kiểm chứng trong VM D05" |
| Detector ON OFF | Checkpoint 22903; M2 high, verified_guid | docs/14 mục 2 |
| Unit test | 55 passed, 180 subtests, 0 fail/skip, 0,44 s | lần chạy `python3 -m pytest -q` trên bản clone |
| Phiên bản detector so sánh | `05773b1` và `b201880` | manifest; docs/12 |
| Repository | 27 commit, HEAD `ea1824fe`, 4,4 MB | bản clone `~/Documents/NT230-LOLBin` |

*Bảng D.1 — Bảng đối chiếu nguồn. Mọi số liệu trong báo cáo đều truy được về các file trên; không có số liệu ước lượng hoặc tự sinh.*
