---
title: Twente 2022 — LOLBin detection through unsupervised learning
type: source-note
status: reviewed
updated: 2026-11-06
tags: [source, thesis, twente, isolation-forest, feature-engineering]
sources: ["https://essay.utwente.nl/essays/93265", "https://essay.utwente.nl/93265/1/nisslmueller_MA_EEMCS.pdf"]
---

# Twente 2022 — LOLBin detection through unsupervised learning

**Tác giả:** Utz Nisslmueller (University of Twente, 27/09/2022).  
**Phạm vi nguồn:** Luận văn thạc sĩ xây dựng pipeline phát hiện LOLBins không giám sát (*unsupervised anomaly detection*) dựa trên trích xuất đặc trưng tường minh từ dòng lệnh (*explicit command-line features*) và ngữ cảnh tiến trình cha – con (*parent–child relationships*), so sánh ba thuật toán `LocalOutlierFactor` (LOF), `OneClassSVM` và `IsolationForest`.

---

## 1. Các nội dung chính từ nguồn (Facts từ PDF gốc)

### 1.1. Định nghĩa LOLBin và động lực nghiên cứu (Mục 2.1 & Chương 4)
- Nguồn sử dụng **Definition 2.1.1** từ dự án LOLBAS [14] (trang 5): một LOLBin/Lib/Script phải đồng thời thỏa mãn 3 điều kiện: (1) được Microsoft ký số (native trong OS hoặc tải từ Microsoft), (2) có chức năng bổ sung "ngoài dự kiến" (*unexpected functionality*, ngoại trừ application whitelisting bypass), và (3) hữu ích cho APT hoặc red team. Xem thêm [[wiki/sources/lolbin-classification-criteria|Tiêu chí phân loại LOLBin/LOLLib/LOLScript]].
- Tác giả phản biện hướng tiếp cận học có giám sát (*supervised learning*) trên log doanh nghiệp lớn vì khó đảm bảo nhãn chân lý (*ground truth*) do: khoảng cách kỹ năng (*skill gap*) trước các cuộc tấn công APT, định nghĩa LOLBin chưa đồng nhất giữa các nghiên cứu, và tần suất sự kiện LOLBin độc hại thực tế rất hiếm.
- Tác giả cũng phản biện hướng nhúng chuỗi NLP "nguyên bản" (*as-is word embeddings*) vì tạo mô hình hộp đen, và phản biện đồ thị nguồn gốc (*provenance graphs*) vì khó mở rộng (*graph summarization*) và tốn tài nguyên trên hàng nghìn endpoint.

### 1.2. Trích xuất dữ liệu tiến trình (Mục 5.2.1 — Bảng 3, trang 17–19)
- Lớp `Process` của nguồn lưu 14 thuộc tính cho mỗi cặp cha – con: `parent_command_line`, `command_line`, `parent_process_guid`, `process_guid`, `parent_process_image`, `process_image`, `parent_process_integrity_level`, `process_integrity_level`, `parent_sha256`, `sha256`, `parent_filename_mismatch`, `filename_mismatch`, `time_diff`, `invalid_signature`.
- Khi đọc từ **Sysmon XML (Event ID 1)**, nguồn nối tiến trình con với bản ghi Event ID 1 gốc của tiến trình cha thông qua `ProcessGUID == ParentProcessGUID`. **Nếu không tìm thấy bản ghi Event ID 1 của cha trong tệp log, nguồn không tạo đối tượng `Process` (bỏ qua sự kiện con).**

### 1.3. Kỹ nghệ 44 đặc trưng (Mục 5.2.3 — Bảng 5 & Bảng 7, trang 20–26)
- **36 đặc trưng dòng lệnh nhị phân ($2 \times 18$, trích xuất cho cả cha và con):**
  - `F1–F3`: One-hot encoding việc tham số sử dụng có nằm trong tài liệu Microsoft Docs [55] hoặc xCyclopedia [56] hay không.
  - `F4`: Tham số xuất hiện dưới 1% tổng số quan sát trong tập dữ liệu đang xét.
  - `F5`: Dấu hiệu làm rối lệnh (`^`, `""`, `set`, `&&`, `&&for`, `for %`, `;;`).
  - `F6`: Chuỗi hex dài hơn ngưỡng (mặc định > 8).
  - `F7`: Độ lệch phân phối tỷ lệ ký tự so với tập mẫu qua kiểm định $\chi^2$ và Kolmogorov–Smirnov.
  - `F8`: Thực thi tệp từ xa (URL hoặc đường dẫn mạng UNC/IPv6).
  - `F9`: Đường dẫn mã thực thi nằm ngoài thư mục đặc quyền `C:\Windows\`.
  - `F10`: Đuôi tệp đáng ngờ theo `filesec.io` [57] (Phụ lục B).
  - `F11`: IP công cộng hoặc hostname nằm trong LOTS Project [58].
  - `F12`: Chuỗi URL-encoded; `F13`: Đúng 1 hostname và 1 đường dẫn cục bộ; `F14`: Từ khóa web/remote (`http`, `www.`, `.com`, `html`, `tcp`, `udp`).
  - `F15`: Chuỗi Base64 hợp lệ (dài > 7) hoặc chuỗi con có entropy Shannon > 7.
  - `F16`: Từ khóa liên quan dump bộ nhớ/credential (`lsass`, `samsrv`, `hklm\sam`, `ntds`, `dump`...).
  - `F17`: Từ 2 đường dẫn hệ thống tệp trở lên; `F18`: Cú pháp NTFS Alternate Data Streams (`{NAME}.{EXT}:{NAME}.{EXT}`).
- **8 đặc trưng tiến trình theo ngữ cảnh (`F19–F26`):**
  - `F19, F20`: Nhúng đường dẫn `Image` của cha và con thành 1 số thực (`float`) bằng `fasttext(dim=1)`.
  - `F21, F22`: Sai lệch tên tệp (`OriginalFileName` trong PE header khác với tên gọi trong `CommandLine`) của cha và con.
  - `F23`: Độ trễ thời gian tạo cha – con chuẩn hóa Min–Max trên tập dữ liệu.
  - `F24, F25`: Mức toàn vẹn (`IntegrityLevel`) của cha và con ánh xạ thành số nguyên `1..6`.
  - `F26`: Chữ ký số không hợp lệ/hết hạn (kiểm tra qua VirusTotal API bằng SHA256 nếu log không có sẵn).

### 1.4. Kết quả thực nghiệm & Phân tích lỗi (Chương 6, trang 27–52)
- **Yêu cầu dữ liệu huấn luyện (Mục 6.2):** Mô hình không giám sát của tác giả cần tối thiểu **60.000–80.000 cặp tiến trình** để học ổn định (huấn luyện trên tập `45-day single-client` ~293k mẫu và `30-day multi-client` ~1,78 triệu mẫu của ReaQta).
- **So sánh thuật toán (Mục 6.3, kiểm thử trên 300 mẫu MITRE gán nhãn tay gồm 200 benign, 100 LOLBin):**
  - `IsolationForest` đạt kết quả cao nhất: **F1 = 0.92 / 0.91** (Precision 0.92/0.91, Recall 0.92/0.91).
  - `OneClassSVM`: F1 = 0.80 / 0.73 (nhiều False Positive).
  - `LocalOutlierFactor`: F1 = 0.56 / 0.69.
- **Chọn lọc đặc trưng (Mục 6.4):**
  - Khi lọc phương sai bằng 0 (*Variance Thresholding*, Bảng 10 trang 38), đặc trưng `F9` (cả cha và con) bị loại bỏ trên **7/7 bộ dữ liệu** vì có phương sai bằng 0; `F15` và `F18` cũng bằng 0 trên đa số tập dữ liệu.
  - Giảm chiều bằng PCA xuống 5 chiều đạt F1 = 0.90, nhưng giảm nhẹ số chiều (10–40 chiều) lại làm F1 tụt mạnh xuống ~0.60–0.78.
- **Tác động của Parent–Child so với Child-only (Mục 6.6):**
  - Khi bỏ toàn bộ 23 đặc trưng của tiến trình cha (chỉ giữ 21 đặc trưng của tiến trình con), F1 giảm nhẹ xuống **0.86–0.88**, nhưng **tỷ lệ báo động giả (FPR) giảm xuống mức thấp nhất (< 2%, đạt 0% trên BOTSv1 và BOTSv3)**.
- **Phân tích báo động giả (Mục 6.7):**
  - Các chương trình hợp lệ bị báo động giả nhiều nhất là bộ công cụ `.NET` (`ngen.exe`, `csc.exe`, `cvtres.exe` — ~85% FP), `conhost.exe -0xffffffff -ForceV1` (~70% FP), `taskeng.exe -> googleupdate.exe` (100% FP), `schtasks.exe` và `sc.exe` (~85% FP). Nguyên nhân chính là các tiến trình này thường chứa chuỗi hex/GUID hoặc tham số nội bộ làm kích hoạt **F3, F4, F6 và F7**.

### 1.5. Hạn chế được tác giả ghi nhận (Chương 7, trang 53–54)
- **Giả định tỷ lệ nhiễm bẩn thấp & Model Drift (Mục 7.1):** Tập huấn luyện phải có rất ít mẫu độc hại (< 0.1%) và mô hình sẽ bị trôi dạt (*model drift*) khi hệ điều hành hoặc hành vi quản trị thay đổi.
- **Dễ bị tấn công đầu độc dữ liệu ngay trên tập kiểm thử (Test-time Poisoning — Mục 7.2):** Vì metadata cho `F4` (tần suất < 1%), `F7` (phân phối ký tự) và `F23` ($\min/\max$ $\Delta t$) được rút trích trực tiếp từ tập dữ liệu đang nạp (kể cả tập test), kẻ tấn công có thể chạy hàng loạt câu lệnh giả để làm lệch ngưỡng của `F4`, `F7`, `F23`.
- **Tấn công bắt chước (Mimicry Attacks — Mục 7.3):** Kẻ tấn công có thể ngụy trang tham số giống hành vi lành tính nếu biết hoặc đoán được các đặc trưng phân loại.
- **Thiên lệch chọn mẫu đánh giá & Độ sâu cây tiến trình (Mục 7.4):** Tập kiểm thử gán nhãn thủ công chỉ chọn các mẫu "rõ ràng" (*fairly obvious*) và loại bỏ các mẫu "không chắc chắn" (*unsure*). Ngoài ra, cấu trúc 1 cặp `Parent -> Child` không đủ độ sâu khi chuỗi tấn công đi qua nhiều hơn 2 bước (ví dụ `cmd.exe -> csc.exe -> rundll32.exe`).

---

## 2. Phân tích phản biện & Ứng dụng cho Đồ án

1. **Lý giải lựa chọn mô hình của Đồ án (Rule + Supervised Logistic Regression):**
   - Hướng Unsupervised của Twente đòi hỏi 60.000–80.000 sự kiện nền sạch và vẫn chịu tỷ lệ False Positive 70%–100% trên các tiện ích hệ thống hợp lệ (`conhost.exe`, `.NET`, `googleupdate.exe`).
   - Đồ án của chúng ta thu thập dữ liệu kiểm soát theo kịch bản trên Windows VM (`mshta.exe` và `rundll32.exe`) với nhãn chân lý (*ground truth*) xác định ở cấp độ `run_id`, do đó kết hợp **Rule giải thích được (M1, M2, R1, R2)** và **Supervised Logistic Regression** là phù hợp và minh bạch hơn; `IsolationForest` chỉ giữ ở nhánh so sánh tùy chọn.
2. **Khắc phục lỗ hổng mất sự kiện khi nối Cha – Con (Mục 5.2.1):**
   - Thay vì bắt buộc tìm bản ghi Event ID 1 gốc của tiến trình cha (dẫn tới việc bỏ sót mọi tiến trình có cha khởi tạo trước cửa sổ thu log như `explorer.exe`), đồ án trích xuất trực tiếp `ParentImage`, `ParentCommandLine`, `ParentProcessGuid` có sẵn trong bản ghi Event ID 1 của chính LOLBin, và nối chiều thuận theo `(Computer, ProcessGuid)` sang tiến trình con kế tiếp (M2) hoặc kết nối mạng Event ID 3 (R2).
3. **Chọn lọc đặc trưng và loại bỏ các "bẫy" toán học/thống kê của Twente:**
   - **Tránh lỗi Test-time Poisoning & Data Leakage:** Không tính các đặc trưng phụ thuộc vào tần suất của tập kiểm thử (`F4`, `F7`, `F23` min–max trên toàn tập). Các đặc trưng của đồ án được tính độc lập trên từng sự kiện/run; bộ chuẩn hóa (`StandardScaler`) chỉ fit trên tập huấn luyện.
   - **Tránh bẫy False Positive từ `F6` (Hex) và `F7` (Chi-square):** Tập trung vào các đặc trưng gắn trực tiếp với cơ chế lạm dụng `mshta`/`rundll32` (`has_url`, `inline_script`, `target_user_writable`, `ordinal_export`, `filename_mismatch`, `spawns_suspicious_child`, `has_network_connection`).
   - **Ghi nhận lỗi trong văn bản nguồn để không sao chép nhầm:**
     - Ở `F7` (trang 22), tác giả diễn giải ngược quy tắc $p\text{-value} < 0.05$ (viết chấp nhận $H_0$ thay vì bác bỏ $H_0$).
     - Ở `F15` (trang 20, 24), ngưỡng entropy Shannon $> 7$ đặt trên chuỗi con văn bản dòng lệnh vượt quá giới hạn lý thuyết của bảng ký tự Base64 ($\log_2 64 = 6.0$) và ASCII in được ($\approx 6.57$), dẫn tới phương sai của `F15` bằng 0 trên hầu hết bộ dữ liệu ở Bảng 10.
     - Ở `F22` (trang 26), văn bản ghi nhầm *"same information as in F19"* trong khi đúng theo Bảng 7 là `filename_mismatch` của tiến trình con (tương ứng `F21`).

---

## 3. Liên kết trong Wiki

- [[wiki/methods/feature-engineering|Feature engineering cho mshta và rundll32]]
- [[wiki/methods/detection-strategy|Chiến lược detection]]
- [[wiki/methods/learning-paradigms|Các kiểu học máy]]
- [[wiki/sources/lolbin-classification-criteria|Tiêu chí phân loại LOLBin, LOLLib và LOLScript]]
- [[wiki/index|Wiki Home]]
