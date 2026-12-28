# Vòng 5: chấm bản r3 trên năm nguồn công khai chưa dùng, quy trình chốt trước

Viết ngày 24/12/2026, **trước khi tải file nào bên dưới**. Detector là [bản r3](../../evaluation/detector-26-rules-r3/README.md) trong `freeze.txt`. Nguồn được chọn ở [bước tìm nguồn](../source-search-20261224/README.md). COMISET không thuộc vòng này.

## Câu hỏi

1. Recall trên mã độc thật là bao nhiêu? (MELD)
2. Tỷ lệ báo nhầm trên máy chạy bình thường là bao nhiêu? (bốn nguồn Sysmon)
3. Bản sửa R13 có còn báo nhầm bộ cài MSI không?
4. `DavSetCookie` lành tính có xuất hiện và có bị báo không?
5. Có `mshta` lành tính nào không, và có bị báo không?

Câu nào dữ liệu không chứa thì ghi "chưa đo được".

## Dữ liệu

1. Chỉ năm bộ, sáu file trong `selection.json`, ghim phiên bản. File có SHA-256 công bố phải khớp. LMD không có hash công bố nên hash được ghi sau khi tải.
2. **Bốn nguồn Sysmon** (BOTS v2 và v3, PAWS, Currentis, LMD): giữ Event ID 1, 3, 7, 11, 22 của `mshta`, `rundll32` và tiến trình con trực tiếp. LMD chỉ đọc `.evtx`. Bỏ sự kiện trùng hệt.
3. **MELD** (báo cáo sandbox của mã độc): dựng Event ID 1 từ cây tiến trình.
   - Đường dẫn chương trình lấy từ dòng lệnh, chỉ khi tên file trùng tên tiến trình.
   - Sandbox tự chọn thư mục chứa file mẫu, nên tiến trình của file mẫu chỉ giữ tên file.
   - Không có Event ID 3, 7, 11, 22, `OriginalFileName` hay thời gian. Rule cần các trường này không chạy, nên Recall là **cận dưới**.
4. Loại khỏi MELD, không tính đúng hay sai:
   - Báo cáo `00005ed2…`, vì đã xem bố cục.
   - `mshta` hoặc `rundll32` chỉ để mở file mẫu: tiến trình đầu tiên của cây, dòng lệnh chứa 16 ký tự đầu của SHA-256 mẫu, hoặc lần gọi lại với cùng tham số.

## Nhãn

5. Gán theo **mẫu lệnh** trong từng nguồn. Mẫu lệnh là dòng lệnh đã thay URL, tên file ngoài thư mục hệ thống, tên hàm của DLL lạ, GUID và số (`pattern()` trong `tools/round5.py`). Đọc các dòng lệnh trong mỗi mẫu trước khi gán. Tiến trình khác phần còn lại được gán riêng.
6. Tiêu chí:
   - `abuse`: chạy script, HTA, URL, DLL hoặc CPL không thuộc Windows; hoặc dùng hàm của Windows để mở chương trình, ghi bộ nhớ, cài INF, xóa dấu vết, kết nối WebDAV; hoặc chạy không tham số. Trong MELD phải do cây tiến trình của mã độc tạo ra. Trong log Sysmon phải có bằng chứng thuộc cuộc tấn công (tiến trình cha, nguồn gốc file, thời điểm, tài liệu của bộ dữ liệu).
   - `benign`: Windows hoặc phần mềm gọi thành phần của chính nó theo chức năng bình thường.
   - `unclear`: không đủ căn cứ. Bước cài MSI trong báo cáo mã độc luôn là `unclear`, vì bộ cài hợp lệ làm y hệt.
7. Khóa `labels.json` **trước** khi chạy detector. Không xem cảnh báo nào trước lúc đó.

## Chấm

8. Chấm **một lần**, kèm bản r2 trên cùng dữ liệu để thấy tác động của hai thay đổi. Không sửa rule, không đổi nhãn sau đó. Kết quả được ghi dù tăng hay giảm.
9. Cảnh báo M2 và R11 tính cho `mshta` hoặc `rundll32` đã tạo tiến trình con. Mức `low` không phải cảnh báo.
10. **Số chính, tính theo mẫu lệnh**, để một họ mã độc có hàng trăm mẫu không lấn át kết quả:
    - Recall: một mẫu lệnh được bắt khi **mọi** tiến trình `abuse` của nó có cảnh báo.
    - Báo nhầm: một mẫu lệnh bị báo khi **bất kỳ** tiến trình `benign` nào của nó có cảnh báo.
11. Số phụ: theo tiến trình, theo báo cáo hoặc theo máy, và riêng các mẫu lệnh chưa gặp ở những vòng trước.
12. MELD và nhóm Sysmon báo riêng. Không tính Precision hay F1, vì ca tấn công và ca lành đến từ hai nguồn khác nhau.
13. Mục tiêu là Recall ≥ 85% và báo nhầm ≤ 10%. Chỉ ghi "đạt" khi cận dưới (Recall) hoặc cận trên (báo nhầm) của khoảng Wilson 95% đạt ngưỡng.

## Giới hạn biết trước

- Người gán nhãn biết rule.
- Mẫu lệnh gộp nhiều tiến trình khác nhau, nên khoảng Wilson chỉ là gần đúng. Số theo báo cáo bị các họ mã độc lớn chi phối.
- Không tải danh sách họ mã độc của MELD, vì file đó không nằm trong gói đã duyệt.
- BOTS ghi năm 2017–2018 và không có `OriginalFileName`. Currentis là dữ liệu mô phỏng.
- LMD không ghi rõ phần nào là tấn công ở mức tiến trình.
- MELD cấm dùng thương mại, LMD không ghi giấy phép. Log và dòng lệnh gốc chỉ giữ cục bộ; repository chỉ có mẫu lệnh, nhãn, hash và số đếm.

## Đã thấy trước khi khóa

- Tối đa 1 MB đầu của bốn file XML, để đếm Event ID, lấy tên trường và thử bộ đọc. Không in dòng lệnh, không đếm `mshta` hay `rundll32`.
- Bố cục của báo cáo MELD `00005ed2…` với giá trị đã che.
