# Vòng 6: chấm bản r7 trên log có `-sta`, `-localserver` và một log ngày thường, quy trình chốt trước

Viết ngày 24/12/2026, **trước khi tải file nào bên dưới**. Detector là [bản r7](../../evaluation/detector-27-rules-r7/README.md) trong `freeze-before-download.txt`. Nguồn được chọn ở [bước tìm log cho R17](../source-search-r17-20261224/README.md).

## Câu hỏi

1. R17 có nhận ra hai công tắc trong log thật, đúng mức đã định không? `-sta` phải là cảnh báo (`medium`), `-localserver` phải là `low`.
2. 27 rule báo nhầm bao nhiêu trên một log ngày thường chưa dùng?
3. Log ngày thường gọi `-localserver` với CLSID nào, và có `-sta` hay `mshta` không?

Câu nào dữ liệu không chứa thì ghi "chưa đo được".

## Dữ liệu

1. Chỉ năm file trong `selection.json`, ghim theo commit. Dung lượng và mã băm Git phải khớp; file nào không khớp thì không chấm.
2. Giữ Event ID 1, 3, 7, 11, 22 của `mshta`, `rundll32` và tiến trình con trực tiếp. Bỏ sự kiện trùng hệt.
3. Với file CSV, chỉ đọc cột chứa XML gốc của sự kiện.
4. Bộ đọc chỉ được sửa nếu nó không đọc được file, và chỉ trước khi gán nhãn. Mọi lần sửa được ghi trong báo cáo.

## Nhãn

5. Gán theo **mẫu lệnh** trong từng file, cùng cách gộp với [vòng 5](../round5-20261224/protocol.md) (`pattern()` trong `tools/round5.py`). Đọc các dòng lệnh trong mỗi mẫu trước khi gán. Tiến trình khác phần còn lại được gán riêng.
6. Tiêu chí:
   - `abuse`: lệnh thuộc bài thử Atomic Red Team của file đó. Trong log ngày thường phải có bằng chứng tấn công (tiến trình cha, nguồn gốc file, thời điểm).
   - `benign`: Windows hoặc phần mềm gọi thành phần của chính nó theo chức năng bình thường.
   - `unclear`: không đủ căn cứ.
7. Khóa `labels.json` **trước** khi chạy detector. Không xem cảnh báo nào trước lúc đó.

## Chấm

8. Chấm **một lần**, kèm bản r3 trên cùng dữ liệu, vì r3 là bản cuối cùng đã được chấm trên dữ liệu mới. Không sửa rule, không đổi nhãn sau đó. Kết quả được ghi dù tốt hay xấu.
9. Cảnh báo M2 và R11 tính cho tiến trình đã tạo tiến trình con. Mức `low` không phải cảnh báo.
10. **Số cho R17:** số lần gọi được xếp đúng mức trên tổng số lần gọi, tách theo công tắc. Không gọi là Recall, vì bốn file tấn công chạy Atomic Red Team, chính nguồn mà R17 dựa vào.
11. **Số báo nhầm, chỉ tính trên log ngày thường:** một mẫu lệnh bị báo khi **bất kỳ** tiến trình `benign` nào của nó có cảnh báo. Số phụ: theo tiến trình, và riêng các mẫu lệnh chưa gặp ở vòng trước.
12. Mục tiêu báo nhầm là ≤ 10%. Chỉ ghi "đạt" khi cận trên của khoảng Wilson 95% đạt ngưỡng, tức cần ít nhất 35 mẫu lệnh không bị báo.
13. Không tính Recall, Precision hay F1.

## Giới hạn biết trước

- Người gán nhãn biết rule.
- Hai dạng lệnh của bốn file tấn công đã có trong test của R17. Câu 1 chỉ kiểm việc nhận ra chúng trong log thật.
- README của atomic-evtx không nói log ngày thường được thu thế nào. Có vẻ log chỉ từ một máy, nên các mẫu lệnh không độc lập với nhau.
- Tìm `mshta` trong phần log ngày thường không ra kết quả, nên có thể không đo được báo nhầm của `mshta`.
- SalmaFayad và atomic-evtx không ghi giấy phép. Log và dòng lệnh gốc chỉ giữ cục bộ; repository chỉ có mẫu lệnh, nhãn, mã băm và số đếm.

## Đã thấy trước khi khóa

- SalmaFayad: qua kết quả tìm của GitHub, các dòng `rundll32 -localserver {B5F8350B-…}` và `calc.exe` do `rundll32 -sta AtomicTest` mở.
- EchoLake: tài liệu mô tả, có nhắc lệnh `-localserver {B5F8350B-…}`.
- atomic-evtx: nội dung in ra màn hình của hai bài thử; một dòng `DllHost.exe` chạy `-localserver 22d8c27b-…` trong bản CSV của log ngày thường; số file nhỏ có chữ `rundll32` (341) và `mshta` (0).
- Chưa chạy detector trên file nào trong năm file này.
