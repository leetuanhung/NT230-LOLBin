# Vòng 3: đánh giá bản 26 rule, quy trình chốt trước

Viết ngày 19/12/2026, **trước khi tải log tấn công và trước khi chạy ca benign nào**. Vòng 2 được ghi là vòng chỉnh cuối; nhóm đã quyết định làm thêm vòng này. Vì vậy dữ liệu vòng 2 nay là dữ liệu phát triển. Kết quả vòng 2 của bản 23 rule vẫn giữ nguyên.

## Thay đổi so với bản 23 rule

- Thêm M10 và R15 (tiến trình cha là WMI, dịch vụ, WinRM, MMC hoặc spooler), R16 (DLL không đường dẫn, thiếu export hoặc đuôi lạ), và nhánh M4 cho HTA trong cache trình duyệt.
- Thêm mức `low`: dấu hiệu yếu đứng một mình được ghi trong `low_signals`, **không tính là cảnh báo**. Áp dụng cho nguồn HTA nội bộ (M1), lệnh `ipconfig`/`ping`/`hostname`/`ver` (M2), trang `.html` trong thư mục người dùng (M4), DLL có chữ ký hợp lệ và đúng tên gốc (R1, R12), screensaver trong System32 (R7), ClickOnce nội bộ (R9), DLL hệ thống được gọi từ kênh quản trị (R15).

## Tấn công

1. **Nguồn** (`selection.json`, ghim theo commit): Splunk attack_data, mọi file chưa dùng ở ba đợt trước, không phải Linux, tối đa 200 MB, gồm log có `sysmon` trong đường dẫn và file `.log` có `snapattack`, `rundll`, `mshta`, `T1218.005` hoặc `T1218.011` trong đường dẫn. Sáu log lớn hơn 200 MB không được xét vì dung lượng.
2. Quy tắc lọc, gán nhãn, đơn vị, TP và FN như hai đợt trước. Một file được tính khi có ít nhất một tiến trình `abuse`. Nhãn được khóa **trước** khi chạy detector.
3. Tiến trình không rõ mục đích là `unclear`. Bỏ file có cùng tập dòng lệnh `abuse` với file khác trong đợt. Nêu riêng ca chỉ gồm dòng lệnh đã gặp ở dữ liệu trước.

## Lành tính

4. `tools/heldout5/benign.json`: 50 ca, gồm 25 `thuong_ngay`, 14 `ranh_gioi`, 11 `quan_tri`. Chín ca `quan_tri` được tạo qua WMI giống công cụ triển khai phần mềm.
5. Thu một lần trong VM từ snapshot 09. Ca thiếu bằng chứng hoặc thiếu tiến trình mục tiêu bị loại. Không chạy detector trong lúc thu.
6. Báo cáo FPR chung và riêng từng nhóm. Nêu riêng số ca chỉ có tín hiệu `low`.

## Chấm

7. Chấm **một lần**, kèm bản 23 rule trên cùng dữ liệu để so sánh. Không sửa rule, không đổi nhãn sau đó. Kết quả được ghi dù tăng hay giảm.

## Giới hạn biết trước

- Người viết rule cũng gán nhãn và soạn ca benign. Ca benign được soạn trong cùng buổi với rule, và điều kiện hạ mức của R15 được thêm khi đã biết nhóm `quan_tri` có lệnh cài máy in. Nhóm này vì thế không độc lập; hai nhóm còn lại cũng chịu ảnh hưởng một phần vì người soạn biết các điều kiện `low`.
- Các log Splunk còn lại cùng nguồn với dữ liệu phát triển, nên có thể chứa kịch bản tương tự.
