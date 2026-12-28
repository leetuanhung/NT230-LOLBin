# Vòng 4: chấm bản r2 trên dữ liệu công khai chưa dùng, quy trình chốt trước

Viết ngày 24/12/2026, **trước khi tải file nào bên dưới**. Detector là bản r2 trong `freeze.txt`.

## Thay đổi so với bản 26 rule trước

- M8: `mshta` chỉ ghi `.bat` hoặc `.cmd` ngoài cache trình duyệt xuống `low`.
- R16: gọi DLL thiếu tên hàm xuống `low`. Nhánh đuôi file lạ giữ `medium`.
- M10, R15: file đích trong Program Files xuống `low`, trừ khi tiến trình cha là `spoolsv`.
- M10: thêm điều kiện `mshta` có tiến trình cha chạy từ Temp, Public hoặc UNC, mức `medium`.

Các thay đổi được viết sau khi xem lỗi của các vòng 1–3 và benign v3–v5. Vì vậy các bộ đó không còn đo được bản r2 một cách độc lập.

## Tấn công: Splunk attack_data

1. Sáu log Sysmon Windows lớn hơn 200 MB ở commit `5950536c63` (`selection.json`), bị vòng 3 bỏ vì dung lượng. Đây là toàn bộ log Sysmon Windows chưa dùng ở commit này. Đối chiếu SHA-256 với con trỏ Git LFS.
2. Lọc, gán nhãn, đơn vị, TP và FN như [vòng 3](../round3-20261219/protocol.md): một file được tính khi có ít nhất một tiến trình `abuse`; không rõ mục đích là `unclear`; nhãn khóa **trước** khi chạy detector.
3. Không biết trước file nào có `mshta` hoặc `rundll32`. Có thể không file nào hợp lệ; khi đó ghi "không có số Recall mới".

## Lành tính: Nextron evtx-baseline v0.8.5

4. Bảy máy chỉ chạy phần mềm lành. Lấy Event ID 1, 3, 7, 11, 22 của `mshta`, `rundll32` và tiến trình con của chúng (`tools/nextron_baseline.py extract`).
5. Báo cáo cho từng máy: số tiến trình có cảnh báo, số dòng lệnh khác nhau bị báo, số giờ log có hoạt động.
6. Event ID 1 và 3 của `rundll32` trên bảy máy này **đã dùng khi phát triển**. Chỉ cảnh báo cần Event ID 7 hoặc 11 là thông tin mới, và được báo riêng. Loại sự kiện hoặc binary nào không có trong log thì ghi "chưa đo được".

## Chấm

7. Chấm **một lần**, kèm bản 26 rule trước trên cùng dữ liệu. Không sửa rule, không đổi nhãn sau đó. Kết quả được ghi dù tăng hay giảm.

## Giới hạn biết trước

- Tối đa sáu ca tấn công, nên khoảng tin cậy sẽ rất rộng. Không đủ để khẳng định Recall ≥ 85%.
- Người gán nhãn biết rule. Log Splunk cùng nguồn với dữ liệu phát triển.
- Bảy máy Nextron là máy mẫu, không phải máy của một tổ chức. Không đủ để khẳng định FPR ≤ 10%.
