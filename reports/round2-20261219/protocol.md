# Vòng 2: đánh giá bản 23 rule, quy trình chốt trước

Viết ngày 19/12/2026, **trước khi tải log tấn công và trước khi chạy ca benign nào**. Detector là bản 23 rule (thêm M9 và R14), hash trong `freeze.txt`. Hai đợt log công khai trước và benign v3 nay là dữ liệu phát triển.

## Tấn công

1. **Nguồn** (`selection.json`, ghim theo commit):
   - Splunk attack_data: mọi log có `sysmon` trong đường dẫn, chưa dùng ở hai đợt trước, không phải Linux, tối đa 20 MB. Giới hạn dung lượng để tải được; log lớn hơn không được xét.
   - OTRF Security-Datasets: mọi gói log host Windows, trừ bốn gói đã dùng khi viết rule, trừ gói mạng.
2. Quy tắc lọc, gán nhãn, đơn vị, TP và FN giống mục 2–5 của `reports/external-attacks2-20261219/protocol.md`. Một file tấn công được tính khi có ít nhất một tiến trình `abuse`.
3. Nhãn `benign` dùng lại danh sách hoạt động hệ thống của đợt 2. Tiến trình không rõ mục đích là `unclear`, không được gán theo phỏng đoán có lợi.
4. Bỏ file có cùng tập dòng lệnh `abuse` với file khác trong đợt này, vì là bản ghi lặp của một kịch bản. Nêu riêng ca trùng dòng lệnh với dữ liệu phát triển.

## Lành tính

5. `tools/heldout4/benign.json`: 50 ca mới, 31 ca `thuong_ngay` và 19 ca `ranh_gioi`. Nhóm `ranh_gioi` được cố ý chọn gần điều kiện của rule, gồm ca dự đoán sẽ bị báo nhầm.
6. Thu một lần trong VM từ snapshot 09. Ca không để lại bằng chứng hoặc thiếu tiến trình mục tiêu bị loại. Không chạy detector trong lúc thu.
7. Báo cáo FPR chung và riêng từng nhóm. FPR chung phụ thuộc tỷ lệ hai nhóm.

## Chấm

8. Chấm **một lần**. Không sửa rule, không đổi nhãn sau đó. Kết quả được ghi dù tăng hay giảm. Đây là vòng chỉnh rule cuối.

**Giới hạn biết trước:** người viết rule cũng gán nhãn và soạn ca benign. Kỹ thuật trong hai nguồn là công khai. Bốn gói OTRF khác đã từng được dùng khi viết rule, nên nguồn này không hoàn toàn mới.
