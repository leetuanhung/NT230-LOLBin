# 02 — Phương pháp, dataset và đánh giá

Tài liệu này mô tả phương pháp của detector theo rule đã triển khai và cách chuẩn bị cho đánh giá độc lập. Phiên bản hiện tại đọc log Sysmon ngoại tuyến và có 12 rule cho Mshta và Rundll32. [Kết quả thực nghiệm](12-ket-qua-danh-gia-rule.md)

## Luồng nghiên cứu

Tình huống → thực thi trong VM → log gốc → dữ liệu chuẩn hóa và nhãn → detector → đánh giá.

So sánh tình huống quản trị hợp lệ với mô phỏng lạm dụng có marker vô hại. Nhãn positive ở đây là **mô phỏng hành vi lạm dụng**, không phải mẫu mã độc thật. Xác định nhãn từ thiết kế và bằng chứng chạy, không từ chính kết luận của detector.

## Công cụ và telemetry

Sysmon ghi sự kiện hệ thống, không tự phân loại mã độc. Event ID 1 ghi tạo process; Event ID 3 ghi kết nối mạng và mặc định bị tắt. ProcessGuid hỗ trợ liên kết sự kiện; PID có thể được tái sử dụng. [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

Process Monitor là công cụ bổ trợ để quan sát file, Registry và hoạt động process/thread. [Microsoft Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)

## Dataset cần lưu những gì?

Các nhóm thông tin dùng để thu, định danh và kiểm tra chất lượng capture:

| Nhóm | Nội dung |
|---|---|
| Log gốc | EVTX và cấu hình thu log |
| Process | Thời gian, image, command line, ProcessGuid, ParentProcessGuid, parent image/command line nếu có |
| Network | Thời gian, process liên quan, địa chỉ và cổng nguồn/đích |
| Nhật ký | Mã lần chạy, tình huống, nhãn, trạng thái thành công/bị chặn/lỗi, bằng chứng marker |
| Nguồn gốc | Phiên bản môi trường, công cụ, cấu hình và hash tệp |

Giữ bản ghi mạng riêng và nối với process khi phân tích. Khi gộp nhiều lần thu, kèm định danh nguồn và lần chạy để tránh ghép nhầm. Trường không thu được phải ghi là thiếu; không tự điền giá trị khiến dữ liệu trông hoàn chỉnh.

Không gán mọi process nền thành positive chỉ vì xuất hiện cùng lúc với mô phỏng. Không thấy network event chưa chứng minh không có kết nối: cần kiểm tra collector và bộ lọc trước.

## Detector theo rule

Python nhận diện binary, trích đặc trưng từ dòng lệnh và liên kết sự kiện theo máy và GUID. M2 kiểm tra tiến trình con của Mshta. R2 tương quan lúc Rundll32 khởi chạy với kết nối mạng của cùng tiến trình. Cảnh báo ghi `rule_id`, `level`, `match_reason` và `evidence`. Các điều kiện như gọi export bằng số hoặc đường dẫn HTA cục bộ được giữ làm ngữ cảnh sau khi đối chiếu với benign. [Điều kiện từng rule](../detector/README.md#mười-hai-rule-trong-python) · [Phân tích FP](12-ket-qua-danh-gia-rule.md#feature-và-thay-đổi-rule)

Sigma mô tả luật bằng YAML, gồm nguồn log, điều kiện và metadata; cần công cụ phù hợp để thực thi hoặc chuyển đổi luật. [Sigma Rules](https://sigmahq.io/docs/basics/rules.html)

## Chia dữ liệu và tránh lộ nhãn

**Quy ước đề xuất:** giữ riêng các tình huống kiểm thử trước khi viết/tinh chỉnh rule. Các lần lặp của cùng tình huống nằm cùng một phía. Sau khi dùng kết quả test để sửa rule, không gọi tập đó là kiểm thử độc lập nữa.

Mã lần chạy, tên marker, tên scenario và thư mục có chữ chỉ nhãn không được trở thành dấu hiệu đoán nhãn, kể cả khi xuất hiện trong command line. Lặp một lệnh nhiều lần giúp kiểm tra tái lập, không tạo nhiều hành vi độc lập.

## Các chỉ số

Đánh giá hiện tại đếm một kết quả cho mỗi kịch bản mô phỏng có capture đại diện và một kết quả cho mỗi lượt benign được chọn. Dùng cùng đơn vị này khi tính TP, FP, TN và FN. Một kịch bản có thể được phát hiện trên tiến trình con dù tiến trình gốc chưa có cảnh báo. [Cách chọn mẫu và tính chỉ số](12-ket-qua-danh-gia-rule.md#bộ-dữ-liệu-và-cách-đếm)

| Ký hiệu | Ý nghĩa |
|---|---|
| TP | Phát hiện đúng mô phỏng lạm dụng |
| FN | Bỏ sót mô phỏng lạm dụng |
| FP | Cảnh báo nhầm lần sử dụng hợp lệ |
| TN | Lần sử dụng hợp lệ không bị cảnh báo |

- Precision = TP / (TP + FP).
- Recall = TP / (TP + FN).
- F1 = 2TP / (2TP + FP + FN).
- FPR = FP / (FP + TN).

Nguồn định nghĩa: [scikit-learn — Metrics and scoring](https://scikit-learn.org/stable/modules/model_evaluation.html). Nếu mẫu số bằng 0, ghi không xác định và công bố cách xử lý; không ngầm coi đó là kết quả tốt.

**Ví dụ minh họa, không phải kết quả đã đo:** TP=8, FN=2, FP=2, TN=18 cho precision=80%, recall=80%, F1=80% và FPR=10%.

Luôn báo số đếm, số tình huống và cách chia tập. Ghi riêng lần lỗi hoặc bị chặn; không tự coi lần không thực thi được là detector bỏ sót. Phân tích lý do cho từng lỗi trước khi kết luận.
