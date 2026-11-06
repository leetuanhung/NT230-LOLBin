---
title: Thuật ngữ
type: glossary
status: active
updated: 2026-11-06
tags: [glossary, beginner]
sources: ["[[docs/01-khao-sat-nghien-cuu]]", "[[docs/02-phuong-phap-va-kien-truc]]"]
---

# Thuật ngữ

| Thuật ngữ | Cách hiểu trong đồ án |
|---|---|
| Binary | Tệp chương trình thực thi, ví dụ `.exe` |
| Process | Một phiên chương trình đang chạy |
| Command line | Tên chương trình cùng toàn bộ argument khi được gọi |
| Parent / child | Tiến trình khởi tạo / được khởi tạo |
| Process tree | Cấu trúc nối quan hệ cha–con |
| Telemetry | Dữ liệu quan sát được từ hệ thống |
| Raw field | Trường có trực tiếp trong event, như `Image`, `CommandLine`, `ProcessGuid` |
| Derived feature | Giá trị detector tính từ raw field, như `has_url`, `target_path_class` |
| Scenario | Một tình huống thí nghiệm được định nghĩa trước |
| Variant | Một thay đổi có chủ đích của scenario |
| Run | Một lần thực hiện scenario, có `run_id`; một run có thể tạo nhiều event/alert |
| Journal | Sổ ground truth riêng ghi run, label, GUID và tình trạng telemetry; detector không được đọc |
| Marker | Dấu xác nhận thực thi vô hại |
| Marker run | Run mô phỏng tín hiệu cần đánh giá bằng marker vô hại, không dùng payload thật |
| Simulated abuse | Label cho marker run được kỳ vọng detector phát hiện; không phải malware thực |
| Feature | Giá trị suy ra từ log dùng cho rule/model |
| Label | Ground truth của run: benign hoặc simulated abuse |
| Detector | Rule/model đưa ra cảnh báo hoặc dự đoán |
| Alert | Tín hiệu cần điều tra, chưa phải kết luận malicious |
| DLL target | Tệp thư viện mà `rundll32` nạp; “target” không có nghĩa nạn nhân |
| Export | Chức năng DLL công khai để chương trình khác gọi |
| Ordinal | Mã số của export, ví dụ `#2`, thay cho tên |
| ACL | Access Control List: quyền đọc/ghi/sửa/thực thi của tài khoản/nhóm trên file hoặc thư mục |
| User-writable | Vùng người dùng có khả năng ghi; detector hiện suy đoán từ path, chưa xác minh ACL |
| Correlation | Nối nhiều event bằng khóa và thời gian để tạo chuỗi hành vi |
| Time window | Khoảng thời gian tối đa cho phép giữa event khi correlation |
| TP | Simulated abuse được alert đúng |
| FN | Simulated abuse không được alert, tức bị bỏ sót |
| False positive | Benign bị cảnh báo nhầm |
| TN | Benign không bị alert |
| Leakage | Thông tin từ test/nhãn vô tình lọt vào quá trình train |

Xem thêm [[wiki/concepts/lolbin|LOLBin]], [[wiki/telemetry/sysmon|Sysmon]] và [[wiki/methods/evaluation|metrics]].

[[wiki/index|Wiki Home]]

