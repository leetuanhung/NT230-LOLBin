---
title: Rule detector M1 M2 R1 R2
type: method
status: prototype
updated: 2026-11-05
tags: [detection, rules, sysmon, prototype]
sources: ["https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon", "https://attack.mitre.org/techniques/T1218/005/", "https://attack.mitre.org/techniques/T1218/011/", "[[wiki/methods/detection-strategy]]"]
---

# Rule detector M1 M2 R1 R2

Đã có prototype đọc Sysmon Event ID 1/3 dạng JSONL, trích feature và xuất alert kèm `match_reason`. Mã tại [detector/detect.py](../../detector/detect.py), cách chạy và giới hạn tại [detector/README.md](../../detector/README.md), ví dụ tại [samples/sysmon-synthetic.jsonl](../../samples/sysmon-synthetic.jsonl). Bộ [đánh giá theo run](../../detector/evaluate.py) đọc journal nhãn riêng. Các file [Sigma](../../rules/) giúp đối chiếu điều kiện của M1/M2/R1; chúng là subset gần đúng, không phải bản tương đương 1:1 với Python.

| ID | Câu hỏi rule hỏi | Telemetry |
|---|---|---|
| M1 | `mshta` nhận nguồn URL, inline script, hay HTA ở vùng user-writable/UNC? | EID 1 |
| M2 | `mshta` tạo child thuộc nhóm cần xem xét? | EID 1 của child, parent GUID khi có |
| R1 | `rundll32` có path DLL/CPL/OCX, inline script hoặc export kiểu ordinal cần xem xét? | EID 1 |
| R2 | `rundll32` không có arguments rồi kết nối IP công cộng trong 60 giây? | EID 1 + EID 3 cùng host/GUID |

`status=no_match` là kết quả rule trong dữ liệu đầu vào, không phải nhãn benign. `missing_fields` phải được kiểm tra khi đánh giá. R2 không thể được xác nhận là âm tính nếu collector không thu Event ID 3.

## Bằng chứng hiện có và giới hạn

- Kiểm thử bằng event giả lập đã chạy cho benign, marker, thiếu trường, khác host/GUID và ngoài cửa sổ thời gian.
- Chưa chạy trên Windows VM thật; chưa có kết quả Precision/Recall/F1/FPR.
- Lệnh xuất Sysmon trong `tools/` chỉ được viết và kiểm tra tĩnh; cần xác minh trên VM khi lab sẵn sàng.
- Rule `R1` ordinal là tín hiệu hunting, có thể báo nhầm. Ngoại lệ chỉ thêm từ benign workflow đã xác minh.

Xem [[wiki/telemetry/sysmon|Sysmon]], [[wiki/methods/dataset-and-labeling|dataset và nhãn]], [[wiki/methods/evaluation|đánh giá]] và [[wiki/index|Wiki Home]].

