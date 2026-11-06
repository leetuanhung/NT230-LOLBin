---
title: Tiến độ hiểu kiến thức nền
type: learning-record
status: active
updated: 2026-11-06
tags: [learning, beginner, progress, concepts]
sources: ["[[wiki/glossary]]", "[[wiki/methods/rule-detector]]", "[[wiki/methods/evaluation]]"]
---

# Tiến độ hiểu kiến thức nền

## Đã chứng minh qua câu trả lời/bài tập

- Phân biệt raw field (`Image`, `CommandLine`) với derived feature (`has_url`, `parent_child_pair`).
- Hiểu alert là tín hiệu cần điều tra, không phải kết luận malware.
- Nối parent–child bằng `child.ParentProcessGuid = parent.ProcessGuid`; tên process không đủ vì có nhiều instance.
- Giải thích rule M2 và bằng chứng GUID.
- Phân biệt event, run, journal và label; detector không được đọc ground truth.
- Phân biệt benign run, marker run và `simulated_abuse`.
- Phân loại đúng FP và FN; tính đúng Precision, Recall và FPR từ confusion matrix mẫu.
- Hiểu M1: URL và đường dẫn user-writable là hai feature khác nhau; path heuristic không chứng minh malicious.
- Hiểu `rundll32 <DLL>,<export>`: DLL target là thư viện, export là chức năng được gọi; phân biệt named và ordinal.
- Kiểm tra đúng toàn bộ điều kiện R2, gồm private/public IP và time window.
- Kể lại đúng pipeline scenario → VM/Sysmon → detector → evaluator → báo cáo.

## Đã học nhưng cần củng cố bằng log thật

- ACL thực tế so với suy đoán user-writable từ chuỗi đường dẫn.
- Đọc Event ID 1/3 trong Event Viewer hoặc bản xuất JSONL.
- Phân tích false positive từ benign workflow thật.
- Giải thích một alert bằng raw evidence thay vì ví dụ giả lập.

## Mốc học tiếp theo

Sau khi Windows cài xong: đọc một Event ID 1 của Notepad và trả lời `Image`, `CommandLine`, `ParentImage`, `ProcessGuid`, `ParentProcessGuid`.

Liên quan: [[wiki/telemetry/sysmon|Sysmon]], [[wiki/project/current-status|trạng thái dự án]], [[wiki/index|Wiki Home]].

