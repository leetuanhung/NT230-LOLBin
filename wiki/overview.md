---
title: Tổng quan đồ án LOLBin Detection
type: overview
status: active
updated: 2026-11-04
tags: [lolbin, project, overview]
sources: ["[[docs/00-de-bai-goc]]", "[[docs/07-ho-so-trao-doi]]"]
---

# Tổng quan đồ án LOLBin Detection

## Câu hỏi trung tâm

Làm thế nào phát hiện các lần sử dụng bất thường của [[wiki/entities/mshta|mshta.exe]] và [[wiki/entities/rundll32|rundll32.exe]] bằng command line, parent–child relationship và telemetry bổ sung, trong khi vẫn phân biệt được hoạt động benign?

## Phạm vi đã chốt

- Windows VM có snapshot/rollback.
- Marker vô hại; không payload thật hoặc C2 Internet.
- Thu [[wiki/telemetry/sysmon|Sysmon telemetry]].
- Tối thiểu 3 scenario benign và 3 PoC/biến thể có kiểm soát.
- So sánh rule baseline với supervised Logistic Regression.
- Đánh giá theo scenario bằng [[wiki/methods/evaluation|Precision, Recall, F1 và FPR]].

## Luồng nghiên cứu

`scenario → chạy trong VM → log gốc → chuẩn hóa + nhãn → feature → rule/ML → đánh giá → phân tích FP/FN`

Điểm khoa học quan trọng là đo giá trị của ngữ cảnh: image-only, thêm argument/path, thêm parent–child, rồi thêm network/module nếu telemetry đủ.

## Chưa được coi là hoàn thành

Chưa có bằng chứng xác nhận VM, dataset, detector hay kết quả thực nghiệm. Trạng thái tiếp theo nằm ở [[wiki/project/roadmap|lộ trình]].

## Liên quan

[[wiki/concepts/lolbin|LOLBin]] · [[wiki/methods/dataset-and-labeling|Dataset và gán nhãn]] · [[wiki/project/rubric|Thang điểm]] · [[wiki/project/safety|An toàn]] · [[wiki/index|Wiki Home]]

