---
title: Đánh giá detector
type: method
status: prototype
updated: 2026-11-06
tags: [evaluation, metrics, false-positive]
sources: ["[[docs/02-phuong-phap-va-kien-truc]]", "https://scikit-learn.org/stable/modules/model_evaluation.html"]
---

# Đánh giá detector

## Confusion matrix

- TP: phát hiện đúng simulated abuse.
- FN: bỏ sót simulated abuse.
- FP: cảnh báo nhầm benign.
- TN: benign không bị cảnh báo.

## Metrics

- Precision = TP / (TP + FP).
- Recall = TP / (TP + FN).
- F1 = 2TP / (2TP + FP + FN).
- FPR = FP / (FP + TN).

## Cách báo cáo

Luôn báo số đếm, số scenario/run, đơn vị đánh giá, cách split và tỷ lệ telemetry đầy đủ. Tách lần `failed`, `blocked` và `telemetry_missing` khỏi FN cho tới khi xác định đúng nguyên nhân.

Kết quả chỉ mô tả [[wiki/methods/dataset-and-labeling|dataset]] đã thử; không suy rộng thành “bắt được mọi LOLBin”. Phân tích từng FP/FN là bằng chứng quan trọng cho điểm detector.

## Trạng thái triển khai

`detector/evaluate.py` đã hiện thực việc đếm theo run và loại lượt thiếu telemetry. Pilot hiện có 16 run đủ điều kiện: `TP=9`, `TN=4`, `FP=0`, `FN=3`; Precision `1.0`, Recall `0.75`, F1 `0.8571`, FPR `0.0`. Đây là kết quả lab có kiểm soát, chưa phải ước lượng hiệu năng tổng quát.

[[wiki/project/rubric|Thang điểm]] · [[wiki/methods/detection-strategy|Detection]] · [[wiki/index|Wiki Home]]

