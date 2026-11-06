---
title: Supervised, unsupervised và semi-supervised learning
type: concept
status: active
updated: 2026-11-04
tags: [machine-learning, supervised, unsupervised]
sources: ["[[docs/07-ho-so-trao-doi]]", "[[wiki/sources/twente-2022]]"]
---

# Supervised, unsupervised và semi-supervised learning

## Supervised

Học từ dữ liệu có nhãn. Trong lab, nhóm biết run nào là benign và run nào là simulated abuse, nên Logistic Regression supervised là lựa chọn chính.

## Unsupervised

Không dùng nhãn khi train; model tìm mẫu hiếm hoặc khác thường. Ưu điểm là dùng được khi thiếu nhãn. Nhược điểm là hành vi benign hiếm cũng có thể bị coi là anomaly. [[wiki/sources/twente-2022|Luận văn Twente]] dùng hướng này.

## Semi-supervised

Dùng một phần nhỏ dữ liệu có nhãn và nhiều dữ liệu chưa nhãn, qua pseudo-labeling, active learning hoặc one-class approaches. Đây là hướng mở rộng, chưa cần cho phiên bản đầu.

## Quyết định dự án

Rule baseline + supervised Logistic Regression trước; Isolation Forest chỉ làm khi pipeline [[wiki/methods/dataset-and-labeling|dataset]] và [[wiki/methods/evaluation|evaluation]] đã chạy ổn định.

[[wiki/index|Wiki Home]]

