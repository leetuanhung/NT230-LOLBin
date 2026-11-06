---
title: Chiến lược detection
type: method
status: prototype
updated: 2026-11-05
tags: [detection, rules, machine-learning]
sources: ["[[docs/05-the-gioi-detect-lolbins]]", "[[docs/07-ho-so-trao-doi]]", "[[wiki/sources/twente-2022]]"]
---

# Chiến lược detection

## Các lớp detector

1. Baseline chỉ nhìn image — cố ý đơn giản để đo mức false positive.
2. Image + argument/path.
3. Thêm parent–child và execution chain.
4. Thêm network/module khi [[wiki/telemetry/sysmon|telemetry]] đủ.

## Hướng đã chọn

- Rule baseline: giải thích được và bám sát field.
- Supervised Logistic Regression: model ML chính.
- Decision Tree: tùy chọn để trực quan hóa.
- Isolation Forest: tùy chọn so sánh với [[wiki/sources/twente-2022|Twente]], không phải hướng chính.

Prototype rule M1/M2/R1/R2 đã được viết; xem [[wiki/methods/rule-detector|mã, dữ liệu thử và giới hạn]]. Chưa có đánh giá trên log VM thật.

## Feature candidates

`is_mshta`, `is_rundll32`, `has_url`, extension/scheme, command length, argument count, special-character ratio, user-writable path, parent category, parent–child rarity, DLL signature, network/DNS/module/child indicators.

Danh sách chi tiết và thứ tự ưu tiên được ghi tại [[wiki/methods/feature-engineering|Feature engineering cho mshta và rundll32]]. Ưu tiên feature deterministic từ command/path/parent-child; argument rarity, character-distribution test và entropy threshold chỉ fit sau khi benign corpus đủ lớn.

Rule/model phải độc lập với PoC generator. Mọi alert cần chỉ ra field hoặc feature tạo ra quyết định.

[[wiki/methods/learning-paradigms|Các kiểu học máy]] · [[wiki/methods/dataset-and-labeling|Dataset]] · [[wiki/methods/feature-engineering|Feature engineering]] · [[wiki/methods/evaluation|Evaluation]] · [[wiki/index|Wiki Home]]

