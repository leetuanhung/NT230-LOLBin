---
title: Sigma và Elastic — rule tham khảo mshta/rundll32
type: source-note
status: reviewed
updated: 2026-11-06
tags: [source, sigma, elastic, detection, rules]
sources: ["[[raw/vendor/sigma/proc-creation-win-mshta-http.yml]]", "[[raw/vendor/sigma/proc-creation-win-mshta-susp-child-processes.yml]]", "[[raw/vendor/sigma/proc-creation-win-rundll32-by-ordinal.yml]]", "[[raw/vendor/elastic/unusual-network-connection-via-rundll32.md]]"]
---

# Sigma và Elastic — rule tham khảo mshta/rundll32

## Fact từ nguồn

- Sigma `mshta_http` tìm `mshta` cùng URL trong command line.
- Sigma `mshta_susp_child_processes` tìm một nhóm child process dưới `mshta`; nguồn ghi nhận printer/HP software là false-positive context có thể gặp.
- Sigma threat-hunting rule cho `rundll32` tìm export ordinal và có filter cho một số workflow hợp lệ.
- Elastic dùng event correlation cho `rundll32` không có arguments rồi tạo kết nối mạng ra ngoài; rule gốc phụ thuộc schema/enrichment của Elastic hoặc data source tương thích.

## Quyết định dự án

- M1/M2/R1 mượn ý tưởng tín hiệu nhưng lưu `match_reason` và evidence theo schema Sysmon JSONL của dự án.
- R2 là biến thể lab: EID 1 và EID 3 phải cùng `Computer + ProcessGuid`, trong cửa sổ 60 giây, `Initiated=true` và IP đích công cộng.
- Không tuyên bố file Sigma và Python tương đương 1:1.
- Không sao chép allowlist của môi trường khác; chỉ thêm ngoại lệ từ benign runs đã xác minh.

## Giới hạn

Ba YAML gốc có status/logic riêng và có thể thay đổi upstream. Bản snapshot trong `raw/` được khóa bằng SHA-256; rule dự án trong `rules/` là artifact khác.

Liên quan: [[wiki/methods/rule-detector|prototype rule]], [[wiki/methods/evaluation|đánh giá]], [[wiki/index|Wiki Home]].

