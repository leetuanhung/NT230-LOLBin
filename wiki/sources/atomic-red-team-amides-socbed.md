---
title: Atomic Red Team, AMIDES và SOCBED cho dataset
type: source-note
status: reviewed
updated: 2026-11-06
tags: [source, atomic-red-team, amides, socbed, dataset, benign]
sources: ["https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1218.005/T1218.005.md", "https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1218.011/T1218.011.md", "https://github.com/fkie-cad/amides", "https://github.com/fkie-cad/socbed-eval-acsac-2021"]
---

# Atomic Red Team, AMIDES và SOCBED cho dataset

## Fact từ nguồn

- Atomic Red Team T1218.005 mô tả các biến thể `mshta`: inline JavaScript/VBScript, local/remote HTA, UNC path, double-click simulation và child PowerShell.
- Link T1218.010 do người dùng cung cấp là `regsvr32.exe`, ngoài phạm vi hiện tại. Rundll32 đúng là T1218.011; catalog của Atomic có inline script, ordinal, Control_RunDLL, CPL và nhiều DLL hệ thống.
- AMIDES cung cấp code và initial data. Benign `windows/process_creation` là các command line lấy từ field `CommandLine` của Sysmon ProcessCreation; train/validation đã được split và normalize, file `all` giữ dạng chưa normalize.
- SOCBED evaluation cung cấp dataset từ 40 simulation iterations, gồm Windows Event logs, Sigma và Suricata alerts. Full reproduction dùng bảy VM và tốn nhiều giờ; repository khuyên dùng dataset phát hành hoặc chỉ tái tạo vài iteration nếu thời gian hạn chế.

## Dùng cho đồ án

### Atomic Red Team — catalog scenario, không chạy nguyên mẫu mặc định

- Ánh xạ atomic test sang `scenario_id`/`variant_id` để tăng coverage M1/M2/R1.
- Thay payload, remote URL, PowerShell enumeration và calculator bằng marker chữ/local file vô hại trong VM.
- Giữ cleanup, timeout và snapshot. Không tải/chạy payload Internet mặc định.
- Ưu tiên T1218.005 và T1218.011; T1218.010 chỉ dùng nếu phạm vi được mở sang Regsvr32.

### AMIDES — benign corpus phụ cho command line

- Dùng để kiểm tra tokenizer/normalization, vocabulary và feature như argument rarity trên corpus ngoài lab.
- Có thể làm external sanity check cho command-line-only model.
- Không trộn trực tiếp với run-level dataset như cùng một phân phối: dữ liệu AMIDES thiếu journal của lab, parent GUID, EID 3 và nhiều field contextual cần cho detector hiện tại.

### SOCBED — background/context và phương pháp tái lập

- Có thể khai thác process creation nền và Windows logs để khảo sát false positive ngoài VM đơn lẻ.
- Hữu ích cho cách tổ chức iteration, logging configuration và báo cáo độ biến thiên giữa run.
- Không cần dựng lại toàn bộ bảy VM cho đồ án hiện tại; released dataset phù hợp hơn làm nguồn tham khảo ngoài miền.

## Ranh giới đánh giá

- Dataset chính vẫn là telemetry EID 1/3 và journal do [[wiki/project/windows-lab|Windows lab]] tạo ra.
- Atomic-derived run phải mang nhãn `simulated_abuse`, không gọi là malware thật.
- AMIDES/SOCBED chỉ là auxiliary/external data. Không dùng cùng mẫu hoặc biến thể gần trùng ở cả train và test.
- Metric cuối phải báo riêng: đánh giá nội bộ theo scenario split và, nếu dùng được schema tương thích, external sanity check.

Liên quan: [[wiki/methods/dataset-and-labeling|Dataset và gán nhãn]], [[wiki/methods/feature-engineering|Feature engineering]], [[wiki/entities/mshta|mshta.exe]], [[wiki/entities/rundll32|rundll32.exe]], [[wiki/index|Wiki Home]].

