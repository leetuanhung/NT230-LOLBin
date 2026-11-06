# LOLBin Detection Wiki

> Trang chủ tri thức cho đồ án phát hiện lạm dụng `mshta.exe` và `rundll32.exe`. Cập nhật gần nhất: 06/11/2026.

## Bắt đầu ở đây

- [[HANDOFF|Bản bàn giao phiên mới]] — trạng thái, quyết định, việc chưa làm và prompt tiếp tục.
- [[wiki/overview|Tổng quan đồ án]] — câu hỏi nghiên cứu, phạm vi và kiến trúc tổng thể.
- [[wiki/project/roadmap|Lộ trình thực hiện]] — thứ tự công việc và điều kiện qua từng mốc.
- [[wiki/glossary|Thuật ngữ]] — cách hiểu ngắn gọn cho người mới.
- [[wiki/open-questions|Câu hỏi còn mở]] — quyết định chưa có đủ bằng chứng.
- [[wiki/project/current-status|Trạng thái hiện tại]] — artifact đã có, phần đang chuẩn bị và bước kế tiếp.
- [[wiki/project/learning-progress|Tiến độ hiểu kiến thức]] — phần đã chứng minh qua bài tập và phần cần log thật.

## Khái niệm

- [[wiki/concepts/lolbin|LOLBin]] — binary hợp pháp có thể bị lạm dụng; ngữ cảnh quan trọng hơn tên.
- [[wiki/entities/mshta|mshta.exe]] — HTA/script, T1218.005 và tín hiệu detection.
- [[wiki/entities/rundll32|rundll32.exe]] — DLL/export, T1218.011 và tín hiệu detection.
- [[wiki/methods/learning-paradigms|Supervised, unsupervised và semi-supervised]] — ba cách học máy trong ngữ cảnh đồ án.

## Thành phần kỹ thuật

- [[wiki/telemetry/sysmon|Sysmon và telemetry]] — Event ID 1/3/7/22 và cách nối sự kiện.
- [[wiki/methods/dataset-and-labeling|Dataset và gán nhãn]] — schema, scenario, run, chống leakage và quy trình thu bán tự động.
- [[wiki/methods/detection-strategy|Chiến lược detection]] — rule baseline, feature và ML chính.
- [[wiki/methods/feature-engineering|Feature engineering cho mshta và rundll32]] — chọn lọc feature command line/quan hệ cho Logistic Regression.
- [[wiki/methods/rule-detector|Prototype rule M1/M2/R1/R2]] — mã chạy, dữ liệu thử và giới hạn.
- [[wiki/methods/evaluation|Đánh giá detector]] — confusion matrix, Precision, Recall, F1 và FPR.

## Nghiên cứu và nguồn

- [[wiki/sources/twente-2022|Luận văn Twente 2022]] — explicit feature, parent–child và Isolation Forest.
- [[wiki/sources/microsoft-sysmon|Microsoft Sysmon]] — event là quan sát, EID 1/3 và correlation.
- [[wiki/sources/mitre-t1218-mshta-rundll32|MITRE T1218.005/T1218.011]] — cơ chế lạm dụng hai LOLBins.
- [[wiki/sources/lolbin-classification-criteria|Tiêu chí phân loại LOLBin/LOLLib/LOLScript]] — điều kiện phạm vi do người dùng cung cấp.
- [[wiki/sources/sigma-elastic-detection-rules|Sigma và Elastic rules]] — tín hiệu rule và false-positive context.
- [[wiki/sources/windows-11-lab-platform|Microsoft Windows 11 cho lab]] — bản phát hành và evaluation.
- [[wiki/sources/atomic-red-team-amides-socbed|Atomic Red Team, AMIDES và SOCBED]] — scenario PoC, benign corpus phụ và log nền tái lập.
- [[docs/04-nguon-tham-khao|Danh sách nguồn tham khảo hiện có]].
- [[docs/05-the-gioi-detect-lolbins|Các lớp phát hiện LOLBins ngoài thực tế]].
- [[docs/10-ghi-chu-tong-quan-do-an|Ghi chú tổng quan đồ án]] — bản đọc liền mạch, phân biệt phần đã triển khai và phần đang thiết kế.
- [[reports/Trường log cho rule LOLBin|Khảo sát trường log cũ]] — có phần `regsvr32`, chỉ dùng tham khảo phương pháp.

## Thực hiện đồ án

- [[wiki/project/rubric|Thang điểm và minh chứng]].
- [[wiki/project/safety|An toàn lab]].
- [[wiki/project/windows-lab|Hồ sơ Windows VM lab]].
- [[docs/00-de-bai-goc|Đề bài gốc]].
- [[docs/07-ho-so-trao-doi|Hồ sơ trao đổi đầy đủ]].

## Trạng thái wiki

- Trạng thái dự án: Windows VM, snapshot, Sysmon EID 1/3 và tự động hóa QEMU Guest Agent đã hoạt động; pilot có 16 run đủ điều kiện với 9 TP, 4 TN, 0 FP và 3 FN, chưa đủ để suy rộng metric.
- Bước tiếp theo: phân tích FN, thu benign đối chứng rồi mới sửa rule; sau đó khóa feature schema và huấn luyện Logistic Regression.
- Nhật ký thay đổi: [[wiki/log|Wiki log]].
- Quy tắc nguồn thô: [[raw/README|Raw sources]].
- Ghi chú chưa phân loại: [[wiki/inbox/README|Wiki inbox]].

