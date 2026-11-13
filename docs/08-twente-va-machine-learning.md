# 08 — Luận văn Twente và hướng machine learning

## Luận văn nào?

Utz Nisslmueller (2022), *LOLBin detection through unsupervised learning: An approach based on explicit featurization of the command line and parent-child relationships*.

- [Trang chính thức](https://essay.utwente.nl/essays/93265)
- [PDF chính thức](https://essay.utwente.nl/93265/1/nisslmueller_MA_EEMCS.pdf)

Luận văn dùng explicit features từ command line và quan hệ parent–child, sau đó so sánh LOF, One-Class SVM và Isolation Forest. Isolation Forest cho kết quả tốt nhất trong thí nghiệm của tác giả. Code, model đã train và dataset EDR chính không được công bố đầy đủ, nên không thể chỉ tải về và chạy lại y nguyên.

## Đọc luận văn này có ích gì khi đồ án chọn supervised?

Có ích ở **phương pháp**, không phải để sao chép model:

- cách biến command line thành feature;
- vì sao phải dùng parent–child context;
- cách xây dataset và tránh feature vô nghĩa;
- cách làm ablation: child-only so với parent+child;
- cách phân tích anomaly, false positive và hạn chế;
- cách trình bày một nghiên cứu phát hiện LOLBin.

Đồ án có thể lấy thiết kế feature/đánh giá từ luận văn, nhưng dùng cùng feature cho rule và supervised Logistic Regression.

## Nên đọc phần nào?

Ưu tiên:

1. Phần 2.1 — kiến thức nền về LOLBins.
2. Phần 3.1–3.3 — vấn đề nghiên cứu và hướng tiếp cận.
3. Phần 5.2.1 — data extraction.
4. Phần 5.2.3 — feature engineering; đây là phần quan trọng nhất.
5. Phần 6.6 — tác động của parent–child.
6. Phần 6.7 — anomaly và false positive.
7. Phần 7 — limitations và hướng phát triển.

Chưa cần đào sâu công thức LOF, One-Class SVM, PCA hoặc word embeddings. Chỉ đọc chúng khi đã thu được dataset cơ bản.

## Các con số phải ghi nguồn

Luận văn báo cáo F1 khoảng 0.92 trên tập EDR độc quyền và khoảng 0.85–0.93 trên các tập công khai, tùy cấu hình/tập dữ liệu; child-only có thể đạt tới khoảng 0.88. Đây là **kết quả của tác giả**, không phải kết quả đồ án và không được dùng làm điểm dự kiến của nhóm.

## Cách dịch PDF

Google Translate mục Documents có thể dịch PDF tối đa 10 MB và 300 trang; luận văn khoảng 72 trang nên thường phù hợp. Nên giữ bản tiếng Anh bên cạnh vì các từ như feature, parent process, command line, anomaly và false positive dễ bị dịch thiếu chính xác.

## Kết luận lựa chọn

Luận văn là tài liệu tham khảo quan trọng, nhưng hướng triển khai thực tế vẫn là:

`Sysmon dataset → rule baseline → Logistic Regression → đánh giá theo scenario → phân tích FP/FN`.

Isolation Forest chỉ được thêm khi pipeline chính đã hoàn thành.

