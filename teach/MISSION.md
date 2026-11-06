# Mission: Master Feature Engineering & Critical Analysis of Twente (2022) for LOLBin Detection

## Why
Làm chủ hoàn toàn cơ chế trích xuất đặc trưng (Feature Engineering) từ dữ liệu Sysmon, hiểu cặn kẽ các thí nghiệm và hạn chế trong luận văn Twente (2022) để tự tin thiết kế mô hình phát hiện `mshta.exe` và `rundll32.exe`, đồng thời bảo vệ xuất sắc trước hội đồng phản biện.

## Success looks like
- Phân biệt rõ sự khác nhau giữa cách tiếp cận NLP/Embedding (Bag-of-words, FastText) và cách tiếp cận trích xuất đặc trưng tường minh (Explicit Features).
- Tự tay giải thích được công thức và nguồn gốc của 15 Feature (`F01–F15`) từ Sysmon EID 1 & EID 3 của đồ án.
- Phản biện được 4 điểm yếu cốt tử của luận văn Twente (lỗi mất sự kiện khi join cha-con, lỗ hổng Test-time Poisoning ở F4/F7/F23, ngưỡng Entropy phi thực tế ở F15, và tỷ lệ False Positive cao trên .NET/conhost).
- Trả lời trôi chảy các câu hỏi trắc nghiệm/vấn đáp về đánh giá mô hình (Precision, Recall, F1, FPR, độ sâu chuỗi tiến trình).

## Constraints
- Phạm vi đồ án: `mshta.exe` (T1218.005) và `rundll32.exe` (T1218.011), Windows 11 VM Lab với marker vô hại, Sysmon telemetry, Rule baseline + Supervised Logistic Regression.
- Học theo phương pháp sư phạm chủ động (Active Recall / Retrieval Practice) với bài học HTML tương tác trực quan.

## Out of scope
- Các LOLBin ngoài phạm vi (`certutil`, `regsvr32`, `powershell scripts`).
- Thuật toán Deep Learning phức tạp hoặc đồ thị nguồn gốc (Provenance Graph).
