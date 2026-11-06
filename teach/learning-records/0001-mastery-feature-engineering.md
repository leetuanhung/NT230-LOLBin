# Learning Record 0001: Mastery of LOLBin Feature Engineering & Twente Critique

**Date:** 2026-11-06  
**Topic:** Feature Engineering từ Sysmon EID 1/3 và Phân tích phản biện Luận văn Twente (2022).  
**Status:** Completed initial lesson & interactive quizzes.

## Core Concepts Mastered
1. **Explicit Features vs. NLP Embedding:** Hiểu lý do vì sao trích xuất đặc trưng nguyên tử (explicit features) vượt trội hơn nhúng văn bản (Word2Vec/BoW) trong phát hiện LOLBin (tăng tính giải thích, tránh xáo trộn cú pháp).
2. **Schema 15 Feature (`F01–F15`):** Nắm rõ cách tính từng feature từ các trường Sysmon gốc (`Image`, `OriginalFileName`, `CommandLine`, `ParentImage`, `ProcessGuid`, EID 3) cho hai LOLBin trọng tâm `mshta.exe` và `rundll32.exe`.
3. **Phản biện Twente (Chương 5, 6, 7):**
   - Lỗi drop sự kiện khi join cứng bản ghi EID 1 của cha (đồ án khắc phục bằng trường nội tại `Parent*` của con).
   - Lỗ hổng Test-time Poisoning ở F4/F7/F23 (đồ án miễn nhiễm vì tính feature độc lập trên từng sự kiện).
   - Giới hạn lý thuyết của Shannon Entropy ở F15 (vượt trần 6.0 của Base64).
   - Mở rộng độ sâu từ 2 mắt xích lên 3 mắt xích (`Parent -> LOLBin -> Child/Network`).

## Zone of Proximal Development (ZPD) for Next Session
- Thực hành viết mã Python `feature_extractor.py` để tự động hóa trích xuất ma trận đặc trưng $X$ từ các file log thật trong `raw/runs/`.
- Huấn luyện mô hình `LogisticRegression` trên ma trận đặc trưng và xuất bảng trọng số (weights) để đánh giá độ quan trọng của từng feature.
