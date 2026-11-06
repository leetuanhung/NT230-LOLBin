# Learning Record 0002: Feature Matrix & Explainable Logistic Regression

**Date:** 2026-11-06  
**Topic:** Xây dựng ma trận đặc trưng $X$, vector nhãn $y$, cơ chế học trọng số $w$ của Logistic Regression và phương pháp chống rò rỉ dữ liệu (Data Leakage).  
**Status:** Completed lesson 2 & interactive evaluation.

## Core Concepts Mastered
1. **Biểu diễn ma trận dữ liệu ($X, y$):** Biến đổi từng sự kiện tiến trình thành vector 15 chiều số học. Tập hợp $N$ ca chạy tạo thành ma trận $N \times 15$ đi kèm nhãn nhị phân $y \in \{0, 1\}$.
2. **Cơ chế trọng số giải thích được ($w_k$):** Logistic Regression tính xác suất qua hàm Sigmoid $\sigma(w^T x + w_0)$. Dấu và độ lớn của $w_k$ phản ánh trực tiếp mức độ nguy hiểm hoặc lành tính của từng đặc trưng (ví dụ: $w_{\text{has\_url}} > 0$), giúp SOC giải thích minh bạch lý do cảnh báo.
3. **Quy trình chống Data Leakage:**
   - Group split theo từng ca chạy (`run_id` / `scenario_id`), không chia ngẫu nhiên từng dòng log để tránh rò rỉ ngữ cảnh GUID.
   - Các bộ chuẩn hóa (`StandardScaler`) chỉ fit trên tập Train, sau đó transform sang tập Test.

## Zone of Proximal Development (ZPD) for Next Session
- Thực hành viết mã module `detector/features.py` để tự động hóa trích xuất ma trận $X$ từ thư mục `raw/runs/`.
- Viết script huấn luyện `detector/train_lr.py` với `scikit-learn`, xuất bảng trọng số các feature và đánh giá chéo (Cross-Validation).
