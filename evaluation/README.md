# Hướng dẫn thư mục `evaluation/`

Thư mục lưu **các bản chụp (snapshot) đã khóa mã băm SHA-256** của detector qua từng mốc phát triển, dùng để tái lập và so sánh các phiên bản trên cùng dữ liệu mà không bị lẫn với mã đang sửa.

**Không chỉnh sửa hoặc xóa các thư mục con ở đây.**

| Thư mục | Phiên bản | Vai trò |
|---|---|---|
| `baseline-76-v1/` | Mốc 12 rule ban đầu | Danh mục 76 capture phát triển để tái lập bảng trước/sau |
| `detector-21-rules/` | 21 rule | Mốc Vòng 1 |
| `detector-23-rules/` | 23 rule | Mốc Vòng 2 |
| `detector-26-rules/` | 26 rule (v1) | Bản khóa dùng làm mốc so sánh trong `tools/scoreboard.py` |
| `detector-26-rules-r2/` | 26 rule (`r2`) | Mốc Vòng 4 |
| `detector-26-rules-r3/` | 26 rule (`r3`) | Mốc Vòng 5, đối chiếu trong Vòng 6–8 |
| `detector-26-rules-r4/` | 26 rule (`r4`) | Vá `R1`, `R6`, `R15` sau Vòng 5 |
| `detector-26-rules-r5/` | 26 rule (`r5`) | Xử lý công tắc `/d` đứng trước tên DLL |
| `detector-27-rules-r6/` | 27 rule (`r6`) | Thêm `R17` cho `-sta` |
| `detector-27-rules-r7/` | 27 rule (`r7`) | Mở rộng `R17` cho `-localserver` ở mức `low`, mốc Vòng 6 |
| **[`detector-27-rules-r8/`](detector-27-rules-r8/README.md)** | **27 rule (`r8`, hiện tại)** | Khớp đúng mã trong [`detector/`](../detector/README.md), dùng cho Vòng 7–8 và tổng hợp |

Quay lại [trang chủ đồ án](../README.md).
