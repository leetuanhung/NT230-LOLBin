# Held-out v3: phần benign

- Đóng băng detector, danh sách ca và công cụ trước khi thu: [freeze.txt](freeze.txt).
- 53 ca, 49 hợp lệ, 4 bị loại. Nhật ký: [collection.log](collection.log).
- Kết quả bản 21 rule: FP 9, TN 40, FPR 18,37% (Wilson 95%: 9,98–31,36%). Mục tiêu 10% không đạt. Chi tiết: [evaluation-benign.json](evaluation-benign.json).
- Chưa có ca mô phỏng tấn công, nên không tính được Recall và Precision.
- Log thô trong `raw/heldout3-20261219/` chứa tên máy và SID của VM; cần ẩn danh trước khi công bố.
