# Hướng dẫn cộng tác

## Trước khi tạo commit

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile detector/*.py tools/*.py
```

Không commit raw telemetry, execution log, VM image, binary/payload, secret hoặc tài liệu bên thứ ba chưa xác định quyền phân phối. `.gitignore` chặn các vị trí phổ biến, nhưng người đóng góp vẫn phải kiểm tra `git diff --cached`.

## Thay đổi detector

- Rule không được đọc nhãn thí nghiệm để quyết định cảnh báo.
- Mọi thay đổi M1/M2/R1/R2 phải có unit test và giải thích evidence.
- Không sửa rule chỉ để khớp một positive Atomic test; cần thêm benign đối chứng.
- Giữ `run_id` cho từng lượt thu. Khi báo metric theo kịch bản, chọn một capture đại diện và đếm một kết quả cho cả chuỗi. [Quy ước đánh giá](docs/12-ket-qua-danh-gia-rule.md#bộ-dữ-liệu-và-cách-đếm)

## Thêm một lab run

- Dùng `run_id` mới và chỉ chạy một scenario/Atomic test trong mỗi run.
- Giữ raw artifact cục bộ dưới `raw/runs/<run_id>/`.
- Kết quả detector/evaluator cục bộ nằm dưới `reports/runs/<run_id>/`.
- Chỉ commit metric tổng hợp và catalog/hash đã rà soát.
- Nhãn Atomic là `simulated_abuse`, không gọi là malware thật.

## Wiki

Tuân thủ [AGENTS.md](AGENTS.md): không sửa nguồn trong `raw/`, cập nhật `wiki/index.md`, và append `wiki/log.md` khi ingest hoặc tạo synthesis lâu dài.

