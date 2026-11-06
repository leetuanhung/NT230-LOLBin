# Raw sources

## Quy tắc

Thư mục này chứa tài liệu gốc do người dùng chọn: PDF, bài báo, ảnh đề bài, transcript, log thô hoặc dataset gốc. Các tệp đã ingest được xem là **bất biến**: agent đọc nhưng không sửa nội dung.

- Đặt nguồn mới vào thư mục con phù hợp.
- Nếu là URL, lưu một file Markdown nhỏ chứa URL, ngày truy cập và mô tả.
- Ảnh/tệp đính kèm dùng `raw/assets/`.
- Không đặt secret, dữ liệu cá nhân hoặc log chưa loại thông tin nhạy cảm vào đây.
- Bản tóm tắt và diễn giải phải nằm trong `wiki/`, không nằm trong `raw/`.

## Cấu trúc đề xuất

```text
raw/
├── papers/       # PDF và bài nghiên cứu
├── requirements/ # đề bài, rubric, ảnh hoặc transcript
├── telemetry/    # EVTX/JSON/CSV gốc từ lab
├── datasets/     # dữ liệu nguồn bất biến
└── assets/       # ảnh và attachment
```

## Nguồn hiện có

- `raw/papers/`: PDF 72 trang của luận văn Twente 2022, đã kiểm tra đọc được.
- `raw/vendor/microsoft/`: Sysmon, Sysmon events, rundll32, DLL, Windows 11 evaluation/release health; ưu tiên bản Markdown, giữ HTML snapshot.
- `raw/vendor/mitre/`: ATT&CK T1218.005 và T1218.011.
- `raw/vendor/sigma/`: ba YAML upstream dùng đối chiếu M1/M2/R1.
- `raw/vendor/elastic/`: rule correlation mạng của rundll32, bản Markdown và HTML.
- `raw/vendor/scikit-learn-model-evaluation.html`: tài liệu metrics.
- `raw/catalog/sources-2026-11-06.md`: URL, ngày tải và SHA-256.

Các snapshot này là bất biến. Khi upstream thay đổi, thêm snapshot/catalog mới thay vì ghi đè.

