# Wiki maintainer instructions

## Mục tiêu

Duy trì một knowledge base Obsidian về đồ án phát hiện lạm dụng LOLBins. Người dùng chọn nguồn và định hướng nghiên cứu; agent chịu trách nhiệm tổng hợp, liên kết, cập nhật và kiểm tra tính nhất quán của wiki.

## Ranh giới các lớp

- `raw/`: nguồn gốc do người dùng cung cấp. Xem là bất biến; không sửa nội dung nguồn. Có thể thêm tệp mới và hash/catalog khi ingest.
- `wiki/`: tri thức đã tổng hợp. Agent được tạo/sửa trang, thêm liên kết, nêu mâu thuẫn và cập nhật kết luận.
- `docs/`, `reports/`, `research_notes/`: tài liệu lịch sử của dự án. Không âm thầm sửa kết quả cũ; khi kết luận thay đổi, cập nhật wiki và ghi log.
- `AGENTS.md`: schema và quy trình vận hành. Chỉ thay đổi khi cấu trúc hoặc workflow thực sự đổi.

Phạm vi hiện tại: `mshta.exe` (T1218.005) và `rundll32.exe` (T1218.011), Windows VM, marker vô hại, Sysmon telemetry, rule baseline và supervised Logistic Regression.

## Quy ước trang

- Mọi trang wiki, trừ `index.md` và `log.md`, có YAML frontmatter: `title`, `type`, `status`, `updated`, `tags`, `sources`.
- Dùng Obsidian wikilink theo mẫu: hai dấu ngoặc vuông, đường dẫn trang, dấu `|`, nhãn hiển thị và hai dấu ngoặc vuông đóng.
- Mỗi trang phải có ít nhất một liên kết đến trang khái niệm liên quan và một liên kết quay về `[[wiki/index|Wiki Home]]`.
- Phân biệt rõ: fact từ nguồn, tổng hợp/inference, quyết định dự án, câu hỏi chưa giải quyết.
- Không biến số liệu của bài nghiên cứu thành kết quả của đồ án.
- Không tuyên bố lab, dataset, detector hoặc metric đã tồn tại nếu chưa có artifact kiểm chứng.
- Tên tệp dùng chữ thường, không dấu, dấu gạch nối; tiêu đề trang viết tiếng Việt tự nhiên.
- `wiki/index.md` là mục lục nội dung và phải được cập nhật ở mọi lần ingest/tạo trang.
- `wiki/log.md` là append-only. Mỗi entry bắt đầu bằng `## [YYYY-MM-DD] action | tiêu đề`.

## Workflow ingest

1. Đọc `wiki/index.md` và các trang liên quan trước.
2. Xác định tệp nguồn trong `raw/`; không sửa nguồn.
3. Tạo/cập nhật source note trong `wiki/sources/`: trích dẫn, phạm vi, key claims, giới hạn.
4. Cập nhật các concept/entity/method pages bị ảnh hưởng; thêm backlinks hai chiều khi hữu ích.
5. Nếu nguồn mới mâu thuẫn nguồn cũ, ghi rõ cả hai và trạng thái giải quyết; không âm thầm chọn một phía.
6. Cập nhật `wiki/index.md` và append một entry vào `wiki/log.md`.
7. Báo cho người dùng file nào được tạo/sửa và câu hỏi nào còn mở.

## Workflow query

1. Đọc `wiki/index.md` để định tuyến.
2. Đọc các trang wiki liên quan trước raw source.
3. Khi cần độ chính xác hoặc trích dẫn, kiểm tra source note và raw source gốc.
4. Trả lời với đường dẫn/trích dẫn. Nếu câu trả lời tạo ra synthesis có giá trị lâu dài, lưu thành trang wiki và ghi log khi người dùng yêu cầu hoặc khi đang làm nhiệm vụ bảo trì wiki.

## Workflow lint

Kiểm tra định kỳ:

- trang orphan hoặc không có link về index;
- wikilink hỏng;
- thiếu frontmatter/trường bắt buộc;
- claim không có nguồn hoặc source note;
- mâu thuẫn giữa trang;
- thông tin đã lỗi thời;
- khái niệm quan trọng được nhắc nhiều nhưng chưa có trang riêng;
- entry index thiếu hoặc mô tả sai;
- trang ghi “đã hoàn thành” nhưng thiếu artifact chứng minh.

Sau lint, sửa lỗi cơ học an toàn; ghi các vấn đề cần phán đoán vào `wiki/open-questions.md` và append log.

## An toàn và tính chính xác

- Chỉ hỗ trợ thí nghiệm trong Windows VM do người dùng kiểm soát, có snapshot/rollback.
- Không tạo payload phá hoại, C2 Internet, credential theft, exfiltration, persistence ngoài phạm vi hoặc hướng dẫn phát tán.
- PoC chỉ dùng marker vô hại; ưu tiên telemetry/detection và quy trình tái lập.
- Với thông tin có thể thay đổi, kiểm tra nguồn chính thức trước khi cập nhật.
- Luôn giữ ranh giới giữa benign, simulated abuse và malware thực.

