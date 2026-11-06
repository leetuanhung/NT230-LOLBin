# 06 — Phạm vi, giả định và giới hạn

## Phạm vi dự kiến

Học phát hiện cách sử dụng `mshta` và `rundll32` qua process, command line, parent–child, module và network telemetry. Chỉ mô phỏng trong VM với marker vô hại. Xem [đề bài gốc](00-de-bai-goc.md) và [nguyên tắc an toàn](../SAFETY.md).

## Giả định cần kiểm tra trong thực hành

- VM và snapshot thuộc quyền kiểm soát của người học.
- Bộ thu log hoạt động và ghi được trường mà luật cần.
- Thời gian, nguồn log và mã lần chạy đủ để ghép sự kiện đúng.
- Nhãn được xác định độc lập với detector và có bằng chứng thực thi.

Đây là điều kiện phải kiểm tra, không phải trạng thái đã được xác nhận của một lab hiện có.

## Giới hạn cần hiểu

- Marker vô hại chỉ mô phỏng một phần hành vi; kết quả không chứng minh phát hiện mọi mã độc sử dụng LOLBins.
- Bộ nhỏ và ít ngữ cảnh benign không đại diện cho môi trường doanh nghiệp.
- Một luật có thể báo nhầm hoạt động quản trị. Cần xem hành vi cùng ngữ cảnh và giải thích lỗi.
- Thiếu telemetry có thể làm mất bằng chứng. Không thay trường thiếu bằng kết luận an toàn.
- Kết quả trên tình huống đã dùng để chỉnh rule không chứng minh khả năng xử lý tình huống chưa gặp.
- Nhiều lần lặp của cùng tình huống không phải nhiều kiểu hành vi độc lập.

Các điểm trên là giới hạn phương pháp cần cân nhắc khi thiết kế nghiên cứu, không phải lỗi đã đo của một detector trong thư mục.

## Cách viết kết luận sau này

**Ví dụ minh họa cách diễn đạt:** “Trên bộ kiểm thử được mô tả, luật phát hiện được X/Y lượt mô phỏng và cảnh báo nhầm Z/N lượt benign.” Các ký hiệu là chỗ trống, không phải kết quả.

Công bố nguồn dữ liệu, đơn vị đếm, cách chia tập và trường hợp lỗi/bị chặn. Tránh kết luận rằng hệ thống bắt được mọi biến thể hoặc bảo đảm không có báo nhầm.
