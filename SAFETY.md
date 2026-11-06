# Nguyên tắc an toàn khi chuẩn bị lab LOLBins

Đây là điều kiện cần kiểm tra cho thí nghiệm tương lai, không phải xác nhận lab đã được dựng hoặc đã an toàn. Phạm vi dựa trên [đề bài gốc](docs/00-de-bai-goc.md).

## Phạm vi thực hành

- Chỉ dùng VM do người học kiểm soát, có snapshot và phương án rollback đã kiểm tra.
- Dùng marker vô hại để xác nhận thực thi; chỉ tác động tài nguyên thử nghiệm đã xác định.
- Nếu cần network telemetry, chỉ dùng dịch vụ nội bộ trong lab.
- Kiểm tra cấu hình adapter, định tuyến và khả năng đi ra ngoài. Chỉ thấy nhãn “host-only” hoặc ping được máy chủ chưa đủ xác nhận cô lập.

## Giới hạn của đề tài

Không payload phá hoại, C2 Internet, credential theft, exfiltration, persistence ngoài phạm vi hoặc phát tán mẫu. Không chạy mô phỏng trên máy dùng làm việc hằng ngày.

Giữ các cơ chế bảo vệ đang hoạt động. Nếu tình huống bị chặn, ghi lại bằng chứng và trạng thái; không tự coi đó là lỗi cần vượt qua để có kết quả đẹp.

## Trước và sau một lần chạy dự kiến

Trước khi chạy: kiểm tra snapshot, mạng, phạm vi tác động và việc thu log. Ghi mục đích, thời gian và mã lần chạy.

Sau khi chạy: xuất log và nhật ký trước rollback; phân biệt hoàn tất, bị chặn và lỗi. Khôi phục VM và kiểm tra trạng thái trước lần tiếp theo.

Nếu thấy hành vi ngoài dự kiến: dừng thí nghiệm, cô lập VM, ghi nhận hiện tượng và trao đổi với người hướng dẫn trước khi tiếp tục. Không chuyển tệp lạ sang máy chính.

## Dữ liệu và chia sẻ

Không đưa thông tin tài khoản, tên máy hoặc dữ liệu cá nhân thật vào báo cáo công khai. Giữ log gốc trong phạm vi phù hợp; dùng bản đã loại thông tin nhạy cảm khi chia sẻ. Không tự công khai binary hệ thống, mẫu hoặc log chỉ vì chúng được thu trong lab.
