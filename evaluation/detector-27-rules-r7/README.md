# Detector 27 rule, bản r7

Bản sao của `detector/*.py` đúng hash trong [freeze.txt](freeze.txt). Khác [bản r6](../detector-27-rules-r6/README.md) ở một điểm trong `detect.py`: R17 ghi thêm `rundll32 -localserver` ở mức `low`. Không sửa.

[Kết quả](../../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r7) trên dữ liệu đã biết giống hệt r6, vì không ca nào dùng `-localserver`.

[Vòng 6](../../reports/round6-20261224/README.md) chấm bản này trên dữ liệu mới: R17 nhận ra 7/7 lần gọi, và 0/14 mẫu lệnh lành tính bị báo nhầm, **chưa đủ dữ liệu** để ghi "đạt".
