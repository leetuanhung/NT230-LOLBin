# LOLBin Dưới Kính Lúp

Web giải thích đồ án bằng sơ đồ isometric có hoạt ảnh: 4 chương, 6 bài, 63 bước. Phong cách lấy cảm hứng từ [Well-Kept Secrets](https://well-kept-secrets.vercel.app) của Dilum Sanjaya; hình vẽ, mã và nội dung được viết riêng.

**Mở nhanh:** bấm đúp [lolbin-visualize.html](lolbin-visualize.html). Không cần server hay mạng.

**Sửa nội dung:** mỗi bài là một file trong `src/lessons/`. Chạy thử với:

```bash
python3 -m http.server 5188 --bind 127.0.0.1 --directory visualize
```

Sau khi sửa cần đóng gói lại file HTML bằng `bundle.mjs` của skill `isometric-lesson-site`.

| Phím | Việc |
|---|---|
| `←` `→` | Lùi, tiếp |
| `R` | Phát lại |
| `Space` | Dừng luồng gói tin |
| `Ctrl K` | Tìm bài và khái niệm |

Số liệu trong bài "Đo được đến đâu?" lấy từ [báo cáo đồ án](../docs/15-bao-cao-do-an.md), mục 6.2, 6.9 và 6.10.

## Slide PowerPoint

Bản PPTX bám theo bốn mục của bảng chấm, có video và ghi chú lời nói. File xuất ra và video không đưa lên Git vì video hiện tên máy, tài khoản. [Cách dựng lại](pptx/README.md)
