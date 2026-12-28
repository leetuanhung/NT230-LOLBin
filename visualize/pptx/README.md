# Slide PPTX báo cáo đồ án

| File | Nội dung |
|---|---|
| `../bao-cao-lolbin.pptx` | 29 slide chính (khoảng 26 phút), 6 slide dự phòng, có ghi chú lời nói |
| `../bao-cao-lolbin-hieu-ung.pptx` | Cùng nội dung, thêm hiệu ứng: khối hiện dần, gói tin chạy dọc mũi tên; slide 3, 9, 19 chờ bấm chuột |
| `../bao-cao-lolbin.pdf` | Bản tĩnh, không có video |
| `assets/*.mp4` | Hai video demo, để mở riêng nếu phần mềm trình chiếu không phát được |
| `build_deck.py` | Nội dung slide. Tên nhóm, giảng viên, ngày nằm ở đầu file |
| `build_event_map.py` | Dựng riêng `../bang-event-id.pptx`: hai slide bảng hành vi → Event ID → trường → rule |
| `motion.py` | Sinh hiệu ứng PowerPoint gốc |
| `scenes.js` | Hình isometric, dùng chung engine với trang web trong `../src` |

```bash
python3 render_scenes.py   # chỉ cần khi sửa scenes.js; cần Google Chrome
python build_deck.py bao-cao-lolbin-hieu-ung.pptx   # cần python-pptx; tham số là tên file xuất
```

Sửa chữ trực tiếp trong PPTX cũng được, nhưng chạy lại `build_deck.py` sẽ ghi đè. Font là JetBrains Mono; máy khác cần cài font này để giữ bố cục.
`tests/test_slide_numbers.py` đối chiếu số trên slide với file trong `reports/`.
