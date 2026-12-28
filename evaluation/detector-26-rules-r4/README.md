# Detector 26 rule, bản r4

Bản sao của `detector/*.py` đúng hash trong [freeze.txt](freeze.txt). Vẫn 26 rule, khác [bản r3](../detector-26-rules-r3/README.md) ở ba điểm, đều nằm trong `detect.py`: R6 nhận `shell32.dll,#44`, R1 hạ mức DLL của phần mềm gọi qua tên ngắn `PROGRA~1`, `PROGRA~2`, và R15 hạ mức hai lệnh Windows tự chạy. Không sửa.

[Kết quả](../../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r4) trên dữ liệu đã biết. **Chưa chấm trên dữ liệu mới.**

Bản này còn lỗ hổng `/d`: đặt công tắc đó trước tên DLL thì nhiều rule Rundll32 không khớp. Đã sửa ở [bản r5](../detector-26-rules-r5/README.md).
