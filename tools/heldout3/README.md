# Held-out v3

Bộ này đo bản detector 21 rule trên ca chưa từng dùng để sửa rule. Phần benign do `benign.json` mô tả. Phần mô phỏng tấn công **chưa có**, nhóm tự chọn và thêm vào.

## Quy tắc để kết quả còn giá trị

1. Không sửa `detector/` cho đến khi thu và chấm xong. `score_heldout.py --freeze` từ chối chấm nếu detector đã đổi.
2. Chốt danh sách ca trước khi chạy ca đầu tiên, gồm cả ca dự đoán sẽ lọt.
3. Không chạy detector trên từng ca trong lúc thu, không bỏ ca vì detector lọt.
4. Chỉ dùng marker vô hại trong VM, không Internet, không tắt Defender. Ca bị chặn giữ trạng thái `blocked`. Xem [SAFETY.md](../../SAFETY.md).

## Thêm phần mô phỏng tấn công

Tạo `tools/heldout3/abuse.json` cùng định dạng với `benign.json`, đặt `"label": "simulated_abuse"`. Chọn ca từ danh mục công khai như Atomic Red Team, ưu tiên test chưa có trong [bảng PoC cũ](../../docs/12-ket-qua-danh-gia-rule.md). Nên có ít nhất 15 ca hợp lệ cho mỗi binary.

| Trường | Ý nghĩa |
|---|---|
| `id` | Mã ca, không trùng |
| `label`, `binary`, `description` | Nhãn định trước, `mshta` hoặc `rundll32`, mô tả ngắn |
| `program`, `arguments`, `cwd` | Chương trình, tham số và thư mục chạy |
| `parent` | `powershell` (mặc định) hoặc `cmd` |
| `selector` | Đuôi `image` và chuỗi `contains` để tìm tiến trình mục tiêu |
| `files` | File văn bản cần tạo trước, gồm `path` và `text` |
| `setup` | Lệnh PowerShell chuẩn bị, không bắt buộc |
| `evidence` | File marker mà ca phải tạo ra; thiếu file thì ca bị loại |
| `wait` | Số giây chờ tối đa |

## Chạy và chấm

```bash
python3 tools/scenario_runner.py --cases tools/heldout3/abuse.json --out raw/heldout3-20261219
```

```bash
python3 tools/score_heldout.py raw/heldout3-20261219 --freeze reports/heldout3-20261219/freeze.txt --output reports/heldout3-20261219/evaluation-full.json
```

Runner khôi phục snapshot `09-heldout3-baseline-20261219` một lần rồi chạy các ca nối tiếp trong phiên của QEMU Guest Agent (session 0). Ca cần màn hình đăng nhập có thể không chạy được. Một ca có cảnh báo khi tiến trình mục tiêu hoặc hậu duệ của nó có cảnh báo, áp dụng như nhau cho cả hai nhãn.
