# Recall trên log tấn công công khai

Detector: bản 21 rule đã đóng băng ngày 19/12/2026. Quy trình chấm và danh sách 29 file được chốt trong [protocol.md](protocol.md) trước khi tải, hash nằm trong [freeze.txt](freeze.txt).

Đợt 2 với 19 ca nữa nằm ở [external-attacks2-20261219](../external-attacks2-20261219/README.md).

## Kết quả

| Nhóm | Bắt được | Bỏ sót | Recall | Khoảng Wilson 95% |
|---|---:|---:|---:|---|
| Tất cả ca hợp lệ | 16 | 4 | **80%** | 58,4–91,9% |
| File có Mshta | 4 | 1 | 80% | 37,6–96,4% |
| File có Rundll32 | 15 | 3 | 83,3% | 60,8–94,2% |
| Bỏ 4 ca trùng lệnh với tập phát triển | 12 | 4 | 75% | 50,5–89,8% |
| Bản 12 rule, cùng 20 ca | 10 | 10 | 50% | 29,9–70,1% |

Một số file có cả hai binary nên hai dòng giữa cộng lại lớn hơn 20. Cảnh báo được tính cho cả file. Hai dòng cuối được phân tích **sau khi** xem kết quả. Bốn ca trùng là EXT-E06, E08, E14 và S04. Kết quả ngoại tuyến và luồng trùng nhau trên cả 20 ca.

## Bốn ca bỏ sót

| Ca | Chuyện gì xảy ra | Vì sao không có cảnh báo |
|---|---|---|
| EXT-E03 | `rundll32.exe` chạy không tham số, tiến trình cha là `WINWORD.exe` giả trong AppData | Không rule nào xét rundll32 thiếu tham số |
| EXT-E13 | HTA trong thư mục cache của trình duyệt, kết nối tới IP riêng cổng 4443 | M1 cần URL từ xa hoặc kết nối tới IP công cộng |
| EXT-S05 | `rundll32` nạp file đuôi `.dba` bằng đường dẫn tương đối | Rule không cảnh báo module này; log không có Event ID 7 |
| EXT-S09 | `user32.dll,UpdatePerUserSystemParameters` | Không rule nào có hàm này |

Rule **không được sửa** sau khi xem kết quả. Nếu sửa theo bốn ca này thì bộ dữ liệu trở thành dữ liệu phát triển.

## Chín file bị loại

Theo tiêu chí chốt trước, file phải có Event ID 1 của một trong hai binary.

- EXT-S10 đến S14: là bản ghi cảnh báo của Splunk, không phải event Sysmon.
- EXT-S01, S02: chỉ có sự kiện khác, không có tạo tiến trình.
- EXT-E02, S03: hai binary chỉ xuất hiện ở tiến trình cha hoặc trong tham số.

## Giới hạn

- Kỹ thuật trong hai bộ này đã công khai, và rule được viết có tham khảo MITRE, LOLBAS. Đây là dữ liệu của máy và tác giả khác, không phải kỹ thuật chưa từng biết.
- Nhóm đã biết hai nguồn này từ tháng 11/2026 và loại chúng khỏi [bộ benign Rundll32](../../dataset_benign_rundll32/note.md) vì là dữ liệu tấn công. Repo không có dấu vết dùng chúng để viết hoặc chỉnh rule, nhưng điều này không chứng minh được tuyệt đối.
- Chỉ có 20 ca, trong đó 5 file có Mshta.
- Người chốt danh sách file biết rule, nhưng chọn theo tên và chưa đọc nội dung.
- Không có ca lành tính nên không tính Precision hay FPR.

## Nguồn và chạy lại

[sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0) và [splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0). Commit và đường dẫn nằm trong [selection.json](selection.json), SHA-256 của file tải về trong [sha256.json](sha256.json).

Log không đưa vào Git. Cần tải lại từng file, đặt tên theo `id` trong `raw/datasets/external-attacks-20261219/`. File `.evtx` phải đổi sang XML trên Windows (`Get-WinEvent -Path`, mỗi event một lần gọi `ToXml()`) và lưu thành `<id>.log`.

```bash
python3 tools/score_external_attacks.py raw/datasets/external-attacks-20261219 --report reports/external-attacks-20261219
```
