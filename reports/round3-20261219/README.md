# Vòng 3: đánh giá bản 26 rule trên dữ liệu mới

Detector, danh sách log và 50 ca benign được khóa trước khi tải và thu; nhãn được khóa trước khi chấm. Chấm một lần. [Quy trình](protocol.md) · [Hash](freeze.txt)

| | Bản 26 rule | Khoảng Wilson 95% | Bản 23 rule, cùng dữ liệu |
|---|---:|---|---:|
| **Recall, log tấn công** | **9/10 (90%)** | 59,6–98,2% | 8/10 |
| File có Mshta | 6/7 | 48,7–97,4% | 5/7 |
| File có Rundll32 | 5/5 | 56,6–100% | 5/5 |
| **Báo nhầm, benign v5** | **8/50 (16%)** | 8,3–28,5% | 12/50 (24%) |
| Thường ngày | 0/25 | 0,0–13,3% | 0/25 |
| Sát ranh giới | 6/14 | 21,4–67,4% | 12/14 |
| Quản trị từ xa | 2/11 | 5,1–47,7% | 0/11 |

- Ca bắt thêm: EX4-S121 (mmc sinh mshta mở EVIL.hta), nhờ M10. M9 là rule duy nhất bắt EX4-S136 (PowerPoint sinh mshta).
- Ca bỏ sót: EX4-S051, LockBit dùng mshta mở ghi chú đòi tiền chuộc.
- Không cảnh báo trên 173 tiến trình benign trong các log tấn công. Luồng trùng ngoại tuyến ở mọi ca.
- 15 ca benign chỉ có tín hiệu `low`, không tính là báo nhầm.

## Giới hạn

- Chỉ có 10 ca hợp lệ trong 187 file. Ba ca (S037, S171, S179) chỉ gồm lệnh đã gặp ở dữ liệu trước; bỏ chúng thì còn 6/7.
- EX4-S038 bị bỏ vì trùng lệnh với S037. Tám tiến trình gán `unclear`, không tính.
- Người viết rule cũng gán nhãn và soạn benign. Điều kiện hạ mức của R15 được viết khi đã biết nhóm quản trị từ xa, nên nhóm đó không độc lập.
- FPR chưa đạt mục tiêu 10%. Recall vượt 85% về ước lượng điểm, nhưng khoảng tin cậy chưa cho phép khẳng định.

Nguồn: [splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0), commit trong [selection.json](selection.json). Log không đưa vào Git.
