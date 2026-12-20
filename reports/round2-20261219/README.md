# Vòng 2: đánh giá bản 23 rule trên dữ liệu mới

Bản 23 rule thêm R14 (`rundll32` không tham số) và M9 (mshta do Office hoặc OneNote mở), viết sau khi xem các ca bỏ sót của hai đợt log công khai trước. [Quy trình](protocol.md), danh sách file, 50 ca benign và detector được khóa trước khi tải và thu; nhãn được khóa trước khi chấm. Hash: [freeze.txt](freeze.txt).

## Kết quả

| | Bản 23 rule | Khoảng Wilson 95% | Bản 21 rule, cùng dữ liệu |
|---|---:|---|---:|
| **Recall, log tấn công** | **15/18 (83,3%)** | 60,8–94,2% | 13/18 (72,2%) |
| File có Mshta | 5/5 | 56,6–100% | 5/5 |
| File có Rundll32 | 10/13 (76,9%) | 49,7–91,8% | 8/13 (61,5%) |
| **Báo nhầm, benign v4** | **12/50 (24,0%)** | 14,3–37,4% | 11/50 (22,0%) |
| Ca thường ngày | 0/31 | 0,0–11,0% | 0/31 |
| Ca sát ranh giới | 12/19 (63,2%) | 41,0–80,8% | 11/19 |

Ngoài ra, trong các log tấn công có 132 tiến trình Rundll32 bình thường của Windows, và detector không cảnh báo tiến trình nào. Kết quả ngoại tuyến và luồng trùng nhau trên mọi ca.

## Hai rule mới có đáng không

- **R14** bắt thêm 2 ca mà bản 21 rule bỏ sót (EX3-S207, EX3-O128), đổi lại 1 báo nhầm: người dùng gõ `rundll32` trong hộp Run.
- **M9** khớp 1 ca (EX3-S265), nhưng ca đó M1 đã bắt. Bộ này chưa chứng minh được giá trị riêng của M9. VM không có Office nên báo nhầm của M9 cũng chưa được đo.

## Ba ca bỏ sót

| Ca | Chuyện gì xảy ra | Vì sao không có cảnh báo |
|---|---|---|
| EX3-S041 | WMI sinh `rundll32 evil.dll` | DLL tương đối, không có export |
| EX3-S208 | Dịch vụ sinh `rundll32 evil.dll` | Như trên |
| EX3-S133 | `spoolsv` (giả tiến trình cha) sinh `rundll32` mở `appwiz.cpl` | Lệnh hợp lệ; rule không xét tiến trình cha |

## Mười hai báo nhầm

HTA trên máy chủ IP nội bộ và trên ổ chia sẻ (M1); HTA chạy `ping` qua `cmd` (M2); trang `.html` mở bằng mshta (M4); HTA tạo file `.bat` (M8); DLL trong AppData, ProgramData và ổ chia sẻ (R1, R12); cài file INF (R4); mở Calculator bằng `FileProtocolHandler` (R5); cài screensaver (R7); `rundll32` không tham số (R14).

## Đọc con số thế nào

- FPR chung phụ thuộc tỷ lệ 31 ca thường ngày và 19 ca sát ranh giới do nhóm chọn. Hai dòng riêng có ý nghĩa hơn con số 24%.
- Năm ca tấn công chỉ gồm lệnh đã gặp ở dữ liệu trước (S207, S264, S265, S292, O048). Bỏ chúng thì còn 10/13 (76,9%).
- Bảy tiến trình được gán `unclear` và không tính, gồm một mã độc Ryuk mang metadata `rundll32` mà R10 có thể khớp.
- Người viết rule cũng gán nhãn và soạn benign. Các kỹ thuật này là công khai.
- Trong lúc chấm, công cụ đọc log dừng ở một bản ghi hỏng của EX3-O128 (thiếu `ProcessGuid`). Phần đọc file được sửa để bỏ qua việc ghép bản ghi đó; detector và nhãn không đổi.
- Đây là vòng chỉnh rule cuối. Dữ liệu này không được dùng để sửa rule tiếp.

## Nguồn và chạy lại

[splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0) và [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT). 489 file, 63 file có tiến trình mục tiêu, 18 file có tiến trình tấn công. Đường dẫn và commit: [selection.json](selection.json). Log không đưa vào Git.

```bash
python3 tools/score_external_attacks.py raw/datasets/round2-20261219 --report reports/round2-20261219
```

```bash
python3 tools/score_heldout.py raw/heldout4-20261219 --freeze reports/round2-20261219/freeze.txt
```

Kết quả của bản 21 rule chạy lại được bằng mã lưu ở `evaluation/detector-21-rules/`.
