# Recall trên log tấn công công khai, đợt 2

Detector: bản 21 rule đã đóng băng ngày 19/12/2026, không đổi từ [đợt 1](../external-attacks-20261219/README.md). Quy trình chốt trước khi tải: [protocol.md](protocol.md). Nhãn từng tiến trình: [labels.json](labels.json), khóa trước khi chấm. Hash: [freeze.txt](freeze.txt).

## Kết quả

| Nhóm | Bắt được | Bỏ sót | Recall | Khoảng Wilson 95% |
|---|---:|---:|---:|---|
| Đợt 2 | 14 | 5 | **73,7%** | 51,2–88,2% |
| Đợt 2, file có Mshta | 3 | 1 | 75,0% | 30,1–95,4% |
| Đợt 2, file có Rundll32 | 13 | 4 | 76,5% | 52,7–90,4% |
| Đợt 2, bản 12 rule | 6 | 13 | 31,6% | 15,4–54,0% |
| **Gộp hai đợt** | **30** | **9** | **76,9%** | **61,7–87,4%** |
| Gộp hai đợt, bản 12 rule | 16 | 23 | 41,0% | 27,1–56,6% |

Kết quả ngoại tuyến và luồng trùng nhau trên cả 19 ca. Trong các log này có 35 tiến trình được gán `benign`, và detector không cảnh báo tiến trình nào.

Tính theo từng tiến trình tấn công thay vì theo file, 44/77 tiến trình có cảnh báo trên chính nó hoặc hậu duệ. Con số này bị vài file lặp nhiều lần chi phối nên chỉ để tham khảo.

## Năm ca bỏ sót

| Ca | Chuyện gì xảy ra | Vì sao không có cảnh báo |
|---|---|---|
| EX2-E100 | `rundll32` không tham số, cha là `notepad` bị tiêm mã, kết nối IP riêng | R2 cần IP công cộng |
| EX2-S002 | `davclnt.dll,DavSetCookie` (CVE-2023-23397) | Hàm chưa có trong rule |
| EX2-S006 | `apphelp.dll,ShimFlushCache` | Hàm chưa có trong rule |
| EX2-S011 | OneNote mở HTA trong Temp | HTA cục bộ, log không có kết nối hay tiến trình con |
| EX2-S013 | `user32.dll,LockWorkStation` | Hàm chưa có trong rule |

## File bị loại

Trong 287 file, 268 file không tính vào Recall: 263 file không có Event ID 1 của hai binary, và 5 file chỉ có hoạt động bình thường của Windows.

## Giới hạn

- Người gán nhãn biết rule và biết bốn ca bỏ sót của đợt 1. Nhãn dựa trên tên file, detection của Splunk và cây tiến trình.
- Ở EX2-S012, log gốc ghi đường dẫn với hai dấu `\\`, khiến R10 khớp sai lý do. R1 cũng khớp ca này nên kết quả không đổi.
- Kỹ thuật trong các bộ này là công khai.
- Không có ca lành tính độc lập nên không tính Precision hay FPR.

## Nguồn và chạy lại

[EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (GPL-3.0), [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) (CC0), [splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0). Đường dẫn và commit: [selection.json](selection.json). SHA-256: [sha256.json](sha256.json). Log không đưa vào Git; cách chuẩn bị file giống đợt 1.

```bash
python3 tools/score_external_attacks.py raw/datasets/external-attacks2-20261219 --report reports/external-attacks2-20261219
```
