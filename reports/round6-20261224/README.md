# Vòng 6: chấm bản r7 trên log có `-sta`, `-localserver` và một log ngày thường

Detector, quy trình và danh sách file được khóa trước khi tải; nhãn được khóa trước khi chấm. Chấm một lần, không sửa rule hay nhãn sau đó. [Quy trình](protocol.md) · [Nguồn](selection.json) · [Nhãn](labels.json) · [Hash](freeze.txt) · [Số liệu](evaluation.json)

## Kết quả

**R17 nhận ra cả 7 lần gọi trong log thật, đúng mức đã định. Trên log ngày thường, r7 không báo nhầm lần nào, nhưng dữ liệu còn quá ít để ghi "đạt".**

| | Kết quả | |
|---|---:|---|
| `-sta` thành cảnh báo `medium` | 3/3 | Cả ba là tấn công |
| `-localserver` được ghi ở mức `low` | 4/4 | Ba tấn công, một của Windows |
| Mẫu lệnh lành tính bị báo nhầm | **0/14** | Wilson 95%: 0–21,5%. Mục tiêu ≤ 10%, **chưa đủ dữ liệu** |
| Tiến trình lành tính bị báo nhầm | 0/147 | |

7/7 là kết quả dễ đoán, vì hai dạng lệnh này đã có trong test của R17. Nó cho thấy detector đọc đúng log thật, **không phải Recall**.

## Tấn công bằng `-localserver` không có cảnh báo

**Ba trong sáu lần gọi tấn công chỉ có mức `low`.** Đây là cái giá đã biết khi chọn mức này ở r7.

| Lần gọi tấn công | r3 | r7 |
|---|---|---|
| `-sta AtomicTest` trong SalmaFayad | R13 | R13, R17 |
| `-sta {CLSID}` trong SalmaFayad | – | R17 |
| `-sta AtomicTest` trong atomic-evtx | – | R17 |
| `-localserver {CLSID}` trong SalmaFayad, EchoLake và atomic-evtx | – | Chỉ `low` |

R12 cũng không giúp được: không log nào có sự kiện nạp DLL của `rundll32`.

## Log ngày thường

- Một máy, 159 giờ có sự kiện trong 16 ngày, từ 16/04 đến 22/06/2025, 24.524 tiến trình được tạo.
- 147 tiến trình `rundll32`, đều là hoạt động của Windows. 12/14 mẫu lệnh đã gặp ở các vòng trước. Hai mẫu mới là `PcaSvc.dll,PcaWallpaperAppDetect` và `-localserver`.
- `-localserver` xuất hiện **đúng một lần**, do `DllHost.exe` gọi với CLSID `22d8c27b-47a1-48d1-ad08-7da7abd79617`. Không có `-sta`, không có `mshta`.
- **Log chỉ có Event ID 1, 4 và 5, nên chỉ thử được 14/27 rule:** R1, R3–R11 và R14–R17. R2, R12, R13 cần loại sự kiện khác; M1–M10 cần `mshta`.
- Bản r3 cũng không báo nhầm lần nào, nên log này không cho thấy khác biệt giữa hai bản.

## Đính chính báo cáo tìm nguồn

[Báo cáo tìm nguồn](../source-search-r17-20261224/README.md) viết trước khi tải có hai điều không đúng:

- **"Không tìm thấy log nào có `-sta {CLSID}`":** log của SalmaFayad có một lần gọi như vậy. Các đoạn trích GitHub trả về không cho thấy dòng này.
- **"Đo báo nhầm của cả 27 rule":** log ngày thường chỉ thử được 14 rule, như ghi ở trên.

## Giới hạn

- Bốn file tấn công chạy Atomic Red Team, chính nguồn mà R17 dựa vào.
- Log ngày thường chỉ từ một máy. README của bộ không nói log được thu thế nào.
- Người gán nhãn biết rule.
- Kết quả này không thay cho [vòng 5](../round5-20261224/README.md), vòng gần nhất đo cả bắt tấn công lẫn báo nhầm trên nhiều nguồn.

## Ứng viên cho bản sau

> **Cập nhật cùng ngày:** cách đầu trong bảng đã làm ở [bản r8](../../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r8). Phần dưới giữ nguyên như lúc viết.

**Chưa sửa rule nào.** Vòng 6 giờ là dữ liệu đã biết, nên bản sửa phải được chấm lại trên nguồn khác.

Báo `medium` khi `-localserver` đi với CLSID khác `22d8c27b-…`. Mọi lần gọi lành tính đã thấy đều dùng CLSID này, còn cả ba lần tấn công dùng CLSID khác. Có hai cách:

| Cách | Khi nào giữ `low` | Rủi ro |
|---|---|---|
| Chỉ xét CLSID | CLSID là `22d8c27b-…` | Kẻ tấn công đổi hướng đúng CLSID này trong registry thì vẫn chỉ có `low` |
| Xét CLSID và tiến trình cha | Như trên, và do `DllHost.exe`, `explorer.exe` hoặc Office gọi | Báo nhầm nếu còn tiến trình cha lành tính khác |

**Nên làm cách đầu.** Rule công khai của [SigmaHQ](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_rundll32_parent_explorer.yml) và [Elastic](https://github.com/elastic/protections-artifacts/blob/main/behavior/rules/windows/initial_access_suspicious_microsoft_office_child_process.toml) loại trừ CLSID này dưới ba loại tiến trình cha khác nhau, nên danh sách tiến trình cha dễ còn thiếu.

Cả hai cách đều báo nhầm nếu có phần mềm lành tính dùng `-localserver` với CLSID khác. Chưa có dữ liệu để đo.

## Quy trình thực tế

Không có gì đổi sau khi khóa: `freeze.txt` chỉ thêm `labels.json` so với [freeze-before-download.txt](freeze-before-download.txt). Cả năm file khớp dung lượng và mã băm Git. Chế độ luồng cho cùng cảnh báo với chế độ offline trên cả năm log.

Mốc giờ (UTC, 24/12/2026): khóa 09:48:25, tải xong 09:48:41, khóa nhãn 09:50:46, chấm xong 09:50:46.

## Chạy lại

Cần detector đúng [bản r7](../../evaluation/detector-27-rules-r7/README.md) và các file trong `selection.json` đặt ở `<ID>/`. Log và `scored.jsonl` chỉ giữ cục bộ; `score` không ghi đè `scored.jsonl` đã có.

```bash
python3 -I tools/round6.py extract raw/datasets/round6-20261224
```

```bash
python3 -I tools/round6.py groups raw/datasets/round6-20261224
```

```bash
python3 -I tools/round6.py score raw/datasets/round6-20261224
```
