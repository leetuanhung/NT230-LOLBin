# Vòng 5: chấm bản r3 trên năm nguồn công khai

Detector, quy trình và danh sách file được khóa trước khi tải; nhãn được khóa trước khi chấm. Chấm một lần, không sửa rule hay nhãn sau đó. [Quy trình](protocol.md) · [Nguồn](selection.json) · [Nhãn](labels.json) · [Hash](freeze.txt) · [Số liệu](evaluation.json)

## Kết quả

**Bản r3 không đạt cả hai mục tiêu.** Đơn vị chính là *mẫu lệnh*: các lệnh chỉ khác nhau ở tên file, URL hoặc số được tính là một.

| | Kết quả | Wilson 95% | Mục tiêu | |
|---|---:|---|---|---|
| Mẫu lệnh lạm dụng trong mã độc (MELD) được bắt | **10/18 (55,6%)** | 33,7–75,4% | ≥ 85% | **Không đạt** |
| Mẫu lệnh lành tính (nhóm Sysmon) bị báo nhầm | **5/20 (25%)** | 11,2–46,9% | ≤ 10% | **Không đạt** |

Số phụ:

| | `mshta` | `rundll32` | Tổng |
|---|---:|---:|---:|
| MELD: mẫu lệnh được bắt hết | 2/5 | 8/13 | 10/18 |
| MELD: báo cáo có ít nhất một cảnh báo đúng | 92/107 | 127/130 | 219/237 (92,4%) |
| MELD: tiến trình lạm dụng có cảnh báo | 92/116 | 234/335 | 326/451 (72,3%) |
| MELD: mẫu lệnh chưa gặp ở vòng trước | – | 2/5 | 2/5 |
| Sysmon: tiến trình lành bị báo | không có ca | 64/328 (19,5%) | 64/328 |
| Sysmon: máy có báo nhầm | không có ca | 9/24 | 9/24 |

- **Bản r2 cho kết quả giống hệt** trên cả 895 tiến trình. Hai thay đổi của r3 không tạo khác biệt nào ở vòng này.
- 219/237 cao hơn 10/18 vì hai kiểu tấn công chiếm phần lớn báo cáo: 74 báo cáo dùng file CPL, 70 báo cáo dùng HTA gọi PowerShell. Vì vậy quy trình không dùng số này để xét mục tiêu.
- LMD có một mẫu lệnh tấn công (`rundll32 C:\evil.dll`, 3 tiến trình), cả ba đều bị bắt.
- Chế độ luồng cho cùng cảnh báo với chế độ offline trên cả năm log Sysmon.

## Bỏ sót

Tám mẫu lệnh không được bắt hết:

| Mẫu lệnh | Tiến trình bắt được | Vì sao |
|---|---:|---|
| `shell32.dll,#44` với CPL hoặc thư viện đuôi lạ (2 mẫu) | 0/98 | Lần chạy lại 32-bit của `Control_RunDLL`. R6 không nhận số `#44`. Cả 98 báo cáo vẫn có cảnh báo R6 ở lệnh ngay trước đó |
| `mshta` mở HTA trong thư mục người dùng (2 mẫu) | 71/94 | HTA không tạo tiến trình con nào nên M2 không khớp. Theo tên file, 16/23 tiến trình bị sót là thư đòi tiền chuộc |
| `mshta` mở HTA trong ProgramData | 0/1 | Tiến trình con là `reg.exe`, không có trong danh sách của M2 |
| `apphelp.dll,ShimFlushCache` | 0/1 | Chưa có rule cho hàm xóa dấu vết này |
| `url.dll,OpenURL tg://…` | 0/1 | R5 chỉ xét đích là script, file chạy được hoặc `.url` |
| `pinv0.dll , InstallMyDll` | 0/1 | DLL lạ gọi bằng tên trần nhưng có tên hàm, nên R16 bỏ qua |

## Báo nhầm

| Mẫu lệnh | Tiến trình | Rule | Vì sao |
|---|---:|---|---|
| Symantec chạy DLL quét trong ProgramData | 44, 7 máy | R1 | R1 coi ProgramData là vị trí đáng ngờ |
| `aepdu.dll,AePduRunUpdate` | 9, 7 máy | R15 | Tác vụ của Windows, tiến trình cha là `services.exe`; DLL không có trong danh sách DLL hệ thống của detector |
| `srrstr.dll,ExecuteScheduledSPPCreation` | 9, 7 máy | R15 | Như trên |
| `GrooveUtil.DLL` của Office 2007 | 1 | R1 | Đường dẫn ngắn `C:\PROGRA~2\…` không được nhận là Program Files |
| `rundll32` không tham số của bộ cập nhật Edge | 1 | R14 | R14 báo mọi lần chạy không tham số |

62/64 báo nhầm đến từ BOTS v2, khoảng 0,26 cảnh báo mỗi máy mỗi ngày. Bỏ BOTS v2 thì còn 2/17 mẫu lệnh và 2/265 tiến trình.

## Năm câu hỏi của quy trình

1. **Recall trên mã độc thật:** 10/18 mẫu lệnh, là cận dưới (xem Giới hạn).
2. **Báo nhầm trên máy chạy bình thường:** 5/20 mẫu lệnh.
3. **Bản sửa R13 với bộ cài MSI: chưa đo được.** Không nguồn nào có bước cài MSI chạy qua `rundll32`.
4. **`DavSetCookie`:** có 36 tiến trình lành trên một máy, không tiến trình nào bị báo. Tất cả do `svchost` gọi hoặc không rõ tiến trình cha, đúng trường hợp r3 cố ý bỏ qua. Bảy tiến trình khác ghi `unclear`, cũng không bị báo.
5. **`mshta` lành tính: chưa đo được.** Bốn nguồn Sysmon không có tiến trình `mshta` nào.

## Dữ liệu

| Nguồn | Quy mô | Tiến trình được chấm |
|---|---|---|
| MELD | 25.721 báo cáo mã độc, 61.828 tiến trình | 116 `mshta`, 440 `rundll32`; đã bỏ 838 tiến trình do sandbox tự chạy |
| BOTS v2 (2017) | 8 máy, 5.729 giờ máy | 63 `rundll32` |
| BOTS v3 (2018) | 8 máy, 51 giờ máy | 15 `rundll32` |
| PAWS | 7 máy, 105 giờ máy | 25 `rundll32` |
| Currentis | 10 máy, 20 giờ máy | 1 `rundll32` |
| LMD | 8 máy, 258 giờ máy có tiến trình mới | 235 `rundll32` |

Tổng dung lượng tải là 534 MB. Năm file có hash công bố đều khớp. LMD không công bố hash; hash đo được là `89aeea48…`.

Nhãn: 454 `abuse`, 328 `benign`, 113 `unclear`. Nhóm `unclear` không tính vào Recall hay báo nhầm.

## Giới hạn

- **Recall là cận dưới.** MELD không có Event ID 3, 7, 11 và `OriginalFileName`, nên M7, M8, R2, R12 và R13 không thể khớp. Thư mục của file mẫu cũng bị bỏ, nên M10 không khớp khi tiến trình cha là chính file mẫu.
- **Báo nhầm cũng chưa đủ.** Không có Event ID 7 hay 11 nào thuộc `rundll32` trong nhóm Sysmon, nên R12 và R13 chưa được thử. Các rule `mshta` chưa được thử với ca lành nào.
- **Không so trực tiếp với 9/10 và 8/50 của vòng 3.** Đơn vị và nguồn dữ liệu khác nhau.
- 26 tiến trình tên `rundll32.exe` nằm ngoài thư mục Windows ghi `unclear`, vì báo cáo không cho biết đó là bản sao của Windows hay mã độc mang tên này. R10 và R14 báo cả 26. Tính chúng là lạm dụng thì 10/18 không đổi.
- Hai cách tính sát ranh giới: ghi `tg://` là `unclear` cho 10/17; gộp `#44` vào lệnh trước đó cho 10/16. Áp dụng cả hai cho 10/15, cận trên 84,8%, vẫn dưới mục tiêu.
- BOTS v2 ghi năm 2017, Currentis là dữ liệu mô phỏng, LMD thu trong lab.
- Người gán nhãn biết rule. Khoảng Wilson chỉ là gần đúng vì một mẫu lệnh gộp nhiều tiến trình.

## Thay đổi sau khi khóa

Chỉ `tools/round5.py` đổi, và mọi thay đổi xong **trước khi có cảnh báo nào được xem**. Hash ban đầu nằm ở [freeze-before-download.txt](freeze-before-download.txt). Detector, quy trình và danh sách file không đổi.

- **LMD không có `.evtx`** như tài liệu của tác giả và mục 2 của quy trình ghi, chỉ có CSV. Bộ đọc chuyển sang CSV.
- **CSV của LMD bị hỏng một phần:** dòng tấn công bị chép lặp, `SystemTime` không phải giờ thật, `EventID` sai ở 93 dòng liên quan trong mỗi bản. Bộ đọc giữ mỗi bản ghi một lần, xác định loại sự kiện từ các trường có trong dòng, và lấy giờ từ ProcessGuid. Cả 242 tiến trình đều khớp giờ sau khi sửa.
- **Gộp mẫu lệnh:** thêm tên file tương đối ngẫu nhiên, đuôi file lạ, số dài, tên gói ứng dụng và mã ngẫu nhiên của `GeneralTel`. Không gộp thì một cách dùng bị đếm nhiều lần.

Mốc giờ (UTC, 24/12/2026): khóa 07:33:06, tải 07:33:19–07:34:55, khóa nhãn 07:48:56, chấm xong 07:49:05.

## Ứng viên cho bản sau

> **Cập nhật cùng ngày:** ba việc đầu trong bảng đã làm ở [bản r4](../../docs/16-cap-nhat-va-ket-qua-danh-gia.md#bản-r4). Riêng `PROGRA~2` có xét thêm tiến trình cha, vì coi hẳn là Program Files sẽ làm mất một ca adware. Phần dưới giữ nguyên như lúc viết.

**Chưa sửa rule nào.** Vòng 5 giờ là dữ liệu đã biết, nên bản sửa phải được chấm lại trên nguồn khác.

| Việc | Ca liên quan | Rủi ro |
|---|---|---|
| R6 nhận `shell32.dll,#44` | 98 bỏ sót | Thấp; số thứ tự phụ thuộc bản Windows |
| Nhận đường dẫn ngắn `PROGRA~1`, `PROGRA~2` là Program Files | 1 báo nhầm | Thấp |
| R15 bỏ qua hoặc hạ mức `aepdu.dll` và `srrstr.dll` | 18 báo nhầm | Thấp |
| R14 hạ mức khi tiến trình cha là bộ cập nhật Edge | 1 báo nhầm | Kẻ tấn công có thể giả tên thư mục |
| R1 hạ mức DLL trong ProgramData khi tiến trình cha ở Program Files | 44 báo nhầm | Có thể mất ca tấn công; phải thử trên dữ liệu đã biết |
| M2 thêm `reg.exe` | 1 bỏ sót | Có thể báo nhầm HTA nội bộ |
| Báo mọi HTA ở thư mục người dùng | 23 bỏ sót | Cao; chưa có `mshta` lành tính để đo |

## Chạy lại

Cần detector đúng [bản r3](../../evaluation/detector-26-rules-r3/README.md), các file trong `selection.json` đặt ở `R5-<ID>/`, và thư viện `libarchive`. File RAR của LMD phải giải nén lớp ngoài vào `R5-LMD/inner/`. Log và `scored.jsonl` chỉ giữ cục bộ vì giấy phép; `score` không ghi đè `scored.jsonl` đã có.

```bash
python3 -I tools/round5.py extract raw/datasets/round5-20261224
```

```bash
python3 -I tools/round5.py groups raw/datasets/round5-20261224
```

```bash
python3 -I tools/round5.py score raw/datasets/round5-20261224
```
