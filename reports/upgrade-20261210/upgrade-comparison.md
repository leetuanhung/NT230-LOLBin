# Đánh giá sau tinh chỉnh — M1 loopback context và join EID1↔EID3

**Ngày tạo:** 2026-12-10 (UTC)
**Detector cũ:** `git HEAD` `ea1824fec57c38b87a6cbea6001baec32a5c64c7`
**Detector mới:** working tree
**Kết quả JSON đầy đủ:** [`upgrade-evaluation.json`](upgrade-evaluation.json)

> **Lưu ý quan trọng: đây là post-tuning evaluation, KHÔNG phải held-out.**
> Cả tập dev 76 ca lẫn bộ 11 ca đều đã được dùng để thiết kế và kiểm tra thay đổi này.
> Các số liệu dưới đây không còn giá trị như một phép đo held-out độc lập; muốn đánh giá
> held-out thực sự cần một bộ ca mới chưa từng được xem trong quá trình tinh chỉnh.

## 1. Thay đổi trong phạm vi

1. **M1 loopback có ngữ cảnh:** URL `http(s)` trỏ loopback/localhost/tên host nội bộ
   (single-label, `.local`, `.lan`, ...) không còn tự động alert. M1 chỉ xuất hiện khi có:
   - process con đáng ngờ cùng phiên (`cmd`, `powershell`, `pwsh`, `wscript`, `cscript`,
     `rundll32`, `regsvr32`, `certutil`, `bitsadmin`, `msbuild`), hoặc
   - kết nối EID3 của đúng process đó tới đích global (không private/loopback), hoặc
   - tín hiệu khác đã có trong rule M1.
   URL public vẫn alert chỉ với URL. URL chứa IP private literal (`10.x`, `192.168.x`, ...)
   vẫn alert — xem trade-off P03 ở mục 4.
2. **Join EID1↔EID3:** correlation (gồm R2 và corroboration EID3 của M1) chỉ ghép khi
   `Computer` và `ProcessGuid` trùng khớp tuyệt đối, đều khác rỗng; event EID3 còn phải
   `Initiated` và không đến trước thời điểm process khởi tạo.
3. **Streaming:** `detector/stream.py` truyền process con và kết nối đã lưu vào cùng bộ
   đánh giá; khi EID1/EID3 đến muộn, M1 của process cha được đánh giá lại và upsert/retract
   đúng `alert_id`.

Không sửa rule khác, không đổi nhãn hay dữ liệu, không chạy VM.

## 2. Kết quả trên tập dev 76 ca

76 ca = Rundll32 47 (20 abuse / 27 benign) + Mshta 29 (14 abuse / 15 benign).

| Trạng thái | Trước | Sau | Δ |
|---|---:|---:|---:|
| TP | 34 | 34 | 0 |
| FP | 3 | 0 | −3 |
| TN | 39 | 42 | +3 |
| FN | 0 | 0 | 0 |

| Chỉ số | Trước | Sau |
|---|---:|---:|
| Precision | 0.9189 | **1.0000** |
| Recall | 1.0000 | 1.0000 |
| F1 | 0.9577 | **1.0000** |
| FPR | 0.0714 | **0.0000** |

Theo binary:

| Binary | Trước (TP/FP/TN/FN) | Sau (TP/FP/TN/FN) | P trước → sau | FPR trước → sau |
|---|---|---|---|---|
| rundll32 | 20/0/27/0 | 20/0/27/0 | 1.0000 → 1.0000 | 0.0000 → 0.0000 |
| mshta | 14/3/12/0 | 14/0/15/0 | 0.8235 → 1.0000 | 0.2000 → 0.0000 |

**3 FP loopback đã hết**, đều chuyển thành TN, không mất TP:
`BEN-M-URL01-01`, `BEN-M-URL02-01`, `BEN-M-URL03-01` (trước alert M1, sau không alert).

## 3. Kết quả trên bộ 11 ca

11 ca = 4 abuse / 7 benign. Đây là bộ từng được gọi là held-out ở vòng trước; trong báo cáo
này **không còn là held-out** vì đã dùng để kiểm tra thay đổi.

| Trạng thái | Trước | Sau | Δ |
|---|---:|---:|---:|
| TP | 4 | 4 | 0 |
| FP | 3 | 0 | −3 |
| TN | 4 | 7 | +3 |
| FN | 0 | 0 | 0 |

| Chỉ số | Trước | Sau |
|---|---:|---:|
| Precision | 0.5714 | **1.0000** |
| Recall | 1.0000 | 1.0000 |
| F1 | 0.7273 | **1.0000** |
| FPR | 0.4286 | **0.0000** |

**3 FP loopback đã hết**, đều chuyển thành TN, không mất TP:
`HLD-20261210-B01`, `HLD-20261210-B02`, `HLD-20261210-B03`.

## 4. P03 và trade-off IP private literal

`HLD-20261210R-P03` **vẫn TP với M1** sau thay đổi (trước và sau đều `alerted=true`,
`rule_ids=["M1"]`).

Lý do: telemetry của P03 chỉ có một EID1 của mshta, không có process con EID1 và không có
EID3, nên nếu chặn cả URL IP private literal thì P03 sẽ mất tín hiệu duy nhất và thành FN.
Thiết kế được chọn:

- Chặn theo ngữ cảnh: loopback, localhost, tên host nội bộ/single-label.
- Giữ alert: URL IP private literal.

Hệ quả: một URL `http://10.x/...` đơn lẻ vẫn có thể là FP nếu không có hành vi bổ sung.
Phương án chặn cả IP private đã được cân nhắc nhưng không chọn vì biến P03 thành FN
(trên bộ 11 ca sẽ là TP3/FN1). Đây là trade-off có chủ đích, được ghi trong
`test_private_ip_url_remains_alert_for_p03_tradeoff`.

## 5. Test và tái lập

- `python3 -m unittest discover -s tests`: **61 test pass** (55 test cũ + 6 test mới).
- Test mới bao phủ: phân loại URL loopback/localhost/IPv6 loopback/tên host nội bộ/public;
  corroboration bằng process con đáng ngờ; corroboration bằng EID3 external đúng process;
  loại trừ sai host/GUID/rỗng/thời gian; join EID1↔EID3 chính xác cho R2; M1 xuất hiện
  trong streaming khi con hoặc kết nối đến muộn.
- Script sinh số liệu: `/tmp/upgrade_eval_20261210.py` (load detector cũ bằng
  `git show HEAD:detector/...`, chạy lại cả hai bộ, ghi kết quả vào thư mục này).

## 6. Tệp kết quả

| Tệp | Nội dung |
|---|---|
| `upgrade-evaluation.json` | Toàn bộ số liệu, metric, thay đổi từng ca, hash detector, trade-off |
| `dev-76-before-results.jsonl` | Kết quả detector cũ trên 76 ca dev |
| `dev-76-after-results.jsonl` | Kết quả detector mới trên 76 ca dev |
| `dev-76-journal.jsonl` | Journal dùng cho evaluation 76 ca |
| `heldout-11-before-results.jsonl` | Kết quả detector cũ trên 11 ca |
| `heldout-11-after-results.jsonl` | Kết quả detector mới trên 11 ca |
| `heldout-11-journal.jsonl` | Journal dùng cho evaluation 11 ca |
| `upgrade-comparison.md` | Báo cáo này |

## 7. Giới hạn

- Cả hai bộ đều là **post-tuning**, không phải held-out; metric 1.0 không nên được diễn
  giải như khả năng tổng quát hóa trên dữ liệu chưa từng thấy.
- Chưa chạy VM hay thu thập telemetry mới; toàn bộ đánh giá dùng capture sẵn có.
- Corroboration dựa trên EID3 `Initiated` và địa chỉ global; NAT/proxy nội bộ có thể làm
  thay đổi hành vi trong môi trường thật.
