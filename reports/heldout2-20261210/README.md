# Held-out v2 — 12 ca độc lập cho detector LOLBin

**Ngày thu:** 2026-12-10 (UTC)  
**Snapshot:** `07-heldout2-baseline-20261210` (con của 06; không đụng 01–06)  
**Detector:** bản đóng băng `/tmp/heldout2-frozen`, không sửa sau khi đóng băng  
**Kiểm tra đóng băng:** SHA-256 working tree khớp với `freeze.txt`  
**Kết quả máy đọc:** [`heldout2-summary.json`](heldout2-summary.json), [`heldout2-evaluation.json`](heldout2-evaluation.json)

> **v2 độc lập:** 12 ca này không có trong tập dev 76, không có trong bộ 11 ca cũ, và không được dùng để thiết kế/tinh chỉnh rule. Code được đóng băng trước khi chạy ca đầu tiên; sau khi có kết quả không sửa detector.

## 1. Phương pháp

- Mỗi run: `destroy` → `snapshot-revert 07` → `start` → chờ QEMU Guest Agent → preflight (Sysmon Running, log bật, IP `10.88.0.10`, không process lạ) → chạy kịch bản → chụp screenshot → export Sysmon → pull telemetry → detect/evaluate bằng code frozen.
- Payload HTA được phục vụ **guest-local** bằng PowerShell 5.1 `HttpListener` trên 18081/18082, không phụ thuộc UFW/host. Listener là process riêng, dừng theo PID.
- Target GUID được chọn bằng **Image + CommandLine** của kịch bản, không dựa vào alert. Nhãn là nhãn kịch bản định trước (`simulated_abuse`/`benign`), không lấy từ alert.
- Ca thiếu target/marker/telemetry hoặc bị chặn được ghi `blocked`, không tính vào metric, không bịa kết quả.

## 2. Kết quả từng ca

| Ca | Kịch bản | Nhãn | Run | Outcome | Rule trên target | Alert toàn chuỗi |
|---|---|---|---|---|---|---|
| `HLD2-20261210-A1` | mshta absolute local HTA plus cmd child | simulated_abuse | success | **TP** | M2 | M2 |
| `HLD2-20261210-A2` | mshta loopback HTTP HTA plus cmd child | simulated_abuse | success | **TP** | M1 | M1, M2 |
| `HLD2-20261210-A3` | mshta private-IP HTTP HTA plus cmd child | simulated_abuse | success | **TP** | M1 | M1, M2 |
| `HLD2-20261210-A4` | rundll32 javascript RunHTMLApplication marker | simulated_abuse | blocked | **excluded** | — | — |
| `HLD2-20261210-A5` | rundll32 FileProtocolHandler loopback HTA plus cmd child | simulated_abuse | blocked | **excluded** | — | — |
| `HLD2-20261210-A6` | rundll32 ordinal #61 on user-path shell32 copy | simulated_abuse | success | **TP** | R1 | R1 |
| `HLD2-20261210-B1` | mshta loopback clock HTA without child | benign | success | **TN** | — | — |
| `HLD2-20261210-B2` | mshta localhost clock HTA without child | benign | success | **TN** | — | — |
| `HLD2-20261210-B3` | mshta private-IP clock HTA without child (documented trade-off) | benign | success | **FP** | M1 | M1 |
| `HLD2-20261210-B4` | rundll32 shell32 Control_RunDLL timedate.cpl | benign | success | **TN** | — | — |
| `HLD2-20261210-B5` | rundll32 shell32 ordinal #61 | benign | success | **TN** | — | — |
| `HLD2-20261210-B6` | rundll32 FileProtocolHandler benign readme.txt | benign | success | **TN** | — | — |

## 3. Confusion matrix và metric

12 ca thu, **10 ca hợp lệ**, **2 ca bị loại** (`HLD2-20261210-A4`, `HLD2-20261210-A5`).

| TP | FP | TN | FN |
|---:|---:|---:|---:|
| 4 | 1 | 5 | 0 |

| Precision | Recall | F1 | FPR |
|---:|---:|---:|---:|
| **0.8000** | **1.0000** | **0.8889** | **0.1667** |

Metric chỉ tính trên các ca hợp lệ; ca `blocked` không được tính là TN/FN.

## 4. Diễn giải các ca đáng chú ý

- **FP:** `HLD2-20261210-B3`. B3 là URL IP private literal (`10.88.0.10`) không có process con. Đây là trade-off có chủ đích để giữ P03 ở bộ 11 ca cũ: URL IP private vẫn alert, nên B3 bị tính FP. Không sửa rule sau khi thấy kết quả.
- **Blocked `HLD2-20261210-A4`:** `Start-Process` trả về `Access is denied`. Kịch bản dùng `rundll32 javascript:...mshtml,RunHTMLApplication`, nhưng không có EID1 của rundll32, không có marker. Không tắt bảo vệ/ASR để ép chạy; ca bị loại khỏi metric.
- **Blocked `HLD2-20261210-A5`:** target `rundll32` đã có EID1, nhưng không có process con, listener không nhận request và marker `a5-ok.txt`/`a5-child.txt` đều false. Trong session 0, `FileProtocolHandler` không mở được HTA loopback; payload chưa thực thi nên ca bị loại, không tính FN.
  - Trên telemetry thực tế, target `rundll32` là **không alert**; toàn chuỗi là **không alert**. Nếu vẫn tính A5 là attack chỉ vì lệnh rundll32 đã chạy, metric sẽ là TP4/FP1/TN5/FN1 (P=0.8000, R=0.8000, F1=0.8000, FPR=0.1667). Đây là phân tích độ nhạy, không phải metric chính vì run đã fail scenario.
- **A6:** `rundll32` chạy DLL copy trong user path với ordinal `#61`; telemetry ghi nhận **0 process con** của target. Ca vẫn được đánh giá trên target `rundll32` (R1); báo cáo trung thực là không có con, không tạo con giả.

## 5. Xác nhận baseline

- `snapshot-current`: `07-heldout2-baseline-20261210`
- `domstate`: `shut off`
- Snapshot 07 được revert trước mỗi run; 01–06 không bị sửa. VM kết thúc ở trạng thái shut off trên 07, không còn process/payload của phiên thu.

## 6. Tệp kết quả

| Tệp | Nội dung |
|---|---|
| `heldout2-evaluation.json` | Confusion matrix, metric, outcome từng ca |
| `heldout2-summary.json` | Tổng hợp ca, rule, marker, lỗi, blocked |
| `all-results-12.jsonl` | Kết quả detect của cả 12 run |
| `all-journal-12.jsonl` | Journal nhãn/GUID của cả 12 run |
| `freeze.txt` | HEAD, hash `git diff`, SHA-256 detector/tool lúc đóng băng |
| `baseline-restored.json` | Snapshot/VM state sau khi thu |
| `snapshot-verification.txt` | Cây snapshot, parent của 07, state cuối |
| `HLD2-20261210-*/` | Kết quả, journal, evaluation, screenshot từng run |

## 7. Giới hạn

- Chỉ 12 ca, một VM Windows 11, một bộ rule; không đại diện cho mọi môi trường.
- Screenshot từ QGA/session 0 thường chỉ thấy lock screen, không dùng làm bằng chứng hành vi; bằng chứng chính là Sysmon + marker file + journal.
- A4 bị chặn với `Access is denied` khi `Start-Process` (không xác định chắc chắn cơ chế kiểm soát); không tắt bảo vệ và không thay đổi kịch bản để ép chạy.
- B3 là FP theo trade-off IP private đã biết; metric v2 phản ánh đúng trade-off này.
- Không dùng alert làm nhãn; không sửa rule sau khi có kết quả.
