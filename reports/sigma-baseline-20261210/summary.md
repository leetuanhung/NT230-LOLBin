# Baseline SigmaHQ vs detector đồ án — tóm tắt kết quả

**Ngày:** 2026-12-10 · **SigmaHQ pin:** `97a340da810a1dc0a0f937caf462c912a9923528` (2026-12-10) · **Phương pháp:** [method.md](method.md)
**Dữ liệu chi tiết:** [evaluation.json](evaluation.json) · per-case: [per-case.csv](per-case.csv), per-case.jsonl (chỉ giữ cục bộ) · rule gốc: [rules/](rules/)
**Corpus chấm:** dev 76 ca (34 abuse/42 benign) · held-out v1: 11 ca hợp lệ · held-out v2: 10 ca hợp lệ — nhãn và ca excluded lấy nguyên tắc của đồ án (V01, A4, A5 không tính TN/FN).

## 1. Bảng so sánh chính (union 11 rule Sigma — "bất kỳ rule nào bắn = alert")

| Bộ ca | Hệ | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| dev 76 | **Sigma union** | 33 | 16 | 26 | 1 | 0.6735 | 0.9706 | 0.7952 | **0.3810** |
| dev 76 | Đồ án (hiện tại)¹ | 34 | 0 | 42 | 0 | 1.0000 | 1.0000 | 1.0000 | **0.0000** |
| held-out v1 (11) | **Sigma union** | 4 | 6 | 1 | 0 | 0.4000 | 1.0000 | 0.5714 | **0.8571** |
| held-out v1 (11) | Đồ án (hiện tại)¹ | 4 | 0 | 7 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| held-out v2 (10) | **Sigma union** | 4 | 6 | 0 | 0 | 0.4000 | 1.0000 | 0.5714 | **1.0000** |
| held-out v2 (10) | Đồ án² | 4 | 1 | 5 | 0 | 0.8000 | 1.0000 | 0.8889 | 0.1667 |
| gộp (97) | **Sigma union** | 41 | 28 | 27 | 1 | 0.5942 | 0.9762 | 0.7387 | 0.5091 |
| gộp (97) | Đồ án | 42 | 1 | 54 | 0 | 0.9767 | 1.0000 | 0.9883 | 0.0182 |

¹ Số liệu đồ án lấy từ `reports/upgrade-20261210/upgrade-evaluation.json` — **đây là post-tuning evaluation trên dev-76 và bộ 11 ca** (cả hai đã dùng để tinh chỉnh rule), không phải held-out độc lập; v2 mới là held-out thật.
² Số liệu v2 lấy từ `reports/heldout2-20261210/heldout2-evaluation.json`.

Per-binary trên dev (mirror cách đồ án công bố; grouping theo `binary` của manifest):

| Binary | Hệ | TP | FP | TN | FN | Precision | FPR |
|---|---|---:|---:|---:|---:|---:|---:|
| rundll32 (47) | Sigma union | 20 | 13 | 14 | 0 | 0.6061 | 0.4815 |
| rundll32 (47) | Đồ án | 20 | 0 | 27 | 0 | 1.0000 | 0.0000 |
| mshta (29) | Sigma union | 13 | 3 | 12 | 1 | 0.8125 | 0.2000 |
| mshta (29) | Đồ án | 14 | 0 | 15 | 0 | 1.0000 | 0.0000 |

Biến thể whole-window (chấm trên mọi event trong file, không anchor target): **kết quả trùng khít target-scoped trên cả 97 ca** — noise trong cửa sổ capture không trúng rule nào.

## 2. Rule nào đóng góp TP / FP (Sigma)

TP theo rule trên dev (chồng lấn, union = 33): `uncommon_dll_extension` 10 · `susp_activity` 9 · `mshta_susp_child` 7 · `mshta_inline_vbscript` 6 · `mshtml_runhtmlapplication` 4 · `by_ordinal` 3 · `mshta_http` 2 · `installscreensaver` 1 · `mshta_javascript` 1.

FP theo rule (ca):

| Rule | dev | v1 | v2 | Bản chất FP |
|---|---:|---:|---:|---|
| `rundll32_by_ordinal` | 12 | 1 | 1 | benign gọi DLL bằng ordinal thật (`shell32.dll,#61`, socbed/nextron, ca B5/B6) — rule không phân biệt module/ngữ cảnh |
| `net_connection_win_rundll32` | 5 | 0 | 0 | rundll32 benign outbound thật trong capture socbed (rule chỉ neo Image + IP public) |
| `mshta_http` | 3 | 3 | 3 | mshta benign URL loopback (BEN-M-URL01-03, B01/B02, B1/B2) — rule không có ngữ cảnh loopback |
| `rundll32_susp_activity` | 0 | 2 | 2 | `Control_RunDLL timedate.cpl`, `FileProtocolHandler readme.txt` benign (B05/B07, B4/B6) — rule không lọc theo đuôi target |
| `uncommon_dll_extension`, `installscreensaver`, `mshta_javascript`, `mshta_inline_vbscript`, `mshta_susp_child`, `mshtml_runhtmlapplication`, `obfuscated_ordinal` | 0 | 0 | 0 | không tạo FP trên corpus |

Per-rule trên dev (TP/FP/TN/FN): `mshta_http` 2/3/39/32 · `mshta_javascript` 1/0/42/33 · `mshta_inline_vbscript` 6/0/42/28 · `mshta_susp_child` 7/0/42/27 · `net_connections` 0/5/37/34 · `obfuscated_ordinal` 0/0/42/34 · `by_ordinal` 3/12/30/31 · `mshtml_runhtmlapplication` 4/0/42/30 · `susp_activity` 9/0/42/25 · `installscreensaver` 1/0/42/33 · `uncommon_dll_extension` 10/0/42/24. Recall từng rule thấp là bình thường (mỗi rule chỉ phủ một nhánh kỹ thuật); metric vận hành là union.

## 3. Khác biệt per-case

- **Sigma bắt mà đồ án bỏ sót: không có ca nào.** Detector đồ án đạt recall 1.0 trên cả ba bộ; Sigma đạt recall 1.0 trên v1/v2 và 0.97 trên dev.
- **Đồ án bắt mà Sigma bỏ sót: 1 ca** — `POC-M09-01` (mshta mở HTA qua UNC `\\host\C$\...\Test.hta`; đồ án bắt bằng M1). Không có rule SigmaHQ chuẩn cho mshta + UNC path.
- **FP đồng thuận cả hai hệ: 1 ca** — `HLD2-20261210-B3` (mshta URL IP private literal không con; trade-off đã ghi nhận của đồ án). 27 FP còn lại của Sigma là FP chỉ có ở Sigma.
- Excluded (không tính metric, vẫn chạy Sigma để đối chiếu): `HLD-20261210-V01` và `HLD2-20261210-A4` Sigma không bắn; `HLD2-20261210-A5` Sigma **bắn** (`susp_activity` — EID1 rundll32 `FileProtocolHandler` có trong telemetry dù payload không thực thi được trong session 0). Nếu tính A5 thì Sigma được +1 TP, nhưng theo đúng quy trình của đồ án ca này bị loại vì run fail scenario.

## 4. Nhận xét

1. **Recall gần ngang, precision chênh lớn.** Sigma union chỉ miss 1/42 ca abuse (gộp), nhưng FP 28/55 benign (FPR 0.51) so với 1/55 (FPR 0.02) của đồ án. Nguyên nhân nằm ở thiết kế: các rule SigmaHQ canonical là rule "mở" một-event — `mshta_http` bắn với mọi URL kể cả loopback, `by_ordinal` bắn mọi `,#`, `susp_activity` bắn mọi `Control_RunDLL`/`FileProtocolHandler` không kể đích, `net_connections` bắn mọi rundll32 outbound — trong khi detector đồ án thêm ngữ cảnh (loopback context cho M1, class đích cho R5/R6/R7, user-writable/inline cho R1, join GUID cho R2).
2. **FP lớn nhất của Sigma đến từ benign "thật"**: 13/16 FP dev là capture benign socbed/nextron gọi DLL bằng ordinal (12 ca) hoặc rundll32 outbound hợp lệ (5 ca, chồng lấn). Đây chính là giá trị của các context rule của đồ án — và đồng thời nhắc rằng FPR 0 của đồ án cần đọc trong bối cảnh corpus benign được kiểm soát chặt.
3. **`obfuscated_ordinal_call` không bắn ca nào** trên corpus: các ordinal dùng trong kịch bản (`#61`) không trúng các prefix obfuscation (`#+`, `#-`, `#0`, `#655`, `#656`) — corpus không có ordinal obfuscated thật.
4. **Hạn chế attribution EID3 ảnh hưởng cả hai hệ**: 4 EID3 dev có GUID toàn 0 + `Image` không xác định, khiến rule network của Sigma (0 TP, chỉ FP benign) và join R2 của đồ án đều không dùng được các event này. Detection dựa EID3 phụ thuộc cấu hình Sysmon, không chỉ rule.
5. Kết quả khớp kỳ vọng: baseline nguyên trạng của SigmaHQ mạnh về phủ kỹ thuật nhưng noisy trên benign; phần "context/join" tự viết của đồ án chính là phần cắt FP. Chi tiết port, thiên lệch chọn rule và các diễn giải khác YAML xem [method.md](method.md).

## 5. Tái lập

```bash
cd ~/Documents/NT230-LOLBin
python3 baseline-sigma/selftest.py        # 43/43 PASS — kiểm chứng engine
python3 baseline-sigma/run_baseline.py    # ghi lại reports/sigma-baseline-20261210/
```

Chỉ đọc dữ liệu có sẵn; không sửa detector/rule/corpus; không chạy VM.

Các file trong `rules/` là rule gốc của [SigmaHQ](https://github.com/SigmaHQ/sigma), giữ nguyên tên tác giả, theo Detection Rule License 1.1. Commit nguồn và hash nằm trong [PROVENANCE.json](../../baseline-sigma/PROVENANCE.json).
