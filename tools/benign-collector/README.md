# Benign Collector — thu Sysmon "organic benign" từ máy Windows cá nhân

Bộ công cụ này giúp bạn thu **event Sysmon benign thật** trên PC Windows 10/11 của mình trong
2–3 ngày **dùng máy như bình thường**, rồi ẩn danh và đóng gói thành corpus JSONL đúng schema
mà detector (`detector/detect.py`) đang đọc, gắn nhãn `label=benign`, `tier=organic`.

Nguyên tắc an toàn:

- Không chạy PoC/malware, không tạo payload. Chỉ bật telemetry ProcessCreate (Sysmon EID 1).
- Không tắt hay thay đổi bất kỳ cơ chế bảo mật sẵn có nào (Defender giữ nguyên; nếu máy đã có
  Sysmon thì script **giữ nguyên config hiện có**).
- Hostname/username không bao giờ được ghi ra log thô; mọi thứ cá nhân bị ẩn danh trước khi gửi.

## Yêu cầu

- Windows 10/11, PowerShell 5.1+ (mặc định sẵn), mở PowerShell **Run as Administrator**.
- Python 3.8+ cho bước ẩn danh/corpus (nên chạy ngay trên chính máy Windows này để script
  tự nhận biết username/hostname cần ẩn danh).
- Internet chỉ cần lúc cài Sysmon (nếu máy chưa có).
- Dung lượng: EID1 thường ~5–20 nghìn event/ngày → **tổng dưới ~150 MB** cho 3 ngày
  (kèm bản ẩn danh + corpus).
- Thời gian thu: 2–3 ngày.

## Các file trong bộ công cụ

| File | Vai trò |
| --- | --- |
| `setup.ps1` | Kiểm tra/cài Sysmon với config tối giản (chỉ EID1), verify service + có event mới |
| `sysmon-config-minimal.xml` | Config Sysmon tối giản (ProcessCreate) |
| `collect.ps1` | Xuất Sysmon ra JSONL thô, chia theo ngày, chạy lại được (append an toàn) |
| `anonymize.py` | Ẩn danh hostname/username/SID/đường dẫn/IP; `--dry-run` để xem trước |
| `to_corpus.py` | Đổi output ẩn danh về schema corpus của detector, gắn `label=benign`, `tier=organic` |
| `preview.py` | Bảng tóm tắt để bạn tự soát trước khi gửi |
| `tests/smoke_test.py` | Test nhẹ trên fixture tự sinh (không cần máy Windows) |

## 3 bước thực hiện

### Bước 1 — Cài Sysmon (một lần)

Copy cả thư mục `tools/benign-collector/` sang PC, mở PowerShell (Admin) trong thư mục đó:

```powershell
.\setup.ps1
```

- Nếu máy đã có Sysmon: script in ra version rồi **giữ nguyên config**, chỉ verify service đang chạy.
- Nếu chưa có: tải Sysmon từ Sysinternals và cài với `sysmon-config-minimal.xml`
  (chỉ bật EID 1 — ProcessCreate, đủ cho detector; các loại event khác không được log).
- Script tự tạo một tiến trình vô hại (`cmd /c exit`) và kiểm tra có event EID 1 mới được ghi.

### Bước 2 — Dùng máy bình thường 2–3 ngày, rồi thu

```powershell
.\collect.ps1 -Days 3                    # mặc định: 3 ngày gần nhất, chỉ EID1
.\collect.ps1 -Days 3 -IncludeNetwork    # (tùy chọn) thu thêm EID3 network connections
```

- Chạy lại nhiều lần **an toàn**: event đã ghi vào file ngày rồi sẽ bị bỏ qua (dedupe theo
  `record_id`), output chia file theo ngày `collected-raw/raw-YYYY-MM-DD.jsonl`.
- Metadata máy ghi ở `collected-raw/machine-meta.json` (OS build, Sysmon version, hash của
  Sysmon config — **không có hostname/username**).
- Chạy trong PowerShell (Admin) để đọc được log Sysmon.

### Bước 3 — Ẩn danh → kiểm tra → đóng gói corpus

```powershell
python anonymize.py --in .\collected-raw --out .\collected-anon --dry-run    # xem thống kê + 5 dòng mẫu
python anonymize.py --in .\collected-raw --out .\collected-anon              # chạy thật
python preview.py --in .\collected-anon                                      # bảng tóm tắt
python to_corpus.py --in .\collected-anon --out corpus_benign_organic.jsonl  # schema detector
```

Lần đầu chạy, `anonymize.py` tự tạo **`benign-salt.txt`** ở thư mục cha của thư mục input.
Đây là salt dùng hash username/SID — **giữ file này, tuyệt đối không gửi đi**. Dùng lại cùng
salt cho các lần chạy sau để hash nhất quán.

**Gửi lại (ZIP) gồm:**

- `collected-anon/` (output đã ẩn danh, có `anonymize-report.json` + `collector-meta.json`)
- `corpus_benign_organic.jsonl`

**Tuyệt đối KHÔNG gửi:** `benign-salt.txt`, `collected-raw/` (log thô), `setup-info.json`.

## Ẩn danh làm gì?

- Hostname → `ANONYMIZED`. collect.ps1 không ghi tên máy ra log thô ngay từ đầu; field
  `SourceHostname`/`DestinationHostname` nếu còn sót cũng được thay (hostname DNS đích → tag
  hash để vẫn phân biệt được các đích khác nhau mà không lộ tên).
- Username/SID → tag salted SHA-256 8 ký tự dạng `user-1a2b3c4d` / `sid-...` (người dùng giữ salt).
- `C:\Users\<bạn>\...` → `%USERPROFILE%\...`; thư mục user khác → `C:\Users\<user-hash>\...`.
- Tài khoản hệ thống (`NT AUTHORITY\SYSTEM`,…) giữ nguyên — không phải dữ liệu cá nhân.
- IP nguồn/đích → thay bằng nhãn lớp, kèm field mới `SourceIpClass` / `DestinationIpClass`:
  - `loopback` = 127.0.0.0/8 và ::1
  - `private` = 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  - `link-local` = 169.254.0.0/16 và fe80::/10
  - còn lại = `public` (`-` giữ nguyên, giá trị không parse được = `other`)
- **Port giữ nguyên.** Field không cần cho rule bị bỏ (ví dụ `LogonGuid`, `LogonId`) và được đếm trong report.
- Mặc định **giấu cả IP public** (chỉ còn nhãn lớp). Nếu muốn giữ IP public nguyên vẹn để
  rule R2 / M1-corroboration giữ độ trung thực đầy đủ, thêm `--keep-public-ip` — IP riêng,
  loopback, link-local vẫn luôn bị thay bằng nhãn lớp.
- `--dry-run` in thống kê và 5 dòng mẫu mà không ghi gì; `preview.py` in bảng tóm tắt đầy đủ.

## Troubleshooting

- PowerShell chặn script: `powershell -ExecutionPolicy Bypass -File .\setup.ps1`
- `collect.ps1` báo 0 event: kiểm tra `Get-Service Sysmon64`, chắc chắn PowerShell mở bằng
  Admin, đợi vài phút rồi chạy lại.
- Máy đã có Sysmon nhưng config log rất nhiều loại event: không sao — `collect.ps1` chỉ đọc
  EID 1 (và EID 3 nếu bật `-IncludeNetwork`), còn `anonymize.py` chỉ giữ EID 1/EID 3.
- Gỡ Sysmon sau khi xong (chỉ nếu bạn đã cài qua `setup.ps1`):
  `C:\Windows\Sysmon64.exe -u force`

## Đã test gì

`tests/smoke_test.py` chạy toàn pipeline trên fixture **10 event tự sinh** (không phải log thật):
collect-envelope → anonymize (assert: không còn username/hostname, IP class đúng,
port giữ nguyên) → to_corpus (schema + `label=benign`, `tier=organic`) → detector của repo
nhận và không sinh alert nào → preview. Chạy:

```bash
python3 tools/benign-collector/tests/smoke_test.py
```
