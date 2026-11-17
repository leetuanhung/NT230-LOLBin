# Catalog #16 PowerShell retry — 14/11/2026

Capture_id cục bộ POC-R16-01-ps-retry, raw reported_run_id vẫn POC-R16-01. Tách khỏi capture CMD cũ theo thời gian/GUID/hash; không sửa raw để tự tạo RunId mới. Hai ID 1 Rundll32 đều có parent PowerShell, target có %%windir%% và single quotes, khác default source một dấu % mỗi phía. Người dùng không thấy Calculator, raw không có calc/app. Detector pending, không journal/evaluation hoặc TP/FN. Agent chỉ đọc/copy/review, không chạy PoC.

| Artifact | SHA-256 |
|---|---|
| raw/assets/d05-poc-detector-readiness-2026-11-14/poc-r16-01-powershell-retry-user-observation.md | `4774087bb6c99cdf91bf0fa83720dd4d9b80abc3c0c50a4ab37f86bfcab3b0dc` |
| raw/runs/POC-R16-01-ps-retry/POC-R16-01-run.json | `917e1b7479b34bd841f6dca82ce413d91f91bd12a50c63944bcd280573644094` |
| raw/runs/POC-R16-01-ps-retry/POC-R16-01-sysmon.jsonl | `46b7e500b8fb60f91b767db13632ef0f981ddb9a42913561bd8f6f23883b0407` |
| reports/runs/POC-R16-01-ps-retry/review.json | `a86af4721f244c25b33b3b66bc868bd23d1aaf61597bacf317362a0c6f08fd98` |

[[wiki/sources/rundll32-poc-r16-powershell-retry|Source note và giới hạn]] · [[wiki/index|Wiki Home]].
