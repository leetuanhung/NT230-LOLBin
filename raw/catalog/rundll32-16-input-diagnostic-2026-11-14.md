# Catalog kiểm tra input #16 — 14/11/2026

Output read-only do người dùng chạy trong VM: PS 5.1.26100.9711; original target một percent mỗi phía vẫn bao single quotes. Explicit ExpandEnvironmentVariables giữ single quotes trong expanded target, Test-Path literal false; đường dẫn Calculator chuẩn tồn tại. Đây không phải bằng chứng native RouteTheCall xử lý target ra sao hoặc PoC thành công. Không có detector output mới.

| Artifact | SHA-256 |
|---|---|
| raw/assets/d05-poc-detector-readiness-2026-11-14/rundll32-16-input-diagnostic-20261114.json | `46fd9b939cac9c02e033e9f5abc49eded322ed499388787a0e0c8f7b707c4774` |

[[wiki/sources/rundll32-poc-r16-powershell-retry|Source note và kế hoạch đối chứng]] · [[wiki/index|Wiki Home]].
