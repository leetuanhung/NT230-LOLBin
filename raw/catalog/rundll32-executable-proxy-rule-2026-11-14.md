# Catalog R3 executable proxy — 14/11/2026

Người dùng duyệt triển khai nhóm #9/#16 trước, thuộc kế hoạch chuẩn bị rule cho 16 test Rundll32. Đối chiếu nguồn Atomic pinned commit a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6 tại [[raw/catalog/atomic-rundll32-16-tests-2026-11-14|catalog nguồn]]. Không tải hoặc thực thi DLL/PoC trong bước R3.

Các artifact dưới đây là local tests và development replay, không phải lượt VMware mới. detect-before.py giữ mốc parser trước R3; detect-after.py và r3-rule.yml lưu snapshot sau R3 để tái kiểm tra khi working tree thay đổi. validation.json dùng 17 journal lịch sử, chỉ ART-R09 đổi FN → TP; corpus benign không có đúng API pair nên chưa đo FPR R3. selector-validation.json chỉ kiểm tra regex/YAML, chưa chạy Sigma backend.

| Artifact | SHA-256 |
|---|---|
| raw/assets/d05-poc-detector-readiness-2026-11-14/executable-proxy-rule-approval.md | `66b0592e062a0721c515dcd73c8d56a8b60bdd86172574959034c9a4de9e9e6c` |
| reports/audits/rundll32-executable-proxy-2026-11-14/before.json | `a77d24b86d64038929c8e27f64d0110d7dd023dec26ee4f6337c98391b1db9fd` |
| reports/audits/rundll32-executable-proxy-2026-11-14/detect-after.py | `fc33379173f7816918de1bc5465f2cfdcb46ec89cc7053714f4b6b70b5dbb3e6` |
| reports/audits/rundll32-executable-proxy-2026-11-14/detect-before.py | `e9591badc22b7562243aab285c95d373e4fefb8d55758387bbc6180214400c8e` |
| reports/audits/rundll32-executable-proxy-2026-11-14/r3-rule.yml | `3ce942c7c168b34d11bb39b28ea92fe545a63ce2265bc143ae236a492fb39015` |
| reports/audits/rundll32-executable-proxy-2026-11-14/selector-validation.json | `ec1dfe05d7b32faab4cef2ee9908796b4ba38945f191f47e61c8ef5c4885e868` |
| reports/audits/rundll32-executable-proxy-2026-11-14/validation.json | `ae1237a6fd246813923be325b90910aaeafcfb819f6a68d133c0cf94a082017b` |

Đặc tả và giới hạn: [[wiki/methods/rundll32-executable-proxy-rule|Rule R3]] · [[wiki/methods/rundll32-atomic-16-test-matrix|Ma trận 16 test]] · [[wiki/index|Wiki Home]].
