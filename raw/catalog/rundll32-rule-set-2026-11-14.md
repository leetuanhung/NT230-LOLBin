# Catalog hoàn tất rule 16 test Rundll32 — 14/11/2026

Phạm vi: người dùng yêu cầu hoàn tất các giai đoạn rule trước thực nghiệm. R4–R7 bổ sung INF, URL/file, Control Panel, screen saver; R1/R3 bao phủ các root fixture còn lại. Chỉ Python/unit tests/replay trên host, không thực thi PoC hoặc thao tác VM. Nguồn Atomic pinned/GUID/defaults giữ tại [[raw/catalog/atomic-rundll32-16-tests-2026-11-14|catalog nguồn]], không sửa source raw.

36 tests đạt, tám module compile được, 17 command fixtures của 16 test khớp rule dự kiến. Replay 17 journal không đổi so với mốc R3; corpus 27 file không có handler pairs mới nên chưa đo FPR dù không alert mới. Tám YAML parse được; 1.313 selector cases R4–R7 dùng cùng parsed features, không phải Sigma backend hoặc native parser validation. Lưu source, tool và fixture snapshots dưới audit để tái lập; tool đối chiếu snapshot R3 theo hash cố định.

| Artifact | SHA-256 |
|---|---|
| raw/assets/d05-poc-detector-readiness-2026-11-14/rundll32-rule-set-completion-request.md | `915fe3d21e6585e4321b4b65e4c78fb8caca121d55bb341aad3177e18bb0ee25` |
| reports/audits/rundll32-rule-set-2026-11-14/checks.json | `b6d474812b491b4c7d78bf5cc249710e1551b5a23cd3d387b2045a4c51428d9d` |
| reports/audits/rundll32-rule-set-2026-11-14/detect.py | `2294baed5a860384ae278d292706af316caa10e9758efeee3db421a4660cf93a` |
| reports/audits/rundll32-rule-set-2026-11-14/m1-mshta-source.yml | `25132cb26a3e6bcf74784156e90a53579ed1c1bae7e0545e40842dc9dc02b424` |
| reports/audits/rundll32-rule-set-2026-11-14/m2-mshta-child.yml | `cf522469b38ae9731fba36e60e1f48ed256ed4df710492746fdbf93ec768efa6` |
| reports/audits/rundll32-rule-set-2026-11-14/r1-rundll32-invocation.yml | `659a44c333d81962a1004ba703bd2a7583a0995cd431168e44e109dfd660c605` |
| reports/audits/rundll32-rule-set-2026-11-14/r3-rundll32-executable-proxy.yml | `3ce942c7c168b34d11bb39b28ea92fe545a63ce2265bc143ae236a492fb39015` |
| reports/audits/rundll32-rule-set-2026-11-14/r4-rundll32-inf-proxy.yml | `9a67528c8d3ef805618182b14e13fe939fb9e3e478ad3f9c2d1076d486256220` |
| reports/audits/rundll32-rule-set-2026-11-14/r5-rundll32-file-proxy.yml | `dfdcb58990ffc1b77382a5ea9a2d140d5814cbacfad191d88224611abf3ee52c` |
| reports/audits/rundll32-rule-set-2026-11-14/r6-rundll32-control-panel.yml | `2510f1d193d326c727ad9aebda97b9cf188a4fa22eddc79f6908d2769b9131d9` |
| reports/audits/rundll32-rule-set-2026-11-14/r7-rundll32-screensaver.yml | `1e31001fffe34b22b18daee629261675b311874c91605521a17de72e9f931ed4` |
| reports/audits/rundll32-rule-set-2026-11-14/rundll32-atomic-16-commands.json | `c62fd25c555a973aedfbc27e38ec650ac8220dffd881c7b042265902fe6e9b34` |
| reports/audits/rundll32-rule-set-2026-11-14/selector-validation.json | `a9e5eb8946b8985649c165e1e93340c9e0ef19a1fa8bf00eaa5641a65baab174` |
| reports/audits/rundll32-rule-set-2026-11-14/validate_rundll32_rules.py | `8361b1da0ac5004623de12b7be87d8f53fe35450abc928086d3cb68000d73931` |
| reports/audits/rundll32-rule-set-2026-11-14/validation.json | `62e0bba37c99636fdf8cd7b57300e8276877d504c9a545d8fdc91324ac6978db` |

[[wiki/methods/rundll32-rule-set-readiness|Đặc tả/trạng thái]] · [[wiki/methods/rundll32-atomic-16-test-matrix|Ma trận]] · [[wiki/index|Wiki Home]].
