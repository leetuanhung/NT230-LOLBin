# Phương pháp dựng baseline SigmaHQ — so sánh với detector đồ án

**Ngày:** 2026-12-10 · **Bộ rule:** SigmaHQ @ commit `97a340da810a1dc0a0f937caf462c912a9923528` (master, 2026-12-10T14:54:32Z)
**Code:** `baseline-sigma/sigma_port.py` (engine), `baseline-sigma/run_baseline.py` (chấm điểm), `baseline-sigma/selftest.py` (43 assertion kiểm chứng engine)
**Kết quả:** `reports/sigma-baseline-20261210/evaluation.json`, `per-case.csv`, `per-case.jsonl`, `rules/` (11 YAML gốc)

## 1. Khảo sát schema JSONL và đường dẫn corpus (cách tìm)

Repo: `~/Documents/NT230-LOLBin`. Đọc `AGENTS.md`, `detector/README.md`, danh sách thư mục `reports/`, `evaluation/`, `raw/`, rồi lần theo nguồn số liệu đã công bố của đồ án:

1. **Dev 76 ca**: `evaluation/baseline-76-v1/manifest.json` liệt kê đủ 76 ca (34 `simulated_abuse` / 42 `benign`; 47 rundll32 / 29 mshta) với `path` trỏ tới `raw/runs/<case>/<case>-sysmon.jsonl` (76/76 tồn tại), `label`, `binary`, `target_event_indices`. Kiểm tra sha256 từng file không bắt buộc cho baseline này (manifest đã ghi `sha256_lf`).
2. **Held-out v1**: `reports/heldout-20261210/` (12 ca) + `reports/heldout-20261210-rerun/` (P03 rerun hợp lệ, V01 rerun vẫn blocked → archive). Bộ 11 ca hợp lệ = 12 − V01 − P03 gốc + P03R, đúng như `heldout-evaluation-11.json` (rerun dir). Telemetry: `raw/heldout-20261210/<case>/<case>-sysmon.jsonl` và `raw/heldout-20261210-rerun/HLD-20261210R-P03/…`. GUID target nằm trong `*-journal.jsonl` (`process_guids`).
3. **Held-out v2**: `reports/heldout2-20261210/heldout2-evaluation.json` (12 ca; A4, A5 `run_not_successful` → excluded) + `raw/heldout2-20261210/<case>/<case>-sysmon.jsonl`, journal cùng cấu trúc.

**Schema thực tế** (khảo sát trên từng dòng JSONL): mỗi dòng là một event Sysmon đã export dạng JSON phẳng, giữ nguyên **tên field gốc của Sysmon**:

- **EID 1** (`EventID: 1`): `UtcTime`, `Computer`, `ProcessGuid`, `ProcessId`, `Image`, `CommandLine`, `OriginalFileName`, `FileVersion`, `Description`, `Product`, `Company`, `CurrentDirectory`, `User`, `LogonGuid`, `LogonId`, `TerminalSessionId`, `IntegrityLevel`, `Hashes`, `ParentProcessGuid`, `ParentProcessId`, `ParentImage`, `ParentCommandLine`, `ParentUser`, `RuleName`. Kiểm tra toàn corpus: **0/1528 EID1 thiếu `OriginalFileName`** (dev), held-out tương tự.
- **EID 3** (`EventID: 3`): `ProcessGuid`, `ProcessId`, `Image`, `User`, `Protocol`, `Initiated`, `SourceIp/SourceHostname/SourcePort…`, `DestinationIp`, `DestinationHostname`, `DestinationPort`, `DestinationPortName`, … **Không có** `CommandLine`/`ParentImage` trong EID3 (export Sysmon thô).
- Giá trị đều là chuỗi ("443", "true"); GUID dạng `{...}`. 4/400 EID3 của dev có `ProcessGuid` toàn 0 và `Image: "<unknown process>"` — mất attribution, không rule nào (cả Sigma lẫn join của đồ án) dùng được.

## 2. Chọn rule SigmaHQ và pin commit

Commit pin: `97a340da810a1dc0a0f937caf462c912a9923528` (lấy qua GitHub API `commits/master` lúc 2026-12-10; không dùng `master` trôi nổi). Liệt kê file qua `git/trees` API cho 3 thư mục (`rules/windows/process_creation`, `rules/windows/network_connection`, `rules-threat-hunting/windows/process_creation`), lọc tên chứa `mshta|rundll32`, rồi tải YAML gốc qua `raw.githubusercontent.com` tại đúng commit đó. YAML được lưu **nguyên văn 100%** vào `baseline-sigma/rules/` (sha256 ghi trong `baseline-sigma/PROVENANCE.json`), kèm URL nguồn từng file.

Bộ 11 rule = yêu cầu tối thiểu của đề bài + rule chuẩn cùng họ:

| # | File | Vai trò so với đồ án |
|---|---|---|
| 1 | `proc_creation_win_mshta_http` | tương đương một phần M1 (mshta + URL) |
| 2 | `proc_creation_win_mshta_javascript` | M1 inline `javascript:` |
| 3 | `proc_creation_win_mshta_inline_vbscript` | M1 inline `vbscript:` (thêm vòng 2) |
| 4 | `proc_creation_win_mshta_susp_child_processes` | tương đương M2 (con `cmd/powershell/…` từ mshta) |
| 5 | `net_connection_win_rundll32_net_connections` (EID3) | tương đương R2 (rundll32 + network) |
| 6 | `proc_creation_win_rundll32_obfuscated_ordinal_call` | ordinal obfuscated (`#+`, `#0`, `#655…`) |
| 7 | `proc_creation_win_rundll32_by_ordinal` (threat-hunting) | tương đương R1 nhánh ordinal — chính là rule đồ án cite |
| 8 | `proc_creation_win_rundll32_mshtml_runhtmlapplication` | R1 nhánh inline `RunHTMLApplication` |
| 9 | `proc_creation_win_rundll32_susp_activity` | gom proxy-export: `url.dll` OpenURL/**FileProtocolHandler** (≈R5), `zipfldr` RouteTheCall (≈R3), `setupapi`/`advpack` INF (≈R4), `shell32` Control_RunDLL/ShellExec_RunDLL (≈R6), `pcwutl` LaunchApplication (≈R3) |
| 10 | `proc_creation_win_rundll32_installscreensaver` | tương đương R7 (thêm vòng 2) |
| 11 | `proc_creation_win_rundll32_uncommon_dll_extension` | R1 nhánh module đuôi lạ (`.init`, `.png` — proxy cho "user-writable module", thêm vòng 2) |

Quy trình chọn có **hai vòng, ghi rõ để tránh chọn lọc thiên lệch ngầm**:

- Vòng 1: đúng danh mục tối thiểu trong đề bài + 2 rule chuẩn cùng họ inline-script (`mshta_javascript`, `mshtml_runhtmlapplication`) vì corpus dùng chính các pattern đó.
- Vòng 2: sau khi chấm vòng 1, đối chiếu từng FN với kịch bản **đã ghi trong corpus** (không xem metric để tối ưu): `POC-M02-01` vbscript, `POC-R13-01` InstallScreenSaver, nhóm R1 `.init`/`.png` → thêm 3 rule SigmaHQ chính thức cho đúng kỹ thuật đó. Không rule nào được thêm/bớt dựa trên hiệu chỉnh metric; các kỹ thuật **không có rule chuẩn** (mshta `about:` HTML percent-encoded = M3; mshta UNC path; user-DLL **named export** đường dẫn user) được để nguyên làm thiếu hụt phủ của Sigma.

## 3. Port điều kiện YAML → Python

`sigma_port.py` là mini-engine đọc đúng YAML gốc (PyYAML), không viết lại điều kiện bằng tay:

- **logsource** → lọc event theo EventID: `process_creation` = EID1, `network_connection` = EID3. Field map 1:1 với tên Sysmon (mục 1); không cần dịch ECS.
- **Modifiers đã cài:** `contains` (substring, casefold), `contains|all`, `endswith`, `startswith` (neo đầu/cuối, literal), `re` (fullmatch + IGNORECASE — không rule nào dùng nhưng vẫn cài), `cidr` (module `ipaddress`, gồm cả IPv6 loopback/link-local/private theo YAML). Giá trị đơn có `*`/`?` → regex wildcard (Sigma spec); không rule nào trong bộ này dùng wildcard trong `contains`.
- **So khớp không phân biệt hoa thường** toàn bộ (mặc định của Sigma), trừ `cidr`/số.
- **Cấu trúc selection:** dict = AND giữa các key; giá trị list = OR; `|all` = AND; **list of dict bên trong selection = OR các nhóm** (dùng trong `selection_img` của `mshta_http`, `selection_child` của `mshta_susp_child_processes`).
- **Condition parser** cho đúng ngữ pháp dùng trong bộ rule này: tên selection, `all of X`, `any of X`, `1 of X`, wildcard tên (`selection_*`, `filter_main_*`, `filter_optional_*`), `and/or/not`, ngoặc (`selection and not 1 of filter_main_*`, `all of selection_* and not 1 of filter_optional_*`, `all of selection_* or (selection_img and not filter_img)`).
- **Value `null`** (như `filter_main_null: CommandLine: null`): chỉ khớp khi field thiếu. Event thiếu field mà selection cần → selection đó sai; với **filter** thì filter không áp (đúng hướng "an toàn hơn cho alert").
- **Số trong YAML vs chuỗi trong Sysmon** (`DestinationPort: 443` vs `"443"`): so sánh qua `str()` casefold — tương đương cho corpus này.

**Kiểm chứng engine:** `selftest.py` — 43 assertion dựng từ chính ví dụ trong YAML/filter của 11 rule (bắn/không bắn, filter screensaver, filter parent `control.exe`, filter EdgeHTML `#141`, filter streamci, cidr IPv6, `Initiated: false`, case-insensitive, `OriginalFileName` nhánh OR, `1 of filter_*`…). **43/43 PASS.**

### Chỗ phải diễn giải khác YAML gốc (deviations)

1. **EID3 của corpus thiếu `CommandLine`/`ParentImage`** → 2 filter của `net_connection_win_rundll32` (`PcaPatchSdbTask`, `svchost + 443`) **không bao giờ áp dụng được**. Trên backend thật có enrichment, 2 filter này có thể giảm FP; tức là số FP của Sigma ở đây có thể **thấp hơn** triển khai thật ở khía cạnh này (bất lợi cho Sigma, không phải lợi).
2. **4 EID3 dev có GUID toàn 0 + `Image: "<unknown process>"`** (Sysmon không attribution được) → không rule nào khớp; cả join EID1↔EID3 của đồ án cũng không dùng được. Hai bên bị ràng buộc như nhau.
3. **`mshta_susp_child_processes` bắn trên event con** (`ParentImage|endswith '\mshta.exe'`), còn M2 của đồ án gắn alert lên event mshta (parent) khi thấy con. Ở mức case (có/không alert) tương đương; đánh giá Sigma cho phép cả EID1 con trực tiếp của target vào phạm vi.
4. **Không chạy backend Sigma thật** (không pySigma/EQL/pipeline): dedup alert, aggregation, transforms, correlation YAML và regression test (`regression_tests_path`) của SigmaHQ không được dùng.
5. `Initiated: 'true'` so khớp chuỗi "true" của Sysmon — khớp YAML nguyên văn, không chuyển bool.

## 4. Phạm vi chấm (scoring scope)

`detector/evaluate.py` của đồ án chỉ tính alert trên **target process_guids** trong journal. Baseline dùng đúng semantics đó (primary, "target-scoped"):

- EID1 của chính target (ProcessGuid ∈ journal `process_guids`; dev: GUID suy từ `target_event_indices` trong manifest);
- EID1 của **con trực tiếp** của target (cần cho rule Sigma "mshta child");
- EID3 của target (ProcessGuid ∈ target).

Chạy thêm biến thể **whole-window** (mọi event trong file như triển khai thật không anchor): **kết quả giống hệt target-scoped trên mọi ca** — cửa sổ capture gọn nên noise không trúng rule nào. `evaluation.json` giữ cả hai.

Nhãn/loại trừ dùng nguyên tắc của đồ án: nhãn lấy từ journal/manifest (không lấy từ alert); ca `blocked`/`run_not_successful` (V01, A4, A5; P03 gốc bị thay bằng P03R) **không tính TN/FN**, chỉ xuất trong per-case kèm trạng thái `excluded`. Sigma vẫn chạy trên ca excluded để đối chiếu nhưng không vào metric.

Đơn vị metric: một ca là TP nếu nhãn `simulated_abuse` và ≥1 rule bắn trên ca đó (per-rule: rule cụ thể bắn); FP = benign mà bắn; TN/FN tương ứng. Precision/Recall/F1/FPR tính chuẩn; **FPR = FP/(FP+TN)**. So sánh per-case với đồ án lấy trực tiếp từ: `reports/upgrade-20261210/upgrade-evaluation.json` (dev 76 + bộ 11 ca, detector hiện tại "after"), `reports/heldout2-20261210/heldout2-evaluation.json` (v2), `reports/heldout-20261210/heldout-evaluation.json` (trạng thái excluded của v1 gốc).

## 5. Thiên lệch và hạn chế trung thực

- **Port lại, không phải backend Sigma thật**: engine tự viết, đã self-test 43/43 nhưng không bao gồm mọi nhánh spec Sigma (base64, `|exists`, correlation, pipeline, fieldref…). Khả năng sai sót còn lại tập trung ở các ngữ pháp không dùng trong 11 rule này.
- **Chọn rule có thiên lệch chọn lọc**: vòng 2 thêm 3 rule sau khi xem FN của dev — tiêu chí là "có rule SigmaHQ chính thức cho đúng kỹ thuật đã có trong kịch bản corpus", nhưng việc nhìn FN trước vẫn là thiên lệch chọn lọc cần khai báo. Ngược lại, các kỹ thuật không có rule chuẩn (about: HTML, UNC HTA, named export) khiến Sigma *thiếu* chứ không phải port sai.
- **Corpus nhỏ, một host, một cấu hình Sysmon**: 97 ca hợp lệ (76 dev + 11 v1 + 10 v2); v2 chỉ có 6 ca benign nên FPR 1.0 của Sigma ở đó có khoảng tin cậy rất rộng. Dev gồm cả capture bên thứ ba (socbed/nextron) khác môi trường VM held-out — chính nhóm này tạo 12/16 FP của Sigma trên dev (benign dùng ordinal thật + rundll32 network thật).
- **Version pin**: kết quả chỉ đúng cho commit `97a340d…` của SigmaHQ (2026-12-10); rule của SigmaHQ thay đổi liên tục (nhiều rule `status: test`).
- **Một khía cạnh bất lợi cho Sigma đã khai báo** (mục 3, deviation 1) và một khía cạnh bất lợi cho đồ án: đồ án được tinh chỉnh trên chính dev-76 + bộ 11 (post-tuning; cảnh báo đã có trong `upgrade-evaluation.json`), còn Sigma chỉ chạy nguyên trạng.
