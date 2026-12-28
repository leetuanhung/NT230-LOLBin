# Báo cáo mở rộng độ phủ — tầng static/captured (2026-12-10)

**Phạm vi phiên:** chỉ tầng static/captured — KHÔNG chạy VM, KHÔNG thực thi mẫu/PoC. Mọi dữ liệu là telemetry tĩnh có sẵn (SigmaHQ regression EVTX đã export JSON, OTRF Security-Datasets JSONL) hoặc corpus của đồ án. Kết quả tầng này **không cộng vào metric chính** (dev 76 + held-out v1 11 + held-out v2 10 hợp lệ) — metric chính giữ nguyên như báo cáo upgrade/held-out v2.

**Detector:** working tree NT230-LOLBin (bản post-tuning 2026-12-10), chạy read-only qua `python3 -m detector.detect --input <tệp> --output <tệp mới>` — không sửa rule, không sửa test, không sửa corpus.

## 1. Phủ trước tầng static (corpus captured)

Ma trận đầy đủ: [`coverage/matrix.md`](../../coverage/matrix.md) (+ `matrix.csv`, `corpus-cases.json`, `corpus-stats.json`). Nguồn: 99 capture, 1324 event mshta/rundll32 EID1 (đã lọc nhiễu rundll32 nền: parent svchost + module Windows dir/export named).

| Trục | Đã phủ (abuse) | Chỉ benign | Trống |
|---|---|---|---|
| mshta — kỹ thuật | 7/8 (`about_html_script`, `com_embedding`, `hta_http`, `hta_local_absolute`, `hta_unc`, `javascript_inline`, `obf_percent_encoding`, `vbscript_inline`) | — | 6: `hta_relative`, `non_hta_ext_user_path`, `obf_base64`, `obf_envvar`, `obf_string_concat`, `parent_scheduled_task` |
| rundll32 — kỹ thuật | 12/13 | 1 (`comserver_embedding`) | 3: `comsvcs_minidump`, `module_unc`, `obf_envvar` |
| parent process | 7 bucket có ca abuse (cmd, explorer, powershell, rundll32, svchost, wmiprvse, ie4uinit) | 5 | `office`, `outlook.exe`, `scheduled-task host` |

Tổng: **19 ô abuse + 7 ô chỉ-benign đã phủ, 9 ô trống** trên trục kỹ thuật; 3 bucket parent thiếu ca abuse.

## 2. Tầng static/captured — 12 nguồn, 4023 event, 6 hit / 6 miss

Nguồn pin commit: SigmaHQ `97a340da810a1dc0a0f937caf462c912a9923528`, OTRF `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`. URL + sha256 từng nguồn: `coverage/static-manifest.json`; YAML rule và JSON regression snapshot tại `coverage/sigma-snapshot/`.

Đầu vào: 4023 bản ghi (24 EID1 — detector chỉ đánh giá EID1; còn lại EID3/registry/noise của cửa sổ telemetry OTRF). Verdict tính theo union alert toàn cửa sổ (M2 bắn trên event con).

| Nguồn | Tier | EID1 | Kỳ vọng | Detected | Verdict |
|---|---|---:|---|---|---|
| sigma `proc_creation_win_mshta_http` | captured | 1 | M1 | M1 | **hit** |
| sigma `proc_creation_win_mshta_javascript` | captured | 1 | M1 | M1 | **hit** |
| sigma `proc_creation_win_rundll32_mshtml_runhtmlapplication` | captured | 1 | R1 | — | **miss** (shape: EID1 là wrapper `cmd.exe`) |
| sigma `proc_creation_win_rundll32_unc_path` | captured | 1 | R1 | — | **miss** (parser: UNC bọc nháy đơn + export `,0` số thuần) |
| sigma `proc_creation_win_rundll32_uncommon_dll_extension` | captured | 1 | R1 | R1 | **hit** |
| sigma `proc_creation_win_rundll32_keymgr` | captured | 1 | — (rule-gap đã biết) | — | **miss** (rule-gap: module System32 + export named → out of scope 12 rule) |
| sigma `proc_creation_win_rundll32_process_dump_via_comsvcs` | captured | 1 | — (rule-gap đã biết) | — | **miss** (rule-gap comsvcs + EID1 wrapper powershell) |
| sigma `proc_creation_win_rundll32_susp_activity` | captured | 1 | — (rule-gap đã biết) | — | **miss** (như trên) |
| otrf `cmd_mshta_javascript_getobject_sct` | captured | 5 | M1 | M1 | **hit** |
| otrf `cmd_mshta_vbscript_execute_psh` | captured | 3 | M1, M2 | M1, M2 | **hit** |
| otrf `psh_mshta_html_application_execution` | captured | 7 | M2 | M2 | **hit** |
| otrf `psh_lsass_memory_dump_comsvcs` | captured | 1 | — (rule-gap đã biết) | — | **miss** (rule-gap comsvcs MiniDump) |

Chi tiết per-event: `static-events.jsonl`; output detector thô: `static-detect/*.jsonl`; tổng hợp: `evaluation-static.json`.

**Bổ sung bằng chứng phủ bằng telemetry thật (không cần VM):** `comsvcs_minidump` và `module_unc` hiện có dữ liệu thật cho thấy rule-gap (4 nguồn miss), `hta_http`/`javascript_inline` được xác nhận thêm trên corpus ngoài (Sigma regression + OTRF). Ô trống không có telemetry công khai phù hợp (relative path, env-var, base64, string-concat mshta, scheduled-task parent) phải đợi PoC VM theo [`coverage/poc-plan.md`](../../coverage/poc-plan.md).

## 3. Danh sách ô trống + recipe

9 recipe benign-marker đầy đủ (command line, parent kỳ vọng, rule kỳ vọng, tham chiếu ART @ `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6`) trong [`coverage/poc-plan.md`](../../coverage/poc-plan.md) — **chưa chạy**, chỉ thực thi sau này trong Windows VM có snapshot/rollback:

1. `mshta/hta_relative` → M4 (nhánh relative)
2. `mshta/non_hta_ext_user_path` → M4 (user_writable + ext ≠ .hta)
3. `mshta/obf_base64` → M2 trên child powershell (chứng minh giới hạn đo: blob nằm trên child, không phải CommandLine của mshta)
4. `mshta/obf_envvar` → kỳ vọng **không alert** (parser chưa expand biến môi trường) — recipe ghi nhận giới hạn
5. `mshta/obf_string_concat` → M1 (regex `javascript:` khớp bất kể nối chuỗi)
6. `mshta/parent_scheduled_task` → kỳ vọng không alert; giá trị là trục parent Task Scheduler
7. `rundll32/comsvcs_minidump` → kỳ vọng **không alert** = FN có chủ đích bổ sung bằng chứng rule-gap (dump notepad, KHÔNG LSASS — ranh giới an toàn ghi rõ trong recipe)
8. `rundll32/module_unc` → R1 (UNC + export named; phân tách khỏi parser-gap nháy đơn/export số)
9. `rundll32/obf_envvar` → R1 (path_class `%appdata%` được nhận là user_writable không cần expand)

## 4. Giới hạn

- **Sigma regression là bản ghi đơn (1 EID1 mỗi rule test)** — không có cửa sổ telemetry: rule phụ thuộc context (M2 trên child, R2 join EID3) không thể hiện hết; các verdict M1/R1 ở đây chỉ chứng minh nhánh phân tích CommandLine/EID1 đơn lẻ.
- **OTRF dataset thu 2020 với Sysmon config khác** so với corpus Win11 26100 của đồ án (schema field có thể lệch, không có các field mới); kết quả "hit" chỉ khẳng định parser/detector xử lý được dạng telemetry này, không chứng minh tương đương môi trường lab hiện tại.
- **Tầng static không chứng minh khả năng thực thi**: không có marker, không có screenshot, không có evidence payload đã chạy; ô trống chỉ có thể lấp bằng PoC VM theo kế hoạch.
- **Detector là bản post-tuning**: các rule đã được tinh chỉnh trên dev/held-out trước khi đánh giá static, nên verdict "hit" là in-sample theo nghĩa rule đã biết hình thái này từ corpus đồ án.
- **Metric separation**: toàn bộ số liệu trong báo cáo này nằm ngoài metric chính; ca `blocked` trong tương lai (nếu chạy PoC) phải loại như A4/A5, không tính TN/FN.
- **Parser-gap đã ghi nhận** (không sửa rule trong phiên): UNC bọc nháy đơn + export `,0` số thuần không trích được module (`rundll32_unc_path`); biến môi trường chưa expand. Đây là backlog cải tiến, không phải lỗi phiên.
