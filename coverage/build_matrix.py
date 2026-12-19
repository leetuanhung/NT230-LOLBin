"""Xây dựng ma trận phủ kỹ thuật cho corpus hiện có (dev 76 + held-out v1 11 + held-out v2 12).

Chỉ đọc dữ liệu corpus; chạy detector hiện tại bằng CLI read-only trên từng capture;
ghi kết quả mới vào coverage/ và reports/coverage-20261210/. Không sửa file có sẵn.

Đầu ra:
  coverage/corpus-cases.json       chi tiết từng ca (target, parent, cells, rule)
  coverage/matrix.md / matrix.csv  ma trận phủ theo trục
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path("/home/tuanhung/Documents/NT230-LOLBin")
OUT_REPORT = ROOT / "reports" / "coverage-20261210"
OUT_COV = ROOT / "coverage"
DETECT_DIR = OUT_REPORT / "corpus-detect"

SIGMA_COMMIT = "97a340da810a1dc0a0f937caf462c912a9923528"  # dùng chung với baseline-sigma/run_baseline.py

JOURNALS = {
    "dev": ROOT / "reports" / "upgrade-20261210" / "dev-76-journal.jsonl",
    "heldout1": ROOT / "reports" / "upgrade-20261210" / "heldout-11-journal.jsonl",
    "heldout2": ROOT / "reports" / "heldout2-20261210" / "all-journal-12.jsonl",
}

CAPTURE_CANDIDATES = [
    "raw/runs/{rid}/{rid}-sysmon.jsonl",
    "dataset_benign_mshta/logs/{rid}-sysmon.jsonl",
    "dataset_benign_rundll32/logs/{rid}.jsonl",
    "raw/heldout-20261210/{rid}/{rid}-sysmon.jsonl",
    "raw/heldout2-20261210/{rid}/{rid}-sysmon.jsonl",
    "raw/heldout-20261210-rerun/{rid}/{rid}-sysmon.jsonl",
]

DATASET_BENIGN_EXTERNAL = "dataset_benign_rundll32"  # nextron_*/socbed_*: log máy thật công khai, không có target GUID

# ---------------------------------------------------------------- classification

HTTP_URL_RE = __import__("re").compile(r"(?i)\bhttps?://[^\s\"']+")
JS_RE = __import__("re").compile(r"(?i)\bjavascript:")
VBS_RE = __import__("re").compile(r"(?i)\bvbscript:")
B64_RE = __import__("re").compile(r"[A-Za-z0-9+/]{48,}={1,2}")
ENVVAR_RE = __import__("re").compile(r"%[A-Za-z_][A-Za-z0-9_()\s.-]{0,60}%")
ORDINAL_RE = __import__("re").compile(r"(?i)[,]\s*#([0-9]+)")
RUNDLL_PAIR_RE = __import__("re").compile(
    r'(?i)^(?:"(?P<quoted>[^"\r\n]+)"|(?P<plain>[^,"\r\n]+?))[ \t]*,[ \t]*(?P<export>#[0-9]+|[A-Za-z_][\w@?]*)'
)

OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
WMI_PARENTS = {"wmiprvse.exe"}
TASK_PARENTS = {"taskeng.exe", "taskhost.exe", "taskhostw.exe"}


def args_after_binary(command_line: str) -> str:
    import re
    m = re.match(r'^\s*(?:"[^"]+"|\S+)(?:\s+(.*))?$', command_line or "", __import__("re").DOTALL)
    return (m.group(1) or "").strip() if m else ""


def path_class(path: str) -> str:
    """Bản sao phân loại đơn giản của detector cho mục đích mô tả ca."""
    p = path.strip().strip('"').replace("/", "\\").casefold()
    if not p:
        return "unknown"
    if HTTP_URL_RE.match(p.replace("\\", "/")):
        return "url"
    if p.startswith("\\\\"):
        return "unc"
    if p.startswith(("%temp%", "%tmp%", "%appdata%", "%localappdata%", "%userprofile%")):
        return "user_writable"
    import re
    if re.match(r"^[a-z]:\\users\\", p):
        return "user_writable"
    if re.match(r"^[a-z]:\\programdata\\", p):
        return "user_writable"
    if re.match(r"^[a-z]:\\windows\\temp\\", p):
        return "user_writable"
    if re.match(r"^[a-z]:\\windows\\", p):
        return "windows"
    if re.match(r"^[a-z]:\\program files(?: \(x86\))?\\", p):
        return "program_files"
    return "other"


def basename(path: str) -> str:
    import ntpath
    return ntpath.basename(path.strip().strip('"')).casefold()


def parent_bucket(parent_image: str) -> str:
    name = basename(parent_image)
    if name in {"explorer.exe"}:
        return "explorer.exe"
    if name in OFFICE_PARENTS:
        return "office" if name != "outlook.exe" else "outlook.exe"
    if name in {"cmd.exe"}:
        return "cmd.exe"
    if name in {"powershell.exe", "pwsh.exe"}:
        return "powershell/pwsh"
    if name in WMI_PARENTS:
        return "wmiprvse.exe (WMI)"
    if name in TASK_PARENTS:
        return "scheduled-task host"
    if name in {"svchost.exe"}:
        return "svchost.exe"
    return name or "unknown"


def classify(binary: str, event: dict) -> list[str]:
    """Trả về danh sách cell kỹ thuật mà event này phủ (theo định nghĩa ma trận)."""
    import re
    import ntpath
    cl = str(event.get("CommandLine", "") or "")
    args = args_after_binary(cl)
    cells: list[str] = []
    if binary == "mshta":
        m_first = re.match(r'^(?:"([^"]+)"|(\S+))', args)
        first_arg = (m_first.group(1) or m_first.group(2)) if m_first else None
        ext = first_arg.rsplit(".", 1)[-1].casefold() if first_arg and "." in first_arg else None
        is_rel = False
        if first_arg and ext:
            is_rel = (not first_arg.lower().startswith(("%", "\\\\")) and not re.match(r"(?i)^[a-z]:[\\/]", first_arg)
                      and not first_arg.lower().startswith("http") and not first_arg.lower().startswith("about:")
                      and not first_arg.startswith(("-", "/")))
        if ext == "hta" and not is_rel and first_arg and not first_arg.lower().startswith("http"):
            pc = path_class(first_arg)
            if pc == "unc":
                cells.append("hta_unc")
            else:
                cells.append("hta_local_absolute")
        elif ext and ext != "hta" and not is_rel:
            pc = path_class(first_arg or "")
            if pc in {"user_writable", "unc"}:
                cells.append("non_hta_ext_user_path")  # nhánh M4
        if is_rel and ext == "hta":
            cells.append("hta_relative")  # nhánh M4 đường dẫn tương đối
        if HTTP_URL_RE.search(args):
            cells.append("hta_http")
        if JS_RE.search(args):
            cells.append("javascript_inline")
        if VBS_RE.search(args):
            cells.append("vbscript_inline")
        if args.strip('"').lower().startswith("about:"):
            cells.append("about_html_script")  # M3
        if first_arg and first_arg.casefold() in {"-embedding", "/embedding"}:
            cells.append("com_embedding")  # M5
        # obfuscation
        if B64_RE.search(cl):
            cells.append("obf_base64")
        if ENVVAR_RE.search(first_arg or ""):
            cells.append("obf_envvar")
        if (JS_RE.search(args) or VBS_RE.search(args)) and ('"+' in args or '"+ ' in args):
            cells.append("obf_string_concat")
        import re
        if re.search(r"%[0-9a-fA-F]{2}[^0-9a-fA-F]", cl) and ("%%" in cl or "about:" in cl.lower()):
            cells.append("obf_percent_encoding")
        # parent qua WMI/task là trục riêng, xử lý ở parent axis
    else:  # rundll32
        m = RUNDLL_PAIR_RE.match(args) if args and not (JS_RE.search(args) or VBS_RE.search(args)) else None
        if JS_RE.search(args) or VBS_RE.search(args):
            cells.append("runhtmlapplication_inline")
        if args.strip('"').lower().startswith('about:"'):
            cells.append("runhtmlapplication_inline")
        import ntpath
        if m:
            module = (m.group("quoted") or m.group("plain")).strip()
            export = m.group("export")
            mod_name = ntpath.basename(module).casefold()
            mod_ext = mod_name.rsplit(".", 1)[-1] if "." in mod_name else ""
            export_cf = export.casefold()
            if export.startswith("#"):
                cells.append("ordinal_call")
            if path_class(module) == "user_writable":
                cells.append("module_user_path")
            if path_class(module) == "unc":
                cells.append("module_unc")
            if mod_ext and mod_ext not in {"dll", "cpl"}:
                cells.append("module_uncommon_ext")
            if mod_name == "comsvcs.dll" and export_cf.startswith("minidump"):
                cells.append("comsvcs_minidump")
            if mod_name in {"advpack.dll", "ieadvpack.dll", "syssetup.dll", "setupapi.dll"} and export_cf.startswith("launchinfsection"):
                cells.append("advpack_inf")  # R4
            if mod_name in {"pcwutl.dll", "zipfldr.dll"} and export_cf in {"launchapplication", "routethecall"}:
                cells.append("executable_proxy")  # R3
            if mod_name == "url.dll" and export_cf in {"openurl", "fileprotocolhandler"}:
                cells.append("url_openurl" if export_cf == "openurl" else "url_fileprotocolhandler")
            if mod_name == "shell32.dll" and export_cf.startswith("control_rundll"):
                cells.append("control_panel")  # R6 shape
            if mod_name == "desk.cpl" and export_cf.startswith("installscreensaver"):
                cells.append("screensaver")  # R7 shape
            if export_cf.startswith("shcreatelocalserverrundll"):
                cells.append("comserver_embedding")
        if ENVVAR_RE.search(args):
            cells.append("obf_envvar")
        if (JS_RE.search(args) or VBS_RE.search(args)) and ('"+' in args or '"+ ' in args):
            cells.append("obf_string_concat")
    return cells


# expectation: rule kỳ vọng khi kỹ thuật xuất hiện trong ca abuse
EXPECTED = {
    "hta_local_absolute": "— (không M1; M2 nếu có child đáng ngờ)",
    "hta_http": "M1 (URL public; loopback cần corroboration)",
    "hta_unc": "M1 (HTA qua UNC)",
    "javascript_inline": "M1 (inline script)",
    "vbscript_inline": "M1 (inline script)",
    "about_html_script": "M3",
    "com_embedding": "M5",
    "hta_relative": "M4 (nhánh relative)",
    "non_hta_ext_user_path": "M4 (file khác .hta ở user/UNC)",
    "parent_wmi_task": "— (ngữ cảnh; WMI parent)",
    "parent_scheduled_task": "— (ngữ cảnh; parent từ Task Scheduler)",
    "obf_base64": "tùy nội dung",
    "obf_envvar": "tùy nội dung (parser chưa expand biến môi trường)",
    "obf_string_concat": "R1/M1 (inline script vẫn khớp)",
    "obf_percent_encoding": "M3 (normalization %%HH)",
    "runhtmlapplication_inline": "R1 (inline script) / M3 nếu about+script",
    "url_fileprotocolhandler": "R5 nếu target active ext; readme.txt → không alert",
    "url_openurl": "R5 nếu target active ext",
    "ordinal_call": "R1 chỉ khi module user_writable/UNC; system32 → không alert",
    "module_user_path": "R1",
    "module_unc": "R1",
    "module_uncommon_ext": "R1 (module không giới hạn đuôi, phải user path)",
    "comsvcs_minidump": "KHÔNG CÓ RULE → khoảng trống đã biết",
    "advpack_inf": "R4",
    "executable_proxy": "R3",
    "control_panel": "R6 nếu target khác CPL; .cpl hợp lệ → không",
    "screensaver": "R7 nếu target .scr",
    "comserver_embedding": "— (benign Windows)",
    "obf_base64_rundll": "tùy nội dung",
}


def load_journal(path: Path) -> list[dict]:
    return [json.loads(l) for l in path.open(encoding="utf-8") if l.strip()]


def find_capture(rid: str) -> Path | None:
    for tpl in CAPTURE_CANDIDATES:
        p = ROOT / tpl.format(rid=rid)
        if p.exists():
            return p
    return None


def read_jsonl(path: Path) -> list[dict]:
    out = []
    with path.open(encoding="utf-8-sig") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def is_lolbin(event: dict) -> str | None:
    names = {basename(str(event.get("Image", ""))), basename(str(event.get("OriginalFileName", "")))}
    if "mshta.exe" in names:
        return "mshta"
    if "rundll32.exe" in names:
        return "rundll32"
    return None


AMBIENT_MODULE_RE = __import__("re").compile(r"(?i)^[a-z]:\\windows\\")
AMBIENT_EXPORT_RE = __import__("re").compile(
    r"(?i)(appxdeployment|shcreatelocalserver|staterepository|pcasvc|startupscan|sysmain|wininetplugin|"
    r"edgehtml|acproxy|generaltel|appxprestage)")


def is_ambient_rundll32(event: dict) -> bool:
    """rundll32 nền của Windows trong cửa sổ thu: module ở Windows dir, parent svchost,
    không có inline script, không phải module user path/UNC. Chỉ dùng để lọc nhiễu
    trong run dev-lab, không áp dụng cho dataset external."""
    if is_lolbin(event) != "rundll32":
        return False
    if basename(str(event.get("ParentImage", ""))) != "svchost.exe":
        return False
    args = args_after_binary(str(event.get("CommandLine", "") or ""))
    if JS_RE.search(args) or VBS_RE.search(args):
        return False
    m = RUNDLL_PAIR_RE.match(args)
    if not m:
        return False
    module = (m.group("quoted") or m.group("plain")).strip()
    if path_class(module) in {"user_writable", "unc"}:
        return False
    if AMBIENT_EXPORT_RE.search(m.group("export") or ""):
        return True
    # export named (không ordinal) của module hệ thống/full path Windows + parent svchost + không inline → nền
    return (not m.group("export").startswith("#")
            and (AMBIENT_MODULE_RE.match(module) is not None or "/" not in module and "\\" not in module))


def run_detector(capture: Path, out_path: Path) -> bool:
    # output nằm trong thư mục report do script này tạo; cho phép ghi lại khi rerun
    if out_path.exists():
        out_path.unlink()
    proc = subprocess.run(
        [sys.executable, "-m", "detector.detect", "--input", str(capture), "--output", str(out_path)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=300,
    )
    return proc.returncode == 0


def dev_lab_run(set_name: str, run_id: str) -> bool:
    """Run dev do lab tự thu (không phải dataset external nextron/socbed)."""
    return set_name == "dev" and not run_id.startswith(("nextron_", "socbed_"))


def select_targets(events: list[dict], set_name: str, run_id: str, guids: set[str] | None) -> list[tuple[dict, str]]:
    """Chọn target mshta/rundll32 cho một ca.

    dev: mọi event lolbin (sau lọc ambient). heldout: event có GUID trùng journal;
    nếu GUID journal trỏ vào child (nơi alert bắn) và không có lolbin nào khớp,
    fallback lấy toàn bộ lolbin trong cửa sổ (capture đơn-kịch bản) kèm cờ join.
    """
    out: list[tuple[dict, str]] = []
    for ev_item in events:
        if ev_item.get("EventID") != 1 or not is_lolbin(ev_item):
            continue
        if dev_lab_run(set_name, run_id) and is_ambient_rundll32(ev_item):
            continue
        if set_name == "dev":
            out.append((ev_item, "window"))
        elif str(ev_item.get("ProcessGuid", "")).casefold() in (guids or set()):
            out.append((ev_item, "journal_guid"))
    if set_name in {"heldout1", "heldout2"} and not out:
        for ev_item in events:
            if ev_item.get("EventID") == 1 and is_lolbin(ev_item) \
                    and not (dev_lab_run(set_name, run_id) and is_ambient_rundll32(ev_item)):
                out.append((ev_item, "window_fallback"))
    return out


def main() -> int:
    OUT_REPORT.mkdir(parents=True, exist_ok=True)
    DETECT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_COV).mkdir(parents=True, exist_ok=True)

    # nhãn outcome của heldout2 (excluded hay không)
    hld2_eval = {}
    try:
        ev = json.load((ROOT / "reports" / "heldout2-20261210" / "heldout2-evaluation.json").open())
        for row in ev.get("cases", ev if isinstance(ev, list) else []):
            if isinstance(row, dict) and row.get("run_id"):
                hld2_eval[row["run_id"]] = row
    except Exception as error:
        print(f"[warn] không đọc được heldout2-evaluation.json: {error}")

    cases: list[dict] = []
    for set_name, jpath in JOURNALS.items():
        for entry in load_journal(jpath):
            rid = entry["run_id"]
            capture = find_capture(rid)
            if capture is None:
                cases.append({"run_id": rid, "set": set_name, "capture": None, "error": "capture not found"})
                continue
            events = read_jsonl(capture)
            guids = {g.casefold() for g in entry.get("process_guids", [])} or None
            targets = select_targets(events, set_name, rid, guids)
            cases.append({
                "run_id": rid, "set": set_name, "label": entry.get("label"),
                "capture": str(capture.relative_to(ROOT)),
                "n_events": len(events), "n_targets": len(targets),
                "hld2_outcome": (hld2_eval.get(rid) or {}).get("outcome"),
            })

    # chạy detector trên từng capture
    detector_ok = 0
    results_by_run: dict[str, list[dict]] = {}
    for c in cases:
        if not c.get("capture"):
            continue
        out_path = DETECT_DIR / f"{c['run_id']}.jsonl"
        ok = run_detector(ROOT / c["capture"], out_path)
        if not ok:
            c["detector_error"] = True
            continue
        detector_ok += 1
        results_by_run[c["run_id"]] = read_jsonl(out_path)
    print(f"detector chạy thành công trên {detector_ok}/{sum(1 for c in cases if c.get('capture'))} capture")

    # chi tiết từng target event
    detail_rows = []
    for c in cases:
        if not c.get("capture"):
            continue
        events = read_jsonl(ROOT / c["capture"])
        guids = None
        if c["set"] in {"heldout1", "heldout2"}:
            for entry in load_journal(JOURNALS[c["set"]]):
                if entry["run_id"] == c["run_id"]:
                    guids = {g.casefold() for g in entry.get("process_guids", [])} or None
        res = {r.get("ProcessGuid"): r for r in results_by_run.get(c["run_id"], [])}
        for ev_item, join_flag in select_targets(events, c["set"], c["run_id"], guids):
            cells = classify(is_lolbin(ev_item), ev_item)
            r = res.get(ev_item.get("ProcessGuid"), {})
            rule_ids = sorted(a.get("rule_id") for a in r.get("alerts", []))
            detail_rows.append({
                "run_id": c["run_id"], "set": c["set"], "label": c["label"],
                "outcome": c.get("hld2_outcome"),
                "binary": is_lolbin(ev_item),
                "guid_join": join_flag,
                "command_line": ev_item.get("CommandLine"),
                "parent_image": ev_item.get("ParentImage"),
                "parent_bucket": parent_bucket(str(ev_item.get("ParentImage", ""))),
                "cells": cells,
                "detected_rule_ids": rule_ids,
                "detector_status": r.get("status"),
            })

    # dataset external benign: gộp mọi event lolbin thành hàng riêng
    for c in cases:
        if c["set"] == "dev" and c["run_id"].startswith(("nextron_", "socbed_")):
            pass  # đã nằm trong detail_rows vì set=dev

    (OUT_COV / "corpus-cases.json").write_text(json.dumps(detail_rows, ensure_ascii=False, indent=1))

    # ---------------------------------------------------------------- aggregate
    # alert cấp run (toàn chuỗi) — M2 bắn trên child nên gộp theo run mới phản ánh đúng
    run_alerts: dict[str, list[str]] = {}
    for rid_, results in results_by_run.items():
        ids = []
        for r in results:
            for a in r.get("alerts", []):
                if a.get("rule_id") not in ids:
                    ids.append(a.get("rule_id"))
        run_alerts[rid_] = ids

    cells_abuse: dict[str, set] = defaultdict(set)
    cells_benign: dict[str, set] = defaultdict(set)
    rules_by_cell_abuse: dict[str, Counter] = defaultdict(Counter)
    rules_by_cell_benign_fp: dict[str, Counter] = defaultdict(Counter)
    parent_axis: dict[tuple, set] = defaultdict(set)
    for row in detail_rows:
        if row["outcome"] == "excluded":
            continue  # ca blocked không dùng làm bằng chứng phủ
        run_rules = run_alerts.get(row["run_id"], [])
        for cell in row["cells"]:
            key = (row["binary"], cell)
            if row["label"] == "simulated_abuse":
                cells_abuse[key].add(row["run_id"])
                for rid_ in run_rules:
                    rules_by_cell_abuse[key][rid_] += 1
            else:
                cells_benign[key].add(row["run_id"])
                if run_rules:
                    rules_by_cell_benign_fp[key][",".join(sorted(run_rules))] += 1
        parent_axis[(row["binary"], row["parent_bucket"], row["label"])].add(row["run_id"])

    axes_binary = {"mshta": "mshta.exe", "rundll32": "rundll32.exe"}
    all_cells = sorted({c for (_, c) in list(cells_abuse) + list(cells_benign)})

    lines_md = [
        "# Ma trận phủ kỹ thuật — corpus hiện có (captured/dev)",
        "",
        f"Nguồn: dev 76 ca + held-out v1 11 ca + held-out v2 12 ca (ca `excluded` của v2 không tính).",
        f"Detector: working tree NT230-LOLBin, chạy read-only qua `python3 -m detector.detect`, output riêng trong `reports/coverage-20261210/corpus-detect/`.",
        f"Ký hiệu: ✅ = có ca abuse; 🙂 = chỉ có ca benign; ❌ = ô trống (chưa có ca nào).",
        f"\"Rule quan sát được\" là union rule trên toàn chuỗi run (gồm M2 trên child); FP benign là run benign có bất kỳ alert nào.",
        "",
    ]
    csv_rows = ["axis,cell,binary,expected_rule,status,n_abuse_cases,n_benign_cases,abuse_cases,benign_cases,observed_rules_abuse,benign_alerts_observed"]

    for binary in ("mshta", "rundll32"):
        lines_md += [f"## Trục kỹ thuật — {axes_binary[binary]}", "",
                     "| Cell | Kỳ vọng rule | Status | Ca abuse | Ca benign | Rule quan sát được (abuse) | FP benign |",
                     "|---|---|---|---|---|---|---|"]
        binary_cells = sorted({c for (b, c) in list(cells_abuse) + list(cells_benign) if b == binary})
        for cell in binary_cells:
            ab = cells_abuse.get((binary, cell), set())
            be = cells_benign.get((binary, cell), set())
            status = "✅" if ab else ("🙂" if be else "❌")
            obs = ", ".join(f"{k}×{v}" for k, v in sorted(rules_by_cell_abuse.get((binary, cell), Counter()).items())) or "—"
            fp = ", ".join(f"{k}×{v}" for k, v in sorted(rules_by_cell_benign_fp.get((binary, cell), Counter()).items())) or "—"
            ab_str = ", ".join(sorted(ab)) or "—"
            be_str = ", ".join(sorted(be)) or "—"
            lines_md.append(f"| `{cell}` | {EXPECTED.get(cell, '—')} | {status} | {ab_str} | {be_str} | {obs} | {fp} |")
            csv_rows.append(",".join([
                "technique", cell, binary, EXPECTED.get(cell, "").replace(",", ";"),
                "covered" if ab else ("benign-only" if be else "empty"),
                str(len(ab)), str(len(be)),
                ab_str.replace(",", "; ") if ab else "", be_str.replace(",", "; ") if be else "",
                obs.replace(",", "; ") if obs else "", fp.replace(",", "; "),
            ]))
        # cells bị thiếu của binary này
        missing = [c for c in all_cells if (binary, c) not in cells_abuse and (binary, c) not in cells_benign]
        # chỉ liệt kê cell thuộc binary (định nghĩa trong EXPECTED)
        lines_md += [""]

    # trục parent
    lines_md += ["## Trục parent process (của target mshta/rundll32)", "",
                 "| Parent | Binary | Label | Ca |", "|---|---|---|---|"]
    parent_cells = sorted(parent_axis.keys())
    parents_seen = {p for (_, p, _) in parent_cells}
    for (binary, parent, label) in parent_cells:
        cases_ = sorted(parent_axis[(binary, parent, label)])
        shown = ", ".join(cases_[:6]) + (f" (+{len(cases_) - 6})" if len(cases_) > 6 else "")
        lines_md.append(f"| `{parent}` | {binary} | {label} | {shown} |")
        csv_rows.append(",".join([
            "parent", parent, binary, "—",
            "covered" if label == "simulated_abuse" else "benign-only",
            str(len(parent_axis[(binary, parent, label)])) if label == "simulated_abuse" else "0",
            str(len(parent_axis[(binary, parent, label)])) if label != "simulated_abuse" else "0",
            "", shown.replace(",", "; "), "", "",
        ]))
    missing_parents = []
    for want in ["office", "outlook.exe", "wmiprvse.exe (WMI)", "scheduled-task host"]:
        if want not in parents_seen:
            missing_parents.append(want)
        elif not any(k[2] == "simulated_abuse" and k[1] == want for k in parent_cells):
            missing_parents.append(want + " (benign-only)")
    lines_md += ["", f"**Parent còn thiếu (không có ca abuse):** {', '.join('`%s`' % p for p in missing_parents) or '—'}", ""]

    # tổng kết ô trống: cell đã định nghĩa nhưng corpus không có ca nào (abuse lẫn benign)
    MSHTA_CELLS = ["hta_local_absolute", "hta_http", "hta_unc", "javascript_inline", "vbscript_inline",
                   "about_html_script", "com_embedding", "hta_relative", "non_hta_ext_user_path",
                   "obf_base64", "obf_envvar", "obf_string_concat", "obf_percent_encoding"]
    RUNDLL_CELLS = ["runhtmlapplication_inline", "url_fileprotocolhandler", "url_openurl", "ordinal_call",
                    "module_user_path", "module_unc", "module_uncommon_ext", "comsvcs_minidump",
                    "advpack_inf", "executable_proxy", "control_panel", "screensaver",
                    "comserver_embedding", "obf_envvar", "obf_string_concat"]
    trống = []
    for binary, defined in (("mshta", MSHTA_CELLS), ("rundll32", RUNDLL_CELLS)):
        for cell in defined:
            if (binary, cell) in cells_abuse or (binary, cell) in cells_benign:
                continue
            trống.append((binary, cell))
    # cell chạy qua WMI/scheduled task (trục parent của mshta)
    parent_abuse = {k[1] for k in parent_axis if k[0] == "mshta" and k[2] == "simulated_abuse"}
    parent_any = {k[1] for k in parent_axis if k[0] == "mshta"}
    for cell_name, marker in (("parent_wmi_task", "wmiprvse.exe (WMI)"),
                              ("parent_scheduled_task", "scheduled-task host")):
        if marker not in parent_abuse and marker not in parent_any:
            trống.append(("mshta", cell_name))
    trống.sort()
    lines_md += ["## Ô trống tổng hợp (không có ca nào trong corpus)", ""]
    for binary, cell in trống:
        lines_md.append(f"- `{binary}` / `{cell}` → kỳ vọng: {EXPECTED.get(cell, '—')}")
    (OUT_COV / "matrix.md").write_text("\n".join(lines_md) + "\n", encoding="utf-8")
    (OUT_COV / "matrix.csv").write_text("\n".join(csv_rows) + "\n", encoding="utf-8")

    stats = {
        "cases_total": len(cases),
        "detector_ok": detector_ok,
        "detail_rows": len(detail_rows),
        "cells_covered_abuse": len(cells_abuse),
        "cells_benign_only": len(cells_benign),
        "empty_defined_cells": trống,
    }
    (OUT_COV / "corpus-stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=1))
    print(json.dumps(stats, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
