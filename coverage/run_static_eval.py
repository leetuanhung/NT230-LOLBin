"""Static/captured tier: chạy detector hiện tại trên event mẫu có sẵn (KHÔNG thực thi).

Nguồn (đều là dữ liệu tĩnh, không tải mẫu/PoC để chạy):
  1. SigmaHQ regression_data tại commit 97a340da810a1dc0a0f937caf462c912a9923528
     (event JSON thu được trên VM thật của SigmaHQ, một bản ghi mỗi rule).
  2. OTRF Security-Datasets @ d9d40ef123d2c87d5d3df28c96bcab4f0faccc87
     (datasets/atomic/windows/... — toàn bộ cửa sổ telemetry Sysmon/Security).

Converter chỉ đổi tên trường cơ học:
  - Sigma JSON: Event.System.EventID/Computer + Event.EventData (flat).
  - OTRF JSONL: Hostname -> Computer (giữ nguyên mọi trường khác).

Output:
  coverage/sigma-events/*.jsonl, coverage/otrf-events/*.jsonl   (input đã convert)
  coverage/static-manifest.json                                  (URL, commit, sha256)
  reports/coverage-20261210/static-detect/*.jsonl                (output detector)
  reports/coverage-20261210/static-events.jsonl                  (per-event verdict)
  reports/coverage-20261210/evaluation-static.json               (tổng hợp)
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path("/home/tuanhung/Documents/NT230-LOLBin")
OUT_REPORT = ROOT / "reports" / "coverage-20261210"
OUT_COV = ROOT / "coverage"

SIGMA_COMMIT = "97a340da810a1dc0a0f937caf462c912a9923528"
SIGMA_URL_BASE = "https://github.com/SigmaHQ/sigma/blob/{commit}/"
SD_COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
SD_URL_BASE = "https://github.com/OTRF/Security-Datasets/blob/{commit}/"

SIGMA_REG_DIR = Path("/tmp/lolbin-cov/sigma-regression")
SIGMA_RULES_DIR = Path("/tmp/lolbin-cov/sigma-rules")
SD_DATA_DIR = Path("/tmp/lolbin-cov/sd-data")

SD_SOURCES = [
    ("psh_mshta_html_application_execution",
     "datasets/atomic/windows/defense_evasion/host/psh_mshta_html_application_execution.zip",
     ["M2"]),
    ("cmd_mshta_javascript_getobject_sct",
     "datasets/atomic/windows/defense_evasion/host/cmd_mshta_javascript_getobject_sct.zip",
     ["M1"]),
    ("cmd_mshta_vbscript_execute_psh",
     "datasets/atomic/windows/defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip",
     ["M1", "M2"]),
    ("psh_lsass_memory_dump_comsvcs",
     "datasets/atomic/windows/credential_access/host/psh_lsass_memory_dump_comsvcs.zip",
     ["(không có rule rundll32 comsvcs MiniDump trong bộ 12 rule)"]),
]

# kỳ vọng theo rule Sigma tương ứng của từng bộ regression
SIGMA_SOURCES = [
    ("proc_creation_win_mshta_http", ["M1"],
     "mshta javascript:GetObject(script:https://...mshta.sct)"),
    ("proc_creation_win_mshta_javascript", ["M1"],
     "mshta javascript:GetObject(script:https://...mshta.sct)"),
    ("proc_creation_win_rundll32_keymgr", ["— R1 không phủ module hệ thống + export named"],
     "rundll32 keymgr,KRShowKeyMgr"),
    ("proc_creation_win_rundll32_mshtml_runhtmlapplication", ["R1"],
     "cmd /c rundll32 javascript:...RunHTMLApplication"),
    ("proc_creation_win_rundll32_process_dump_via_comsvcs",
     ["— không có rule comsvcs MiniDump; EID1 là powershell"],
     "powershell -> rundll32 comsvcs.dll MiniDump"),
    ("proc_creation_win_rundll32_susp_activity",
     ["— không có rule comsvcs MiniDump; EID1 là powershell"],
     "powershell & rundll32 comsvcs.dll MiniDump"),
    ("proc_creation_win_rundll32_unc_path", ["R1 (UNC module)"],
     "rundll32 '\\\\172.16.205.1\\pwn\\test.dll,0'"),
    ("proc_creation_win_rundll32_uncommon_dll_extension", ["R1"],
     "rundll32 javascript:...RunHTMLApplication"),
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def convert_sigma_json(path: Path, out_path: Path) -> dict:
    raw = json.loads(path.read_text())
    ev = raw.get("Event", raw)
    evs = ev if isinstance(ev, list) else [ev]
    lines = []
    for e in evs:
        system = e.get("System", {})
        event_data = dict(e.get("EventData", {}))
        event_data["EventID"] = system.get("EventID")
        event_data["Computer"] = system.get("Computer", "SIGMA-REGRESSION-VM")
        lines.append(json.dumps(event_data, ensure_ascii=False))
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"n_events": len(lines)}


def convert_otrf_jsonl(src_json: Path, out_path: Path) -> dict:
    n = 0
    with out_path.open("w", encoding="utf-8") as out:
        for line in src_json.open(encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if "Hostname" in rec and "Computer" not in rec:
                rec["Computer"] = rec["Hostname"]
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            n += 1
    return {"n_events": n}


def find_sd_json(name: str) -> Path | None:
    d = SD_DATA_DIR / f"{name}-x"
    if d.is_dir():
        files = sorted(d.glob("*.json"))
        if files:
            return files[0]
    return None


def is_lolbin(event: dict) -> str | None:
    names = {Path(str(event.get("Image", ""))).name.lower(),
             Path(str(event.get("OriginalFileName", ""))).name.lower()}
    if "mshta.exe" in names:
        return "mshta"
    if "rundll32.exe" in names:
        return "rundll32"
    return None


def main() -> int:
    (OUT_COV / "sigma-events").mkdir(parents=True, exist_ok=True)
    (OUT_COV / "otrf-events").mkdir(parents=True, exist_ok=True)
    (OUT_COV / "sigma-snapshot").mkdir(parents=True, exist_ok=True)
    (OUT_REPORT / "static-detect").mkdir(parents=True, exist_ok=True)

    manifest = {"sigma_commit": SIGMA_COMMIT, "sd_commit": SD_COMMIT, "sources": []}

    # lưu snapshot rule + regression (URL + sha256)
    for rule_file in sorted(SIGMA_RULES_DIR.glob("*.yml")):
        shutil.copy(rule_file, OUT_COV / "sigma-snapshot" / rule_file.name)
        rel = rule_file.name
        subdir = "rules-threat-hunting/windows/process_creation" if "by_ordinal" in rel else "rules/windows"
        subdir += "/process_creation" if "process_creation" not in subdir else ""
        manifest["sources"].append({
            "kind": "sigma_rule_yaml",
            "path": f"coverage/sigma-snapshot/{rel}",
            "url": f"https://github.com/SigmaHQ/sigma/blob/{SIGMA_COMMIT}/rules/windows/process_creation/{rel}",
            "sha256": sha256_file(OUT_COV / "sigma-snapshot" / rel),
        })
    for reg_file in sorted(SIGMA_REG_DIR.glob("*-info.yml")):
        shutil.copy(reg_file, OUT_COV / "sigma-snapshot" / reg_file.name)

    sources_to_run = []  # (source_id, tier, converted_path, expected, note)

    for case, expected, note in SIGMA_SOURCES:
        json_file = SIGMA_REG_DIR / f"{case}.json"
        if not json_file.exists():
            manifest["sources"].append({"kind": "sigma_regression", "case": case,
                                        "status": "missing upstream (không có regression data)"})
            continue
        out_path = OUT_COV / "sigma-events" / f"{case}.jsonl"
        info = convert_sigma_json(json_file, out_path)
        shutil.copy(json_file, OUT_COV / "sigma-snapshot" / f"{case}.json")
        manifest["sources"].append({
            "kind": "sigma_regression", "case": case, "tier": "captured",
            "url": SIGMA_URL_BASE.format(commit=SIGMA_COMMIT) + f"regression_data/rules/windows/process_creation/{case}/",
            "sha256_input": sha256_file(json_file),
            "converted": str(out_path.relative_to(ROOT)), **info,
            "expected": expected, "note": note,
        })
        sources_to_run.append((case, "captured", out_path, expected, note))

    for name, repo_path, expected in SD_SOURCES:
        src = find_sd_json(name)
        zip_path = SD_DATA_DIR / f"{name}.zip"
        if src is None or not zip_path.exists():
            manifest["sources"].append({"kind": "otrf_dataset", "name": name, "status": "download failed"})
            continue
        out_path = OUT_COV / "otrf-events" / f"{name}.jsonl"
        info = convert_otrf_jsonl(src, out_path)
        manifest["sources"].append({
            "kind": "otrf_dataset", "name": name, "tier": "captured",
            "url": SD_URL_BASE.format(commit=SD_COMMIT) + repo_path,
            "sha256_zip": sha256_file(zip_path),
            "converted": str(out_path.relative_to(ROOT)), **info,
            "expected": expected,
        })
        sources_to_run.append((name, "captured", out_path, expected,
                               "OTRF atomic dataset, cửa sổ telemetry đầy đủ"))

    # chạy detector trên từng file đã convert
    per_event_rows = []
    summary_cases = []
    for source_id, tier, path, expected, note in sources_to_run:
        detect_out = OUT_REPORT / "static-detect" / f"{source_id}.jsonl"
        if detect_out.exists():
            detect_out.unlink()
        proc = subprocess.run(
            [sys.executable, "-m", "detector.detect", "--input", str(path), "--output", str(detect_out)],
            cwd=str(ROOT), capture_output=True, text=True, timeout=600,
        )
        if proc.returncode != 0:
            summary_cases.append({"source": source_id, "tier": tier, "error": proc.stderr[-300:]})
            continue
        results = [json.loads(l) for l in detect_out.open(encoding="utf-8") if l.strip()]
        input_events = [json.loads(l) for l in path.open(encoding="utf-8") if l.strip()]

        # target: EID1 của mshta/rundll32; nếu Image khác (wrapper), đánh dấu shape
        lolbin_results = [r for r in results
                          if (r.get("Image") or "").lower().endswith(("mshta.exe", "rundll32.exe"))]
        lolbin_inputs = [e for e in input_events if is_lolbin(e)]
        wrapper_only = (len(lolbin_results) == 0 and any(
            "mshta" in str(e.get("CommandLine", "")).lower() or "rundll32" in str(e.get("CommandLine", "")).lower()
            for e in input_events if e.get("EventID") == 1))

        hit_rules = []
        for r in results:  # union toàn cửa sổ — M2 bắn trên child, không chỉ trên lolbin
            for a in r.get("alerts", []):
                if a.get("rule_id") not in hit_rules:
                    hit_rules.append(a["rule_id"])
        n_alert_events = sum(1 for r in results if r.get("alerts"))

        # kỳ vọng khả thi: bỏ các mục bắt đầu bằng "—"
        feasible = [x for x in expected if not str(x).startswith("—")]
        if feasible:
            verdict = "hit" if all(x in hit_rules for x in feasible) else (
                "partial" if any(x in hit_rules for x in feasible) else "miss")
        else:
            verdict = "miss (rule-gap)" if hit_rules == [] else "unexpected-alert"

        for r in lolbin_results:
            per_event_rows.append({
                "source": source_id, "tier": tier, "event_type": "lolbin_eid1",
                "image": r.get("Image"), "command_line": (r.get("CommandLine") or "")[:300],
                "expected": expected, "detected": sorted(a["rule_id"] for a in r["alerts"]),
                "status": r.get("status"), "case_verdict": verdict,
            })
        per_event_rows.append({
            "source": source_id, "tier": tier, "event_type": "whole_window_summary",
            "expected": expected, "detected": hit_rules, "n_alert_events": n_alert_events,
            "n_lolbin_eid1": len(lolbin_results), "wrapper_only": wrapper_only,
            "case_verdict": verdict,
        })
        if wrapper_only:
            per_event_rows.append({
                "source": source_id, "tier": tier, "event_type": "wrapper_eid1",
                "note": "EID1 thu được là process wrapper (cmd/powershell) chứa lệnh mshta/rundll32 trong CommandLine; detector chỉ đánh giá EID1 của mshta/rundll32 → không alert",
                "expected": expected, "detected": [], "case_verdict": verdict,
            })
        summary_cases.append({
            "source": source_id, "tier": tier, "expected": expected,
            "detected_rules": hit_rules, "verdict": verdict,
            "n_lolbin_eid1": len(lolbin_results),
            "wrapper_only": wrapper_only,
            "n_events_input": len(input_events), "note": note,
        })

    (OUT_REPORT / "static-events.jsonl").write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in per_event_rows) + "\n", encoding="utf-8")
    evaluation = {
        "generated": "2026-12-10",
        "detector": "detector.detect (working tree, read-only CLI)",
        "sigma_commit": SIGMA_COMMIT,
        "sd_commit": SD_COMMIT,
        "tier": "captured",
        "note_tier": "Cả hai nguồn đều là telemetry thật đã được thu sẵn (EVTX regression của SigmaHQ; dataset OTRF). Không có event synthetic tự chế; tier 'static-synthetic' không dùng.",
        "metric_separation": "Kết quả này KHÔNG cộng vào metric chính (dev/held-out); chỉ là bảng phủ bổ sung.",
        "cases": summary_cases,
        "totals": {
            "sources_tested": len(summary_cases),
            "hit": sum(1 for c in summary_cases if c.get("verdict") == "hit"),
            "partial": sum(1 for c in summary_cases if c.get("verdict") == "partial"),
            "miss": sum(1 for c in summary_cases if str(c.get("verdict", "")).startswith("miss")),
        },
    }
    (OUT_REPORT / "evaluation-static.json").write_text(json.dumps(evaluation, ensure_ascii=False, indent=1), encoding="utf-8")
    (OUT_COV / "static-manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(evaluation["totals"], ensure_ascii=False))
    for c in summary_cases:
        print(f"{c['source']}: expected={c.get('expected')} detected={c.get('detected_rules')} verdict={c.get('verdict')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
