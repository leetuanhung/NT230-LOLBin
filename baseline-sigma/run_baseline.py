"""Chấm baseline SigmaHQ (đã port) trên corpus của đồ án LOLBin-Detection.

Chỉ đọc dữ liệu có sẵn trong repo; mọi kết quả ghi vào reports/sigma-baseline-20261210/.
Không sửa detector, rule, corpus hay bất kỳ file có sẵn nào.

Phạm vi chấm (mặc định, "target-scoped", khớp semantics của detector.evaluate
của đồ án vốn chỉ lấy alerts trên target process_guids trong journal):
  - EID1 của chính target (ProcessGuid thuộc process_guids);
  - EID1 của process con trực tiếp (ParentProcessGuid thuộc process_guids)
    -- cần cho rule Sigma "mshta spawning suspicious child";
  - EID3 của target (ProcessGuid thuộc process_guids).
Chạy thêm biến thể sensitivity "whole-window" (mọi event trong file) để đo
độ nhạy với cách triển khai khác; chỉ dùng để tham khảo, không phải metric chính.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sigma_port import SigmaRule, load_rule  # noqa: E402

ROOT = Path("/home/tuanhung/Documents/NT230-LOLBin")
SIGMA_COMMIT = "97a340da810a1dc0a0f937caf462c912a9923528"
SIGMA_COMMIT_DATE = "2026-12-10T14:54:32Z"
RULE_DIR = ROOT / "baseline-sigma" / "rules"
OUT_DIR = ROOT / "reports" / "sigma-baseline-20261210"

RULE_FILES = [
    "proc_creation_win_mshta_http.yml",
    "proc_creation_win_mshta_javascript.yml",
    "proc_creation_win_mshta_inline_vbscript.yml",
    "proc_creation_win_mshta_susp_child_processes.yml",
    "net_connection_win_rundll32_net_connections.yml",
    "proc_creation_win_rundll32_obfuscated_ordinal_call.yml",
    "proc_creation_win_rundll32_by_ordinal.yml",
    "proc_creation_win_rundll32_mshtml_runhtmlapplication.yml",
    "proc_creation_win_rundll32_susp_activity.yml",
    "proc_creation_win_rundll32_installscreensaver.yml",
    "proc_creation_win_rundll32_uncommon_dll_extension.yml",
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_rules() -> list[SigmaRule]:
    rules = []
    for name in RULE_FILES:
        path = RULE_DIR / name
        rel = path.relative_to(ROOT).as_posix()
        # đường dẫn trong repo SigmaHQ tương ứng
        repo_path = rel.removeprefix("baseline-sigma/rules/")
        url = f"https://github.com/SigmaHQ/sigma/blob/{SIGMA_COMMIT}/{repo_path}"
        rules.append(load_rule(path, url, sha256_file(path)))
    return rules


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    events = []
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def target_guids_from_indices(path: Path, indices: list[int]) -> list[str]:
    """dev: GUID của target = ProcessGuid tại các target_event_indices."""
    events = read_jsonl(path)
    guids = []
    for idx in indices:
        guid = str(events[idx].get("ProcessGuid", "")).strip()
        if not guid:
            raise ValueError(f"{path.name}: target_event_indices[{idx}] thiếu ProcessGuid")
        if guid not in guids:
            guids.append(guid)
    return guids


def target_guids_from_journal(path: Path) -> list[str]:
    """held-out: GUID target nằm trong journal của run."""
    for line in read_jsonl(path):
        guids = line.get("process_guids")
        if guids:
            return [str(g) for g in guids]
    raise ValueError(f"{path.name}: journal không có process_guids")


def in_scope_indices(events: list[dict[str, Any]], guids: list[str]) -> set[int]:
    """Chỉ số event thuộc phạm vi target: EID1 target, EID1 con trực tiếp, EID3 target."""
    wanted = {g.casefold() for g in guids}
    scope: set[int] = set()
    for idx, evt in enumerate(events):
        eid = evt.get("EventID")
        pg = str(evt.get("ProcessGuid", "")).casefold()
        ppg = str(evt.get("ParentProcessGuid", "")).casefold()
        if eid == 1 and (pg in wanted or (ppg and ppg in wanted)):
            scope.add(idx)
        elif eid == 3 and pg in wanted:
            scope.add(idx)
    return scope


# ---------------------------------------------------------------------------
# Nạp bộ ca từ các nguồn metric đã có của đồ án
# ---------------------------------------------------------------------------

def build_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    # ---- dev 76 (manifest + per-case outcome của detector hiện tại) ----
    manifest = json.loads((ROOT / "evaluation/baseline-76-v1/manifest.json").read_text())
    upgrade = json.loads((ROOT / "reports/upgrade-20261210/upgrade-evaluation.json").read_text())
    dev_after = {c["id"]: c for c in upgrade["dev_76"]["after"]["cases"]}
    for c in manifest["cases"]:
        path = ROOT / c["path"]
        guids = target_guids_from_indices(path, c["target_event_indices"])
        proj = dev_after[c["id"]]
        if proj["label"] != c["label"]:
            raise ValueError(f"{c['id']}: lệch nhãn giữa manifest và upgrade-evaluation")
        cases.append({
            "set": "dev",
            "id": c["id"],
            "telemetry": path,
            "label": c["label"],
            "status": "valid",
            "excluded_reason": None,
            "binary": c["binary"],
            "target_guids": guids,
            "project": {"outcome": proj["outcome"], "rule_ids": proj["rule_ids"],
                        "source": "reports/upgrade-20261210/upgrade-evaluation.json#dev_76.after.cases"},
        })

    # ---- held-out v1: 11 ca hợp lệ + 2 ca excluded (V01, P03 gốc) ----
    v1_current = {c["id"]: c for c in upgrade["heldout_11"]["after"]["cases"]}
    v1_orig_eval = json.loads(
        (ROOT / "reports/heldout-20261210/heldout-evaluation.json").read_text())
    for run in v1_orig_eval["runs"]:
        rid = run["run_id"]
        if rid == "HLD-20261210-P03":
            continue  # chỉ dùng bản rerun hợp lệ
        path = ROOT / "raw/heldout-20261210" / rid / f"{rid}-sysmon.jsonl"
        excluded = run["outcome"] == "excluded"
        cases.append({
            "set": "v1",
            "id": rid,
            "telemetry": path,
            "label": run["label"],
            "status": "excluded" if excluded else "valid",
            "excluded_reason": run.get("reason") if excluded else None,
            "binary": None,
            "target_guids": target_guids_from_journal(
                ROOT / "reports/heldout-20261210" / rid / f"{rid}-journal.jsonl"),
            "project": {"outcome": v1_current[rid]["outcome"] if not excluded else "excluded",
                        "rule_ids": v1_current[rid].get("rule_ids", []) if not excluded else [],
                        "source": "reports/upgrade-20261210/upgrade-evaluation.json#heldout_11.after.cases"
                                  if not excluded else
                                  "reports/heldout-20261210/heldout-evaluation.json#runs (excluded)"},
        })
    # P03 bản rerun hợp lệ
    rid = "HLD-20261210R-P03"
    cases.append({
        "set": "v1",
        "id": rid,
        "telemetry": ROOT / "raw/heldout-20261210-rerun" / rid / f"{rid}-sysmon.jsonl",
        "label": "simulated_abuse",
        "status": "valid",
        "excluded_reason": None,
        "binary": None,
        "target_guids": target_guids_from_journal(
            ROOT / "reports/heldout-20261210-rerun" / rid / f"{rid}-journal.jsonl"),
        "project": {"outcome": v1_current[rid]["outcome"], "rule_ids": v1_current[rid]["rule_ids"],
                    "source": "reports/upgrade-20261210/upgrade-evaluation.json#heldout_11.after.cases"},
    })

    # ---- held-out v2: 12 ca, 2 ca excluded (A4, A5) ----
    v2_eval = json.loads((ROOT / "reports/heldout2-20261210/heldout2-evaluation.json").read_text())
    for run in v2_eval["runs"]:
        rid = run["run_id"]
        excluded = run["outcome"] == "excluded"
        cases.append({
            "set": "v2",
            "id": rid,
            "telemetry": ROOT / "raw/heldout2-20261210" / rid / f"{rid}-sysmon.jsonl",
            "label": run["label"],
            "status": "excluded" if excluded else "valid",
            "excluded_reason": run.get("reason") if excluded else None,
            "binary": None,
            "target_guids": target_guids_from_journal(
                ROOT / "reports/heldout2-20261210" / rid / f"{rid}-journal.jsonl"),
            "project": {"outcome": run["outcome"], "rule_ids": run.get("rule_ids", []),
                        "source": "reports/heldout2-20261210/heldout2-evaluation.json#runs"},
        })
    return cases


def derive_binary(cases: list[dict[str, Any]]) -> None:
    """Ghi binary theo Image của target EID1 vào ``binary_image``.

    ``binary`` (dev: manifest; held-out: suy từ Image) giữ nguyên làm nhóm so
    sánh với đồ án. Một số ca dev nhóm ``mshta`` nhưng telemetry chạy qua
    ``rundll32.exe`` (kịch bản họ M3 about:) — chỉ ghi nhận, không coi là lỗi.
    """
    mismatches = []
    for case in cases:
        events = read_jsonl(case["telemetry"])
        wanted = {g.casefold() for g in case["target_guids"]}
        images = [str(e.get("Image", "")).rsplit("\\", 1)[-1].casefold()
                  for e in events
                  if e.get("EventID") == 1 and str(e.get("ProcessGuid", "")).casefold() in wanted]
        base = images[0].removesuffix(".exe") if images else None
        case["target_images"] = images
        case["binary_image"] = base
        if case["binary"] is None:
            case["binary"] = base
        elif base and case["binary"] != base:
            mismatches.append((case["id"], case["binary"], base))
    if mismatches:
        print(f"[info] {len(mismatches)} ca dev: binary manifest ≠ Image của target "
              f"(ví dụ {mismatches[:5]}) — dùng binary manifest cho grouping so sánh.")


def evaluate_case(rule: SigmaRule, events: list[dict[str, Any]],
                  scope: set[int], whole_window: bool) -> list[int]:
    hits = []
    indices = range(len(events)) if whole_window else sorted(scope)
    for idx in indices:
        if rule.matches(events[idx]):
            hits.append(idx)
    return hits


def metrics(rows: list[tuple[str, bool]]) -> dict[str, Any]:
    """rows: (label, fired). Trả counts + P/R/F1/FPR."""
    tp = sum(1 for label, fired in rows if label == "simulated_abuse" and fired)
    fp = sum(1 for label, fired in rows if label == "benign" and fired)
    tn = sum(1 for label, fired in rows if label == "benign" and not fired)
    fn = sum(1 for label, fired in rows if label == "simulated_abuse" and not fired)

    def ratio(n: int, d: int) -> float | None:
        return round(n / d, 6) if d else None

    return {
        "TP": tp, "FP": fp, "TN": tn, "FN": fn,
        "eligible": tp + fp + tn + fn,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "fpr": ratio(fp, fp + tn),
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rules = load_rules()
    cases = build_cases()
    derive_binary(cases)

    rule_names = [r.name for r in rules]
    per_case_rows: list[dict[str, Any]] = []

    for case in cases:
        events = read_jsonl(case["telemetry"])
        scope = in_scope_indices(events, case["target_guids"])
        case["n_events"] = len(events)
        case["n_events_in_scope"] = len(scope)
        rule_hits: dict[str, list[int]] = {}
        rule_hits_ww: dict[str, list[int]] = {}
        for rule in rules:
            rule_hits[rule.name] = evaluate_case(rule, events, scope, whole_window=False)
            rule_hits_ww[rule.name] = evaluate_case(rule, events, scope, whole_window=True)
        case["rule_hits"] = {k: v for k, v in rule_hits.items()}
        case["rule_hits_whole_window"] = {k: v for k, v in rule_hits_ww.items()}
        fired_scoped = [n for n, idx in rule_hits.items() if idx]
        fired_ww = [n for n, idx in rule_hits_ww.items() if idx]
        case["sigma_alerted"] = bool(fired_scoped)
        case["sigma_rules"] = sorted(fired_scoped)
        case["sigma_alerted_whole_window"] = bool(fired_ww)
        case["sigma_rules_whole_window"] = sorted(fired_ww)
        row = {k: case[k] for k in ("set", "id", "label", "status", "excluded_reason",
                                    "binary", "n_events", "n_events_in_scope",
                                    "sigma_alerted", "sigma_rules",
                                    "sigma_alerted_whole_window", "sigma_rules_whole_window")}
        row["project_outcome"] = case["project"]["outcome"]
        row["project_rule_ids"] = ",".join(case["project"]["rule_ids"])
        row["target_guids"] = ",".join(case["target_guids"])
        row["telemetry"] = case["telemetry"].relative_to(ROOT).as_posix()
        per_case_rows.append(row)

    valid = [c for c in cases if c["status"] == "valid"]

    # ---- per-rule và union metrics, theo bộ và gộp ----
    def set_rows(subset: list[dict[str, Any]], whole_window: bool):
        key_fired = "sigma_rules_whole_window" if whole_window else "sigma_rules"
        return subset, key_fired

    per_rule_metrics: dict[str, dict[str, Any]] = {}
    for rule in rules:
        entry: dict[str, Any] = {}
        for set_name in ("dev", "v1", "v2", "combined"):
            subset = [c for c in valid if set_name == "combined" or c["set"] == set_name]
            rows = [(c["label"], rule.name in c["rule_hits"] and bool(c["rule_hits"][rule.name]))
                    for c in subset]
            entry[set_name] = metrics(rows)
        per_rule_metrics[rule.name] = entry

    union_metrics: dict[str, Any] = {}
    union_metrics_whole_window: dict[str, Any] = {}
    for set_name in ("dev", "v1", "v2", "combined"):
        subset = [c for c in valid if set_name == "combined" or c["set"] == set_name]
        union_metrics[set_name] = metrics(
            [(c["label"], c["sigma_alerted"]) for c in subset])
        union_metrics_whole_window[set_name] = metrics(
            [(c["label"], c["sigma_alerted_whole_window"]) for c in subset])

    # union theo binary (mirror cách đồ án công bố per-binary trên dev)
    per_binary_union: dict[str, Any] = {}
    for set_name in ("dev", "combined"):
        entry = {}
        for binary in ("rundll32", "mshta"):
            subset = [c for c in valid
                      if (set_name == "combined" or c["set"] == set_name)
                      and c["binary"] == binary]
            entry[binary] = metrics([(c["label"], c["sigma_alerted"]) for c in subset])
        per_binary_union[set_name] = entry

    # ---- metric của đồ án (lấy trực tiếp từ reports/ để đặt cạnh nhau) ----
    upgrade = json.loads((ROOT / "reports/upgrade-20261210/upgrade-evaluation.json").read_text())
    v2_eval = json.loads((ROOT / "reports/heldout2-20261210/heldout2-evaluation.json").read_text())
    project_metrics = {
        "dev_76": {
            "counts": upgrade["dev_76"]["after"]["counts"],
            "metrics": upgrade["dev_76"]["after"]["metrics"],
            "by_binary": upgrade["dev_76"]["after"]["by_binary"],
            "source": "reports/upgrade-20261210/upgrade-evaluation.json#dev_76.after",
            "note": "post-tuning evaluation trên dev 76; không phải held-out",
        },
        "heldout_v1_11": {
            "counts": upgrade["heldout_11"]["after"]["counts"],
            "metrics": upgrade["heldout_11"]["after"]["metrics"],
            "source": "reports/upgrade-20261210/upgrade-evaluation.json#heldout_11.after",
            "note": "detector hiện tại (có join EID1-EID3) trên 11 ca hợp lệ",
        },
        "heldout_v2_10": {
            "counts": v2_eval["counts"],
            "metrics": v2_eval["metrics"],
            "source": "reports/heldout2-20261210/heldout2-evaluation.json",
            "note": "10 ca hợp lệ; A4/A5 blocked bị loại",
        },
    }

    # ---- thống kê corpus phục vụ method.md ----
    corpus_stats = {"dev": Counter(), "v1": Counter(), "v2": Counter()}
    for case in cases:
        events = read_jsonl(case["telemetry"])
        st = corpus_stats[case["set"]]
        st["cases"] += 1
        st["events"] += len(events)
        st["eid1"] += sum(1 for e in events if e.get("EventID") == 1)
        st["eid3"] += sum(1 for e in events if e.get("EventID") == 3)
        st["eid3_zero_guid"] += sum(
            1 for e in events if e.get("EventID") == 3
            and str(e.get("ProcessGuid", "")).startswith("{00000000"))
        st["in_scope_events"] += case["n_events_in_scope"]

    evaluation = {
        "generated_by": "baseline-sigma/run_baseline.py",
        "sigma_commit": SIGMA_COMMIT,
        "sigma_commit_date": SIGMA_COMMIT_DATE,
        "rules": [{
            "name": r.name, "title": r.title, "status": r.status, "level": r.level,
            "category": r.category, "condition": r.condition,
            "source_url": r.source_url, "sha256": r.sha256,
        } for r in rules],
        "scoring_scope": {
            "primary": "target-scoped (EID1 target + EID1 con trực tiếp + EID3 target)",
            "sensitivity": "whole-window (mọi event trong file)",
            "rationale": "detector.evaluate của đồ án chỉ lấy alerts trên target process_guids",
        },
        "excluded_cases": [{
            "set": c["set"], "id": c["id"], "reason": c["excluded_reason"],
            "sigma_alerted": c["sigma_alerted"], "sigma_rules": c["sigma_rules"],
        } for c in cases if c["status"] == "excluded"],
        "corpus_stats": {k: dict(v) for k, v in corpus_stats.items()},
        "per_rule_metrics": per_rule_metrics,
        "union_metrics": union_metrics,
        "union_metrics_whole_window_sensitivity": union_metrics_whole_window,
        "union_metrics_by_binary": per_binary_union,
        "project_metrics": project_metrics,
        "per_case": per_case_rows,
    }

    eval_path = OUT_DIR / "evaluation.json"
    eval_path.write_text(json.dumps(evaluation, ensure_ascii=False, indent=1), encoding="utf-8")

    # per-case JSONL
    with (OUT_DIR / "per-case.jsonl").open("w", encoding="utf-8") as stream:
        for row in per_case_rows:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")

    # per-case CSV (rule hits dạng cột 0/1)
    with (OUT_DIR / "per-case.csv").open("w", newline="", encoding="utf-8") as stream:
        fieldnames = ["set", "id", "label", "status", "excluded_reason", "binary",
                      "n_events", "n_events_in_scope", "sigma_alerted", "sigma_rules",
                      "sigma_alerted_whole_window", "sigma_rules_whole_window",
                      "project_outcome", "project_rule_ids", "target_guids",
                      "telemetry"] + rule_names
        writer = csv.DictWriter(stream, fieldnames=fieldnames)
        writer.writeheader()
        for row in per_case_rows:
            out_row = dict(row)
            hits = next(c["rule_hits"] for c in cases
                        if c["set"] == row["set"] and c["id"] == row["id"])
            for name in rule_names:
                out_row[name] = len(hits.get(name, []))
            writer.writerow(out_row)

    print(json.dumps({
        "union": union_metrics,
        "union_ww": union_metrics_whole_window,
        "by_binary": per_binary_union.get("dev"),
        "excluded": evaluation["excluded_cases"],
    }, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
