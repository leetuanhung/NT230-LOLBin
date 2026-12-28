#!/usr/bin/env python3
"""One table for the working-tree detector on every labelled set, next to the frozen 26-rule version.

    python3 tools/scoreboard.py [--output NEW.json]

Every set here was already seen while the rules were written: use it to compare two versions,
never as a new recall or false-positive result. Attack and benign cases come from different
sources, so no precision or F1 is computed. Exits 1 if an attack case that the frozen version
detects is lost. Raw logs are kept locally; missing sets are listed and skipped.
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from compare_dns_evidence import frozen_detect
from detector.detect import _key, detect, read_jsonl
from detector.evaluate import read_jsonl_results
from evaluate_current_detector import JOURNALS, SETS, wilson
from round5 import score_source
from score_external_attacks import binary_of, read_case
from score_heldout import chain, stream_alerts

PUBLIC = ("external-attacks-20261219", "external-attacks2-20261219", "round2-20261219", "round3-20261219",
          "round4-20261224")
COLLECTED = {"benign-v3": ("raw/heldout3-20261219", "tools/heldout3/benign.json"),
             "benign-v4": ("raw/heldout4-20261219", "tools/heldout4/benign.json"),
             "benign-v5": ("raw/heldout5-20261219", "tools/heldout5/benign.json")}
NEXTRON = "raw/datasets/nextron-v0.8.5"
ROUND5 = "round5-20261224"  # counted by way of calling, so it is kept out of the case totals
ROUND6 = "round6-20261224"
ROUND7 = "round7-20261224"
ROUND8 = "round8-20261225"
PATTERN_ROUNDS = (ROUND5, ROUND6, ROUND7, ROUND8)
SEEN_PATTERN_ROUNDS = (ROUND5, ROUND6)
UNSEEN_PATTERN_ROUNDS = (ROUND7, ROUND8)
IN_ATTACK_LOGS, ON_CLEAN_MACHINES = "tiến trình lành trong log tấn công", "tiến trình lành trên máy Nextron"
LARGE = 200_000_000  # logs above this size are read two at a time to limit memory
RULES = [f"M{i}" for i in range(1, 11)] + [f"R{i}" for i in range(1, 18)]


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def collect(results, keys):
    """Rules that alert on the chosen processes, and rules that only left a low signal."""
    rows = [r for r in results if _key(r) in keys]
    alerts = {a["rule_id"] for r in rows for a in r["alerts"]}
    return sorted(alerts), sorted({a["rule_id"] for r in rows for a in r.get("low_signals", [])} - alerts)


def make_row(name, case_id, attack, binaries, group, new, old, keys, stream_ok=True):
    rules, low = collect(new, keys)
    return {"set": name, "id": case_id, "attack": attack, "binaries": sorted(binaries), "group": group,
            "rules": rules, "low": low, "frozen_rules": collect(old, keys)[0], "stream_ok": stream_ok}


def stream_matches(events, results):
    return stream_alerts(events) == {(_key(r), a["rule_id"]): a["level"] for r in results for a in r["alerts"]}


def score_public(batch, case_id, abuse, benign):
    events = read_case(ROOT / "raw/datasets" / batch, case_id)
    new, old = detect(events), frozen_detect()(events)
    targets = [e for e in events if e["EventID"] == 1 and binary_of(e) and (abuse is None or e["ProcessGuid"] in abuse)]
    rows = [make_row(batch, case_id, True, {binary_of(e) for e in targets}, None, new, old,
                     chain(events, {e["ProcessGuid"] for e in targets}), stream_matches(events, new))] if targets else []
    return rows + process_rows(IN_ATTACK_LOGS, case_id, [e for e in events if e["ProcessGuid"] in benign], new, old)


def process_rows(name, case_id, events, new, old):
    """One row for each real mshta or rundll32 process, without its descendants."""
    return [make_row(name, case_id, False, {binary_of(e)}, None, new, old, {_key(e)})
            for e in events if e["EventID"] == 1 and binary_of(e)]


def score_nextron(name):
    events = read_jsonl(ROOT / NEXTRON / f"{name}.jsonl")
    return process_rows(ON_CLEAN_MACHINES, name, events, detect(events), frozen_detect()(events))


def score_collected(name, folder, group):
    journal = load(Path(folder) / "journal.json")
    if journal["run_status"] != "success" or journal["telemetry_status"] != "complete":
        return []
    events = read_jsonl(Path(folder) / f"{journal['run_id']}-sysmon.jsonl")
    new = detect(events)
    return [make_row(name, journal["run_id"], journal["label"] == "simulated_abuse", {journal["binary"]}, group, new,
                     frozen_detect()(events), chain(events, set(journal["process_guids"])), stream_matches(events, new))]


def score_journal(name):
    new, old = {}, {}
    for folder in SETS[name]:
        for path in sorted((ROOT / folder).rglob("*sysmon.jsonl")):
            events = read_jsonl(path)
            for found, detector in ((new, detect), (old, frozen_detect())):
                for result in detector(events):
                    found.setdefault(_key(result), result)
    rows = []
    for run in read_jsonl_results(ROOT / JOURNALS[name]):
        keys = {(run["Computer"].casefold(), g.casefold()) for g in run["process_guids"]}
        if run["run_status"] == "success" and run["telemetry_status"] == "complete" and keys <= new.keys():
            rows.append(make_row(name, run["run_id"], run["label"] == "simulated_abuse",
                                 {b for b in map(binary_of, (new[k] for k in keys)) if b}, None, new.values(), old.values(), keys))
    return rows


def score_development(case):
    events = read_jsonl(ROOT / case["path"])
    targets = [events[i] for i in case["target_event_indices"]]
    attack = case["label"] == "simulated_abuse"
    keys = chain(events, {e["ProcessGuid"] for e in targets}) if attack else {_key(e) for e in targets}
    new = detect(events)
    return [make_row("development-76", case["id"], attack, {case["binary"]}, None, new, frozen_detect()(events), keys,
                     stream_matches(events, new))]


def selection_items(round_name):
    data = load(ROOT / "reports" / round_name / "selection.json")
    return data if isinstance(data, list) else data["items"]


def score_pattern_round(round_name, source):
    """One row for each labelled process of one source in rounds 5-8."""
    report = ROOT / "reports" / round_name
    item = next(i for i in selection_items(round_name) if i["id"] == source)
    found, facts = score_source(ROOT / "raw/datasets" / round_name, item, load(report / "labels.json"), frozen_detect())
    return [{"set": round_name, "source": source, "id": f"{source} {r['pattern']} {r['guid']}", "way": r["pattern"],
             "attack": r["label"] == "abuse", "binaries": [r["binary"]], "group": None, "rules": r["rules"],
             "low": r["low"], "frozen_rules": r["rules_r2"],
             "stream_ok": facts["stream_matches_offline"] is not False} for r in found if r["label"] != "unclear"]


def score_round5(source):
    """One row for each labelled process of one round 5 source."""
    return score_pattern_round(ROUND5, source)


def jobs():
    """(function, arguments) for every case whose raw log is present, and the sets that are missing."""
    work, missing = [], []
    for case in load(ROOT / "evaluation/baseline-76-v1/manifest.json")["cases"]:
        work.append((score_development, (case,)))
    for name, folders in SETS.items():
        (work if all((ROOT / f).is_dir() for f in folders) else missing).append((score_journal, (name,)))
    for name, (folder, cases) in COLLECTED.items():
        groups = {c["id"]: c.get("group") for c in load(ROOT / cases)}
        found = sorted((ROOT / folder).glob("*/journal.json"))
        work += [(score_collected, (name, str(p.parent), groups.get(p.parent.name))) for p in found]
        if not found:
            missing.append((score_collected, (name,)))
    machines = sorted((ROOT / NEXTRON).glob("nextron_*.jsonl"))
    work += [(score_nextron, (p.stem,)) for p in machines]
    if not machines:
        missing.append((score_nextron, (NEXTRON,)))
    for round_name in PATTERN_ROUNDS:
        for item in selection_items(round_name):
            present = (ROOT / "raw/datasets" / round_name / f"{item['id']}.jsonl").exists()
            (work if present else missing).append((score_pattern_round, (round_name, item["id"])))
    for batch in PUBLIC:
        if not (ROOT / "raw/datasets" / batch).is_dir():
            missing.append((score_public, (batch,)))
            continue
        report = ROOT / "reports" / batch
        labels = load(report / "labels.json") if (report / "labels.json").exists() else None
        for case in load(report / "evaluation.json")["cases"]:
            marked = {kind: {x["guid"] for x in (labels or {}).get(case["id"], []) if x["label"] == kind}
                      for kind in ("abuse", "benign")}
            if case["outcome"] == "excluded":
                if not marked["benign"]:
                    continue
                marked["abuse"] = set()  # excluded as an attack case, for example a duplicate
            work.append((score_public, (batch, case["id"], marked["abuse"] if labels else None, marked["benign"])))
    return work, [arguments[0] for _, arguments in missing]


def run(job):
    function, arguments = job
    return function(*arguments)


def is_large(job):
    log = ROOT / "raw/datasets" / str(job[1][0]) / f"{job[1][1]}.log" if job[0] is score_public else None
    return bool(log and log.exists() and log.stat().st_size > LARGE)


def rate(rows):
    hits = sum(bool(r["rules"]) for r in rows)
    return {"alerted": hits, "total": len(rows), "rate": hits / len(rows) if rows else None,
            "wilson_95": wilson(hits, len(rows)), "frozen_alerted": sum(bool(r["frozen_rules"]) for r in rows)}


def split(rows, key):
    names = sorted({name for r in rows for name in key(r)})
    return {name: rate([r for r in rows if name in key(r)]) for name in names}


def by_way(rows):
    """An attack way counts when all its processes alert, a benign way when any does, as in the round 5 protocol."""
    ways = defaultdict(list)
    for r in rows:
        ways[r["way"]].append(r)
    count = lambda field: sum((all if some[0]["attack"] else any)(r[field] for r in some) for some in ways.values())
    hits = count("rules")
    return {"alerted": hits, "total": len(ways), "wilson_95": wilson(hits, len(ways)),
            "frozen_alerted": count("frozen_rules"), "processes": rate(rows)}


def group_patterns(rows, only_missed=False):
    grouped = defaultdict(list)
    for r in rows:
        grouped[r["set"], r.get("source", r["set"]), r["way"]].append(r)
    out = []
    for (round_name, source, way), some in sorted(grouped.items()):
        if only_missed:
            missed = sum(not r["rules"] for r in some)
            if missed:
                out.append({"set": round_name, "source": source, "way": way, "missed": missed, "total": len(some),
                            "low": sorted({x for r in some if not r["rules"] for x in r["low"]})})
        else:
            alerted = sum(bool(r["rules"]) for r in some)
            if alerted:
                out.append({"set": round_name, "source": source, "way": way, "alerted": alerted, "total": len(some),
                            "rules": sorted({x for r in some for x in r["rules"]})})
    return out


def summarize(rows):
    pattern_rows = [r for r in rows if r["set"] in PATTERN_ROUNDS]
    case_rows = [r for r in rows if r["set"] not in PATTERN_ROUNDS]
    abuse5, benign5 = ([r for r in pattern_rows if r["set"] == ROUND5 and r["attack"] == kind] for kind in (True, False))
    p_abuse, p_benign = ([r for r in pattern_rows if r["attack"] == kind] for kind in (True, False))
    seen_abuse = [r for r in p_abuse if r["set"] in SEEN_PATTERN_ROUNDS]
    seen_benign = [r for r in p_benign if r["set"] in SEEN_PATTERN_ROUNDS]
    unseen_abuse = [r for r in p_abuse if r["set"] in UNSEEN_PATTERN_ROUNDS]
    unseen_benign = [r for r in p_benign if r["set"] in UNSEEN_PATTERN_ROUNDS]
    attack, benign = [r for r in case_rows if r["attack"]], [r for r in case_rows if not r["attack"]]
    cases = [r for r in benign if r["set"] not in (IN_ATTACK_LOGS, ON_CLEAN_MACHINES)]
    processes = [r for r in benign if r["set"] in (IN_ATTACK_LOGS, ON_CLEAN_MACHINES)]
    count = lambda part, test: sum(map(test, part))
    rules = {rule: {
        "attack": count(attack, lambda r: rule in r["rules"]), "attack_only_rule": count(attack, lambda r: r["rules"] == [rule]),
        "benign": count(cases, lambda r: rule in r["rules"]), "benign_only_rule": count(cases, lambda r: r["rules"] == [rule]),
        "benign_processes": count(processes, lambda r: rule in r["rules"]),
        "low_attack": count(attack, lambda r: rule in r["low"]), "low_benign": count(cases, lambda r: rule in r["low"]),
    } for rule in RULES}
    rules_all = {rule: {
        "dev_cases_attack": rules[rule]["attack"],
        "dev_cases_attack_only": rules[rule]["attack_only_rule"],
        "dev_cases_benign": rules[rule]["benign"],
        "dev_cases_benign_only": rules[rule]["benign_only_rule"],
        "dev_real_benign_procs": rules[rule]["benign_processes"],
        "seen_r5_r6_abuse_procs": count(seen_abuse, lambda r: rule in r["rules"]),
        "seen_r5_r6_abuse_only": count(seen_abuse, lambda r: r["rules"] == [rule]),
        "seen_r5_r6_benign_procs": count(seen_benign, lambda r: rule in r["rules"]),
        "unseen_r7_r8_abuse_procs": count(unseen_abuse, lambda r: rule in r["rules"]),
        "unseen_r7_r8_abuse_only": count(unseen_abuse, lambda r: r["rules"] == [rule]),
        "unseen_r7_r8_benign_procs": count(unseen_benign, lambda r: rule in r["rules"]),
        "low_dev_attack": rules[rule]["low_attack"],
        "low_dev_benign": rules[rule]["low_benign"],
        "low_r5_r8_abuse": count(p_abuse, lambda r: rule in r["low"]),
        "low_r5_r8_benign": count(p_benign, lambda r: rule in r["low"]),
    } for rule in RULES}
    pattern_rounds = {
        round_name: {
            "seen_in_dev": round_name in SEEN_PATTERN_ROUNDS,
            "attack": by_way([r for r in p_abuse if r["set"] == round_name]),
            "benign": by_way([r for r in p_benign if r["set"] == round_name]),
        }
        for round_name in PATTERN_ROUNDS
    }
    pattern_rounds["seen_r5_r6"] = {"seen_in_dev": True, "attack": by_way(seen_abuse), "benign": by_way(seen_benign)}
    pattern_rounds["unseen_r7_r8"] = {"seen_in_dev": False, "attack": by_way(unseen_abuse), "benign": by_way(unseen_benign)}
    pattern_rounds["all_r5_r8"] = {"seen_in_dev": None, "attack": by_way(p_abuse), "benign": by_way(p_benign)}
    changed = lambda part, before, after: sorted({f"{r['set']}/{r['id']}" for r in part
                                                  if bool(r["frozen_rules"]) == before and bool(r["rules"]) == after})
    return {
        "note": "VM and rounds 1-6 were already seen while writing rules; rounds 7-8 are unseen for r8. Compare versions only; never compute precision/F1.",
        "attack": {"all": rate(attack), "by_set": split(attack, lambda r: [r["set"]]), "by_binary": split(attack, lambda r: r["binaries"])},
        "benign": {"all": rate(cases), "by_set": split(benign, lambda r: [r["set"]]),  # real processes are listed but not counted as cases
                   "by_group": split([r for r in cases if r["group"]], lambda r: [r["group"]])},
        "round5": {"attack": by_way(abuse5), "benign": by_way(benign5)},
        "pattern_rounds": pattern_rounds,
        "rules": rules,
        "rules_all": rules_all,
        "attack_lost": changed(attack + p_abuse, True, False), "attack_gained": changed(attack, False, True),
        "false_positives_fixed": changed(benign, True, False), "false_positives_new": changed(benign + p_benign, False, True),
        "attack_missed": [f"{r['set']}/{r['id']}" for r in attack if not r["rules"]],
        "false_positives": {f"{r['set']}/{r['id']}": r["rules"] for r in benign if r["rules"]},
        "pattern_attack_missed": group_patterns(p_abuse, only_missed=True),
        "pattern_false_positives": group_patterns(p_benign, only_missed=False),
        "stream_mismatches": [f"{r['set']}/{r['id']}" for r in case_rows + pattern_rows if not r["stream_ok"]],
    }


def show(report):
    def line(name, row):
        low, high = row["wilson_95"]
        print(f"  {name:<36}{row['alerted']:>4}/{row['total']:<5}{row['rate']:>7.1%}   {low:.1%}–{high:.1%}"
              f"   bản khóa {row['frozen_alerted']}")
    def way_line(label, row):
        ci = row["wilson_95"]
        ci_text = f"{ci[0]:.1%}–{ci[1]:.1%}" if ci else "–"
        print(f"  {label:<36}{row['alerted']:>4}/{row['total']:<5} ({ci_text:<13}) bản khóa {row['frozen_alerted']}"
              f"   tiến trình {row['processes']['alerted']}/{row['processes']['total']}, bản khóa {row['processes']['frozen_alerted']}")
    print("TỔNG HỢP: tách riêng dữ liệu đã dùng sửa rule (VM + Vòng 1–6) và chưa dùng sửa rule cho r8 (Vòng 7–8).\n")
    for title, part in (("Nhóm ca/file đã biết — Tấn công: số ca bắt được", report["attack"]),
                        ("Nhóm ca/file đã biết — Lành tính: số ca báo nhầm", report["benign"])):
        print(title)
        line("tất cả", part["all"])
        for view in ("by_set", "by_binary", "by_group"):
            for name, row in part.get(view, {}).items():
                line(name, row)
        print()
    print("Vòng 5–8 (tính theo mẫu lệnh, không cộng vào bảng ca/file trên)")
    pr = report["pattern_rounds"]
    for key, title in (
        (ROUND5, "Vòng 5 (đã dùng sửa rule)"),
        (ROUND6, "Vòng 6 (đã dùng sửa rule)"),
        ("seen_r5_r6", "Gộp đã dùng sửa rule (Vòng 5–6)"),
        (ROUND7, "Vòng 7 (chưa dùng sửa rule)"),
        (ROUND8, "Vòng 8 (chưa dùng sửa rule)"),
        ("unseen_r7_r8", "Gộp chưa dùng sửa rule (Vòng 7–8)"),
        ("all_r5_r8", "Gộp tham khảo quy mô (Vòng 5–8)"),
    ):
        print(f" [{title}]")
        way_line("lạm dụng, bắt hết", pr[key]["attack"])
        way_line("lành tính, bị báo", pr[key]["benign"])
    print()
    print("Rule   DevAttack(only)  DevBenign(only)  RealBen   R5-6Ab(only)/Ben   R7-8Ab(only)/Ben   Low(Dev A/B | R5-8 A/B)")
    for rule in RULES:
        r = report["rules_all"][rule]
        print(f"{rule:<5}{r['dev_cases_attack']:>6} ({r['dev_cases_attack_only']:>2}){r['dev_cases_benign']:>12} ({r['dev_cases_benign_only']:>2})"
              f"{r['dev_real_benign_procs']:>9}   {r['seen_r5_r6_abuse_procs']:>5} ({r['seen_r5_r6_abuse_only']:>2})/{r['seen_r5_r6_benign_procs']:<3}"
              f"   {r['unseen_r7_r8_abuse_procs']:>5} ({r['unseen_r7_r8_abuse_only']:>2})/{r['unseen_r7_r8_benign_procs']:<3}"
              f"   {r['low_dev_attack']:>3}/{r['low_dev_benign']:<3} | {r['low_r5_r8_abuse']:>3}/{r['low_r5_r8_benign']:<3}")
    print()
    for title, name in (("Ca tấn công MẤT", "attack_lost"), ("Ca tấn công bắt thêm", "attack_gained"),
                        ("Hết báo nhầm", "false_positives_fixed"), ("Báo nhầm mới", "false_positives_new"),
                        ("Còn bỏ sót (ca/file)", "attack_missed"), ("Luồng khác ngoại tuyến", "stream_mismatches")):
        print(f"{title}: {', '.join(report[name]) or 'không có'}")
    print(f"Còn bỏ sót (Vòng 5–8, theo mẫu lệnh): {len(report['pattern_attack_missed'])} nhóm")
    print(f"Còn báo nhầm (Vòng 5–8, theo mẫu lệnh): {len(report['pattern_false_positives'])} nhóm")
    print("Còn báo nhầm (ca/file):")
    for name, rules in report["false_positives"].items():
        print(f"  {name}: {', '.join(rules)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error(f"{args.output} already exists")
    work, missing = jobs()
    large, small = [j for j in work if is_large(j)], [j for j in work if not is_large(j)]
    rows = []
    for part, workers in ((small, min(6, max(1, (os.cpu_count() or 2) - 2))), (large, 2)):
        with ProcessPoolExecutor(workers) as pool:
            rows += [row for found in pool.map(run, part) for row in found]
    report = {**summarize(rows), "sets_missing": missing}
    show(report)
    if missing:
        print("Thiếu log thô, chưa chấm:", ", ".join(missing))
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump({**report, "cases": rows}, stream, ensure_ascii=False, indent=1)
            stream.write("\n")
    return 1 if report["attack_lost"] or report["stream_mismatches"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
