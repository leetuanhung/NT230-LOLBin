#!/usr/bin/env python3
"""What the current detector keeps when less Sysmon telemetry is collected.

Post-hoc analysis of labelled public attack logs and the eight controlled variants.
Every log was already scored, so this describes a trade-off; it is not a new recall result.

    python3 tools/measure_tradeoff.py --output reports/tradeoff-20261220/evaluation.json
"""
import argparse
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from detector.detect import _key, detect
from tools.score_external_attacks import ROOT, binary_of, chain, read_case

BATCHES = {"external-attacks-20261219": None, "external-attacks2-20261219": None,
           "round2-20261219": None, "round3-20261219": None}
LEVELS = {"1": (1,), "1+3": (1, 3), "1+3+7+11": (1, 3, 7, 11)}


def alerts_for(events, guids):
    related = chain([e for e in events if e["EventID"] == 1], guids)
    return sorted({a["rule_id"] for item in detect(events) if _key(item) in related for a in item["alerts"]})


def measure(job):
    batch, case, abuse = job
    events = read_case(ROOT / "raw/datasets" / batch, case["id"])
    targets = {e["ProcessGuid"] for e in events if e["EventID"] == 1 and binary_of(e)
               and (abuse is None or e["ProcessGuid"] in abuse)}
    return {"batch": batch, "id": case["id"],
            "records": {str(i): sum(e["EventID"] == i for e in events) for i in (1, 3, 7, 11)},
            "rules": {name: alerts_for([e for e in events if e["EventID"] in ids], targets) for name, ids in LEVELS.items()}}


def variants():
    manifest = json.loads((ROOT / "evaluation/baseline-76-v1/manifest.json").read_text(encoding="utf-8"))
    rows = []
    for case in manifest["cases"]:
        if not case["id"].startswith("VAR-"):
            continue
        events = [json.loads(x) for x in (ROOT / case["path"]).read_text(encoding="utf-8-sig").splitlines() if x.strip()]
        found = detect(events)
        rows.append({"id": case["id"], "binary": case["binary"],
                     "alerts": sorted({f'{a["rule_id"]}:{a["level"]}' for i in found for a in i["alerts"]})})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    jobs = []
    for batch in BATCHES:
        folder = ROOT / "reports" / batch
        scored = json.loads((folder / "evaluation.json").read_text(encoding="utf-8"))["cases"]
        named = folder / "labels.json"
        labels = json.loads(named.read_text(encoding="utf-8")) if named.exists() else None
        for case in scored:
            if case["outcome"] != "excluded":
                jobs.append((batch, case, labels and {x["guid"] for x in labels[case["id"]] if x["label"] == "abuse"}))
    with ProcessPoolExecutor(4) as pool:
        rows = list(pool.map(measure, jobs))
    total = {i: sum(r["records"][i] for r in rows) for i in ("1", "3", "7", "11")}
    everything = sum(total.values())
    report = {"note": "post-hoc, on data already seen", "cases": len(rows), "records": total, "levels": {
        name: {"detected": sum(bool(r["rules"][name]) for r in rows),
               "two_or_more_rules": sum(len(r["rules"][name]) > 1 for r in rows),
               "record_share": sum(total[str(i)] for i in ids) / everything} for name, ids in LEVELS.items()},
        "variants": variants(), "rows": rows}
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=1)
        stream.write("\n")
    print(json.dumps({k: report[k] for k in ("cases", "records", "levels", "variants")}, indent=1))
    for r in rows:
        if r["rules"]["1"] != r["rules"]["1+3+7+11"] or not r["rules"]["1+3+7+11"]:
            print(r["batch"][:17], r["id"], r["rules"])


if __name__ == "__main__":
    main()
