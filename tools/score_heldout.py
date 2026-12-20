"""Score collected cases with the working-tree detector.

Run: python3 tools/score_heldout.py raw/heldout3-20261219 --freeze FREEZE.txt --output NEW.json
Each case folder holds journal.json and <id>-sysmon.jsonl from scenario_runner.py.
A case alerts when the target process or any descendant alerts, for both labels.
Blocked cases are excluded and listed. Offline and stream results are compared.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from detector.detect import _key, detect, read_jsonl
from detector.stream import StreamDetector
from evaluate_current_detector import wilson


def chain(events, guids):
    """Target processes and every descendant seen in the capture."""
    processes = [e for e in events if int(e["EventID"]) == 1]
    found = {_key(e) for e in processes if e["ProcessGuid"] in guids}
    while True:
        more = {_key(e) for e in processes if _key(e, "ParentProcessGuid") in found} - found
        if not more:
            return found
        found |= more


def stream_alerts(events):
    engine, active = StreamDetector(max_records=200000), {}
    for event in sorted(events, key=lambda e: e["UtcTime"]):
        for change in engine.ingest([event]):
            name = (_key(change), change["rule_id"])
            active.pop(name, None)
            if change["action"] == "upsert":
                active[name] = change["alert"]["level"]
    return active


def score(folder):
    journal = json.loads((folder / "journal.json").read_text(encoding="utf-8"))
    row = {"run_id": journal["run_id"], "label": journal["label"], "binary": journal["binary"],
           "description": journal.get("description", ""), "event_ids": journal.get("event_ids", {})}
    if journal["run_status"] != "success" or journal["telemetry_status"] != "complete":
        return {**row, "outcome": "excluded", "reason": journal.get("problem") or (
            "target process missing" if journal["telemetry_status"] != "complete" else "evidence missing")}
    events = read_jsonl(folder / f"{journal['run_id']}-sysmon.jsonl")
    results = detect(events)
    targets = chain(events, set(journal["process_guids"]))
    alerts = [(item, a) for item in results if _key(item) in targets for a in item["alerts"]]
    offline = {(_key(item), a["rule_id"]): a["level"] for item in results for a in item["alerts"]}
    attack = journal["label"] == "simulated_abuse"
    outcome = ("TP" if attack else "FP") if alerts else ("FN" if attack else "TN")
    return {**row, "outcome": outcome, "rule_ids": sorted({a["rule_id"] for _, a in alerts}),
            "reasons": sorted({f"{a['rule_id']}: {a['match_reason']}" for _, a in alerts}),
            "stream_matches_offline": stream_alerts(events) == offline}


def summarize(rows):
    c = {name: sum(r["outcome"] == name for r in rows) for name in ("TP", "FP", "TN", "FN", "excluded")}
    positives, negatives, alerted = c["TP"] + c["FN"], c["FP"] + c["TN"], c["TP"] + c["FP"]
    return {"counts": c, "recall": c["TP"] / positives if positives else None,
            "precision": c["TP"] / alerted if positives and alerted else None,
            "fpr": c["FP"] / negatives if negatives else None,
            "wilson_95": {"recall": wilson(c["TP"], positives), "fpr": wilson(c["FP"], negatives)}}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--freeze", type=Path, help="Refuse to score if a listed file changed")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.freeze:
        for line in args.freeze.read_text(encoding="utf-8").splitlines():
            digest, _, name = line.partition("  ")
            if len(digest) == 64 and name.startswith("detector/"):
                if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
                    parser.error(f"{name} changed after the freeze; this is no longer a held-out result")
    rows = [score(path.parent) for path in sorted(args.folder.glob("*/journal.json"))]
    report = {"all": summarize(rows), "by_binary": {b: summarize([r for r in rows if r["binary"] == b])
                                                    for b in sorted({r["binary"] for r in rows})}, "cases": rows}
    print(json.dumps({k: report[k] for k in ("all", "by_binary")}, indent=1))
    for r in rows:
        if r["outcome"] in {"FP", "FN", "excluded"}:
            print(r["outcome"], r["run_id"], r["description"], r.get("reasons", r.get("reason")))
    mismatches = [r["run_id"] for r in rows if r.get("stream_matches_offline") is False]
    print("stream mismatches:", mismatches or "none")
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")


if __name__ == "__main__":
    main()
