"""Score the working-tree detector on the December held-out and benign sets.

Run: python3 tools/evaluate_current_detector.py [--output NEW.json]
Read-only. The 76 development captures are scored by tools/benchmark_stream.py.
"""

import argparse
import hashlib
import json
import math
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from detector.detect import detect, read_jsonl
from detector.evaluate import evaluate, read_jsonl_results

SETS = {
    "heldout-v1": ("raw/heldout-20261210", "raw/heldout-20261210-rerun"),
    "heldout-v2": ("raw/heldout2-20261210",),
    "benign-expansion": ("raw/benign-expansion-20261210",),
}
JOURNALS = {
    "heldout-v1": "reports/upgrade-20261210/heldout-11-journal.jsonl",
    "heldout-v2": "reports/heldout2-20261210/all-journal-12.jsonl",
    "benign-expansion": "reports/benign-expansion-20261210/all-journal.jsonl",
}


def wilson(hits, total, z=1.959963984540054):
    if not total:
        return None
    rate, scale = hits / total, 1 + z * z / total
    centre = (rate + z * z / (2 * total)) / scale
    half = z * math.sqrt(rate * (1 - rate) / total + z * z / (4 * total * total)) / scale
    return [round(max(0, centre - half), 4), round(min(1, centre + half), 4)]


def score(name):
    journal = read_jsonl_results(ROOT / JOURNALS[name])
    wanted = {(r["Computer"].casefold(), g.casefold()) for r in journal for g in r["process_guids"]}
    results = {}
    for folder in SETS[name]:
        for path in sorted((ROOT / folder).rglob("*sysmon.jsonl")):
            for row in detect(read_jsonl(path)):
                key = (row["Computer"].casefold(), row["ProcessGuid"].casefold())
                if key in wanted:
                    results.setdefault(key, row)
    report = evaluate(list(results.values()), journal)
    c = report["counts"]
    report["wilson_95"] = {"recall": wilson(c["TP"], c["TP"] + c["FN"]),
                           "fpr": wilson(c["FP"], c["FP"] + c["TN"])}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = {
        "detector_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                            for p in sorted((ROOT / "detector").glob("*.py"))},
        "sets": {name: score(name) for name in SETS},
    }
    for name, row in report["sets"].items():
        print(name, row["counts"], "excluded", row["excluded_runs"], row["wilson_95"])
        for run in row["runs"]:
            if run["outcome"] in {"FP", "FN"}:
                print("  ", run["outcome"], run["run_id"], run["rule_ids"])
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")


if __name__ == "__main__":
    main()
