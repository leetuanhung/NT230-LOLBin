#!/usr/bin/env python3
"""Round 6: the frozen r7 detector on recorded uses of "rundll32 -sta" and "-localserver" and on a new log of normal use.

    python3 -I tools/round6.py extract raw/datasets/round6-20261224
    python3 -I tools/round6.py groups raw/datasets/round6-20261224
    python3 -I tools/round6.py score raw/datasets/round6-20261224 --output NEW.json

extract: checks each download against selection.json and keeps mshta, rundll32 and the processes they start.
groups: writes the sheet to label. Neither step runs the detector.
score: needs labels.json next to the protocol, checks every frozen hash, then runs r7 and r3 once.
The rules of the evaluation are in reports/round6-20261224/protocol.md, written before the download.
"""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import csv
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import ntpath
from pathlib import Path
import re
import sys
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from detector.detect import _arguments
from nextron_baseline import CHUNK, WANTED, is_target, read_chunks
from round5 import flatten, groups, pattern, read_xml, score_source, seen_patterns, tally, targets
from score_external_attacks import binary_of

REPORT = ROOT / "reports/round6-20261224"
NORMAL = "R6-NORMAL"
# Written apart from the rule: a switch before the module is allowed, then the switch and what it loads.
SWITCH = re.compile(r'^(?:/[a-z]\s+)*[-/](sta\w*|localserver)\s+"?\{?([^\s"}]+)', re.IGNORECASE)


# --- reading ---------------------------------------------------------------

def read_csv(path):
    """Sysmon rows saved as CSV. One column holds the original event as XML, and only that column is read."""
    csv.field_size_limit(1 << 26)
    kept, ids, damaged = [], Counter(), 0
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as stream:
        for row in csv.reader(stream):
            xml = next((cell.strip() for cell in row if cell.lstrip().startswith("<Event")), "")
            if "Microsoft-Windows-Sysmon" not in xml:
                continue
            try:
                event = flatten(xml)
            except (ElementTree.ParseError, ValueError):  # counted, not guessed at
                damaged += 1
                continue
            ids[event["EventID"]] += 1
            if event["EventID"] in WANTED and is_target(event):
                kept.append(event)
    return kept, {"event_ids": {str(k): v for k, v in sorted(ids.items())}, "damaged": damaged}


def read_evtx(path, step=100):
    first = range(0, path.stat().st_size // CHUNK + 1, step)
    with ProcessPoolExecutor(6) as pool:
        parts = list(pool.map(read_chunks, [path] * len(first), first, [i + step for i in first]))
    hours, start = set().union(*(p[3] for p in parts)), datetime(1601, 1, 1, tzinfo=timezone.utc)
    return [e for p in parts for e in p[0]], {
        "records": sum(p[1] for p in parts), "damaged": sum(p[2] for p in parts), "active_hours": len(hours),
        "active_days": len({h // 24 for h in hours}), "first_hour": str(start + timedelta(hours=min(hours))),
        "last_hour": str(start + timedelta(hours=max(hours)))}


def extract(folder, item):
    path = folder / item["id"] / ntpath.basename(item["path"])
    data = path.read_bytes()
    if len(data) != item["size"] or hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != item["git_blob"]:
        raise ValueError(f"{path.name}: size or Git blob hash differs from selection.json")
    events, facts = {"csv": read_csv, "xml_gz": read_xml, "evtx": read_evtx}[item["kind"]](path)
    unique = {json.dumps(e, ensure_ascii=False, sort_keys=True): e for e in events}
    (folder / f"{item['id']}.jsonl").write_text("".join(line + "\n" for line in unique), encoding="utf-8")
    facts = {"sha256": hashlib.sha256(data).hexdigest(), **facts, "duplicates": len(events) - len(unique),
             "kept": {str(k): v for k, v in sorted(Counter(e["EventID"] for e in unique.values()).items())},
             "targets": dict(Counter(binary_of(e) for e in unique.values() if e["EventID"] == 1 and binary_of(e)))}
    (folder / f"{item['id']}.facts.json").write_text(json.dumps(facts, indent=1) + "\n", encoding="utf-8")
    return facts


# --- scoring -----------------------------------------------------------------

def frozen_r3():
    folder = ROOT / "evaluation/detector-26-rules-r3/detector"
    spec = importlib.util.spec_from_file_location("frozen_r3", folder / "__init__.py", submodule_search_locations=[str(folder)])
    sys.modules["frozen_r3"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sys.modules["frozen_r3"])
    return importlib.import_module("frozen_r3.detect").detect


def com_calls(rows):
    """Every recorded use of the two switches, with the level R17 gave it and the level it was written to give."""
    found = []
    for r in rows:
        call = SWITCH.match(_arguments(r["command"])) if r["binary"] == "rundll32" else None
        if call:
            given = "alert" if "R17" in r["rules"] else "low" if "R17" in r["low"] else None
            expected = "low" if call[1].casefold() == "localserver" else "alert"
            found.append({"source": r["source"], "label": r["label"], "switch": call[1], "server": call[2],
                          "parent": ntpath.basename(r["parent"]).casefold(), "R17": given, "expected": expected,
                          "as_expected": given == expected, "other_rules": [x for x in r["rules"] if x != "R17"]})
    return found


def false_alerts(rows, seen):
    chosen = [r for r in rows if r["source"] == NORMAL and r["label"] == "benign"]
    views = {"all": chosen, **{b: [r for r in chosen if r["binary"] == b] for b in ("mshta", "rundll32")},
             "not_seen_before": [r for r in chosen if r["pattern"] not in seen]}
    report = {view: {name: tally(some, unit, False, field) for name, unit, field in (
        ("ways", ("pattern",), "rules"), ("ways_r3", ("pattern",), "rules_r3"),
        ("processes", ("source", "host", "guid"), "rules"), ("processes_r3", ("source", "host", "guid"), "rules_r3"))}
        for view, some in views.items()}
    count = lambda field, some: dict(Counter(x for r in some for x in r[field]).most_common())
    return {**report, "rules": count("rules", chosen), "rules_r3": count("rules_r3", chosen),
            "low_only": count("low", [r for r in chosen if not r["rules"]])}


def score(folder, selection):
    for line in (REPORT / "freeze.txt").read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"{name} changed after the freeze")
    labels = json.loads((REPORT / "labels.json").read_text(encoding="utf-8"))
    missing = [(item["id"], way) for item in selection for e in targets(folder, item)[1]
               if (way := pattern(binary_of(e), e["CommandLine"])) not in labels["patterns"].get(item["id"], {})
               and e["ProcessGuid"] not in labels["processes"]]
    if missing:
        raise ValueError(f"{len(missing)} processes have no label, for example {missing[0]}")
    earlier = json.loads((REPORT.parent / "round5-20261224/labels.json").read_text(encoding="utf-8"))["patterns"]
    seen, rows, sources, old = seen_patterns() | {way for ways in earlier.values() for way in ways}, [], {}, frozen_r3()
    for item in selection:
        found, sources[item["id"]] = score_source(folder, item, labels, old)
        rows += [{**{k: v for k, v in r.items() if k != "rules_r2"}, "rules_r3": r["rules_r2"]} for r in found]
    with (folder / "scored.jsonl").open("x", encoding="utf-8") as stream:  # commands stay local
        stream.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    ways = {}
    for r in rows:
        ways.setdefault((r["source"], r["label"], r["pattern"]), []).append(r)
    return {"summary": {"com_switches": com_calls(rows), "normal_use": false_alerts(rows, seen),
                        "labels": {s: dict(Counter(r["label"] for r in rows if r["source"] == s)) for s in sources}},
            "sources": sources, "patterns": [
        {"source": source, "label": label, "pattern": way, "seen_before": way in seen, "processes": len(some),
         "alerted": sum(bool(r["rules"]) for r in some), "alerted_r3": sum(bool(r["rules_r3"]) for r in some),
         "rules": sorted({x for r in some for x in r["rules"]}), "rules_r3": sorted({x for r in some for x in r["rules_r3"]}),
         "low": sorted({x for r in some for x in r["low"]})} for (source, label, way), some in sorted(ways.items())]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("extract", "groups", "score"))
    parser.add_argument("folder", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error(f"{args.output} already exists")
    selection = json.loads((REPORT / "selection.json").read_text(encoding="utf-8"))
    if args.action == "extract":
        result = {item["id"]: extract(args.folder, item) for item in selection}
    else:
        result = {"groups": groups, "score": score}[args.action](args.folder, selection)
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=1)
            stream.write("\n")
    print(json.dumps(result.get("summary", result), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
