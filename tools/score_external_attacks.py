"""Score public attack telemetry with the frozen detector (recall only).

Run: python3 tools/score_external_attacks.py raw/datasets/external-attacks-20261219 \
       --report reports/external-attacks-20261219 [--output NEW.json]
Input: one file per case, named by the id in selection.json: XML events (.log) or an
OTRF archive of JSON lines (.zip, .tgz), which is read in memory and never extracted.
Rules of the evaluation are fixed in protocol.md, written before the download.
If the report folder has labels.json, only alerts on processes labelled "abuse"
(or their descendants) count; otherwise every mshta/rundll32 process is a target.
"""

import argparse
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import ntpath
import re
from pathlib import Path
import sys
import tarfile
from xml.etree import ElementTree
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from detector.detect import _key, detect
from score_heldout import chain, stream_alerts
from evaluate_current_detector import wilson

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
WANTED = re.compile(r"<EventID[^>]*>\s*(1|3|7|11)\s*<")
TARGETS = {"mshta.exe": "mshta", "rundll32.exe": "rundll32"}


def read_events(path):
    """Flatten Sysmon XML the way tools/export-sysmon.ps1 does. Other text is ignored."""
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError(f"{path.name}: DTD not accepted")
    events, seen = [], set()
    for part in text.split("</Event>")[:-1]:
        start = part.find("<Event ")
        if start < 0:
            continue
        if not WANTED.search(part, start):
            continue
        node = ElementTree.fromstring(part[start:] + "</Event>")
        system = node.find(NS + "System")
        if "Sysmon" not in system.find(NS + "Provider").get("Name", ""):
            continue
        number = int(system.find(NS + "EventID").text)
        if number not in (1, 3, 7, 11):
            continue
        event = {"EventID": number, "UtcTime": system.find(NS + "TimeCreated").get("SystemTime"),
                 "Computer": system.find(NS + "Computer").text or ""}
        for field in node.iter(NS + "Data"):
            if field.get("Name"):
                event[field.get("Name")] = field.text or ""
        line = json.dumps(event, sort_keys=True)
        if line not in seen:
            seen.add(line)
            events.append(event)
    return events


def read_archive(path):
    """Sysmon events from an OTRF archive, in the same flat shape as read_events."""
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            blobs = [archive.read(i) for i in archive.infolist() if i.filename.lower().endswith(".json")]
    else:
        with tarfile.open(path) as archive:
            blobs = [archive.extractfile(m).read() for m in archive
                     if m.isfile() and m.name.lower().endswith(".json")]
    events, seen = [], set()
    for line in b"\n".join(blobs).splitlines():
        if b"Sysmon" not in line:
            continue
        try:
            raw = json.loads(line)
        except ValueError:
            continue
        source = str(raw.get("SourceName") or raw.get("Channel") or raw.get("source_name") or "")
        data = raw.get("event_data") if isinstance(raw.get("event_data"), dict) else raw
        number = str(raw.get("EventID") or raw.get("event_id") or "")
        if "Sysmon" not in source or number not in {"1", "3", "7", "11"}:
            continue
        event = {k: str(v) for k, v in data.items() if isinstance(v, (str, int, float, bool)) and not k.startswith("@")}
        event.update(EventID=int(number), UtcTime=str(data.get("UtcTime") or raw.get("@timestamp") or ""),
                     Computer=str(raw.get("Hostname") or raw.get("computer_name") or raw.get("Computer") or raw.get("host") or ""))
        event.setdefault("ProcessGuid", "")  # damaged records cannot be joined
        line = json.dumps(event, sort_keys=True)
        if line not in seen:
            seen.add(line)
            events.append(event)
    return events


def read_case(folder, name):
    for suffix, reader in ((".log", read_events), (".zip", read_archive), (".tgz", read_archive)):
        path = folder / (name + suffix)
        if path.exists():
            return reader(path)
    return []


def binary_of(event):
    for name in ("Image", "OriginalFileName"):
        found = TARGETS.get(ntpath.basename(event.get(name) or "").casefold())
        if found:
            return found
    return None


def score(case, folder, labels=None):
    events = read_case(folder, case["id"])
    row = {**case, "event_ids": {str(i): sum(e["EventID"] == i for e in events) for i in (1, 3, 7, 11)}}
    targets = [e for e in events if e["EventID"] == 1 and binary_of(e)]
    if not targets:
        return {**row, "outcome": "excluded", "reason": "no Sysmon Event ID 1 of mshta or rundll32"}
    if labels is not None:
        abuse = {x["guid"] for x in labels.get(case["id"], []) if x["label"] == "abuse"}
        targets = [e for e in targets if e["ProcessGuid"] in abuse]
        if not targets:
            return {**row, "outcome": "excluded", "reason": "no process labelled abuse"}
    results = detect(events)
    related = chain(events, {e["ProcessGuid"] for e in targets})
    alerts = [a for item in results if _key(item) in related for a in item["alerts"]]
    offline = {(_key(item), a["rule_id"]): a["level"] for item in results for a in item["alerts"]}
    return {**row, "binaries": sorted({binary_of(e) for e in targets}), "outcome": "TP" if alerts else "FN",
            "rule_ids": sorted({a["rule_id"] for a in alerts}),
            "commands": [e.get("CommandLine", "") for e in targets],
            "stream_matches_offline": stream_alerts(events) == offline}


def summarize(rows):
    hit, total = sum(r["outcome"] == "TP" for r in rows), sum(r["outcome"] != "excluded" for r in rows)
    return {"TP": hit, "FN": total - hit, "excluded": len(rows) - total,
            "recall": hit / total if total else None, "wilson_95": wilson(hit, total)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--workers", type=int, default=4, help="Use 1 for logs of several hundred MB")
    args = parser.parse_args()
    for line in (args.report / "freeze.txt").read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            parser.error(f"{name} changed after the freeze")
    cases = json.loads((args.report / "selection.json").read_text(encoding="utf-8"))
    named = args.report / "labels.json"
    labels = json.loads(named.read_text(encoding="utf-8")) if named.exists() else None
    with ProcessPoolExecutor(args.workers) as pool:
        rows = list(pool.map(score, cases, [args.folder] * len(cases), [labels] * len(cases)))
    report = {"all": summarize(rows),
              "by_binary": {b: summarize([r for r in rows if b in r.get("binaries", [])]) for b in TARGETS.values()},
              "by_source": {s: summarize([r for r in rows if r["repo"] == s]) for s in sorted({r["repo"] for r in rows})},
              "cases": rows}
    print(json.dumps({k: report[k] for k in ("all", "by_binary", "by_source")}, indent=1))
    for r in rows:
        if r["outcome"] == "excluded" and not any(r["event_ids"].values()):
            continue
        print(r["id"], r["outcome"], ",".join(r.get("rule_ids", [])) or r.get("reason", "-"), r["path"].rsplit("/", 1)[-1],
              r["event_ids"], "" if r.get("stream_matches_offline", True) else "STREAM MISMATCH")
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, ensure_ascii=False, indent=1)
            stream.write("\n")


if __name__ == "__main__":
    main()
