#!/usr/bin/env python3
"""Round 7: the frozen r8 detector on the Windows logs of the SL300 simulations (AInception dataset).

    python3 -I tools/round7.py fetch raw/datasets/round7-20261224
    python3 -I tools/round7.py extract raw/datasets/round7-20261224
    python3 -I tools/round7.py groups raw/datasets/round7-20261224
    python3 -I tools/round7.py score raw/datasets/round7-20261224 --output NEW.json

fetch: takes only the files in selection.json out of the remote ZIP archives (about 1.6 of 111 GB) and checks each CRC-32.
extract: keeps mshta, rundll32 and the processes they start. groups: writes the sheet to label. Neither runs the detector.
score: needs labels.json next to the protocol, checks every frozen hash, then runs r8 and r3 once.
The rules of the evaluation are in reports/round7-20261224/protocol.md, written before the download.
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import gzip
import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys
import time
import urllib.error
import urllib.request
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from nextron_baseline import WANTED, is_target
from round5 import groups, pattern, score_source, seen_patterns, tally, targets
from score_external_attacks import binary_of

REPORT = ROOT / "reports/round7-20261224"
EARLIER = ("round5-20261224", "round6-20261224")  # labelled after seen_patterns() was written
SYSMON = b"Microsoft-Windows-Sysmon"
CODE = re.compile(rb'"code"\s*:\s*"?(\d+)')
DAY = re.compile(rb'"@timestamp"\s*:\s*"(\d{4}-\d\d-\d\d)')
MARKS = ("malicious", "attack_description", "mitre_techniques")  # added by the authors on the attack day


# --- download ----------------------------------------------------------------

def read_range(url, start, length, pause=1.0):
    """Part of a remote file, one request a second: the site limits how often it may be asked."""
    request = urllib.request.Request(url, headers={"Range": f"bytes={start}-{start + length - 1}"})
    for attempt in range(6):
        time.sleep(pause)
        try:
            with urllib.request.urlopen(request, timeout=120) as answer:
                if answer.status != 206:
                    raise OSError(f"{url}: the server ignored the range")
                return answer.read()
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == 5:
                raise
            time.sleep(int(error.headers.get("Retry-After") or 15 * (attempt + 1)))
        except (TimeoutError, urllib.error.URLError):
            if attempt == 5:
                raise


def take_member(member, read):
    """One deflated file of a ZIP archive as a gzip file: the packed bytes stay as they are."""
    path, size = member["path"].encode(), member["compressed"]
    data = read(member["offset"], 30 + len(path) + 256 + size)  # 256: room for the extra field of the local header
    magic, named, extra = data[:4], *struct.unpack_from("<HH", data, 26)
    start = 30 + named + extra
    packed = data[start:start + size]
    if magic != b"PK\x03\x04" or data[30:30 + named] != path or len(packed) != size:
        raise ValueError(f"{member['path']}: not found at the pinned position")
    unpack, crc, total = zlib.decompressobj(-15), 0, 0
    for i in range(0, size, 1 << 20):
        block = unpack.decompress(packed[i:i + (1 << 20)])
        crc, total = zlib.crc32(block, crc), total + len(block)
    block = unpack.flush()
    if (zlib.crc32(block, crc), total + len(block)) != (member["crc32"], member["size"]):
        raise ValueError(f"{member['path']}: size or CRC-32 differs from selection.json")
    return b"\x1f\x8b\x08\x00\0\0\0\0\0\xff" + packed + struct.pack("<II", member["crc32"], member["size"] & 0xFFFFFFFF)


def fetch(folder, selection, read=read_range):
    done = Counter()
    for item in selection["items"] + selection["attack_logs"]:
        target = folder / item["id"]
        target.mkdir(parents=True, exist_ok=True)
        url = selection["url"].format(archive=item["archive"])
        for member in item["members"]:
            path = target / (member["path"].rpartition("/")[2] + ".gz")
            if not path.exists():
                data = take_member(member, lambda start, length: read(url, start, length))
                part = path.with_suffix(".part")
                part.write_bytes(data)
                part.rename(path)
            done.update(files=1, bytes=path.stat().st_size)
    return dict(done)


# --- reading -----------------------------------------------------------------

def flatten(record):
    """One flat Sysmon event from a Winlogbeat record, with the marks of the authors in one field."""
    event = {"EventID": int(record["event"]["code"]), "Computer": record["host"]["name"], **record["winlog"]["event_data"]}
    event.setdefault("UtcTime", record["@timestamp"])
    if any(name in record for name in MARKS):
        event["DatasetLabel"] = " | ".join(str(record.get(name, "")) for name in MARKS)
    return event


def read_host(path):
    kept, ids, days, damaged = [], Counter(), set(), 0
    with gzip.open(path) as stream:
        for line in stream:
            if SYSMON not in line:
                continue
            code, day = CODE.search(line), DAY.search(line)
            ids[int(code[1]) if code else 0] += 1
            if day:
                days.add(day[1])
            small = line.lower()
            if b"rundll32" in small or b"mshta" in small:  # much faster than a pattern that ignores case
                try:
                    record = json.loads(line)
                    if record["event"]["provider"] != SYSMON.decode():
                        continue
                    event = flatten(record)
                except (KeyError, TypeError, ValueError):  # counted, not guessed at
                    damaged += 1
                    continue
                if event["EventID"] in WANTED and is_target(event):
                    kept.append(event)
    return kept, ids, len(days), damaged


def extract(folder, item, pool):
    paths = sorted((folder / item["id"]).glob("*.gz"))
    if len(paths) != len(item["members"]):
        raise ValueError(f"{item['id']}: {len(paths)} files, {len(item['members'])} expected")
    parts = list(pool.map(read_host, paths))
    events = [e for part in parts for e in part[0]]
    unique = {json.dumps(e, ensure_ascii=False, sort_keys=True): e for e in events}
    (folder / f"{item['id']}.jsonl").write_text("".join(line + "\n" for line in unique), encoding="utf-8")
    ids, kept = sum((part[1] for part in parts), Counter()), Counter(e["EventID"] for e in unique.values())
    facts = {"machines": len(paths), "machines_without_sysmon": sum(not part[1] for part in parts), "machine_days": sum(part[2] for part in parts),
             "event_ids": {str(k): v for k, v in sorted(ids.items())}, "damaged": sum(part[3] for part in parts), "duplicates": len(events) - len(unique),
             "kept": {str(k): v for k, v in sorted(kept.items())},
             "targets": dict(Counter(binary_of(e) for e in unique.values() if e["EventID"] == 1 and binary_of(e)))}
    (folder / f"{item['id']}.facts.json").write_text(json.dumps(facts, indent=1) + "\n", encoding="utf-8")
    return facts


# --- scoring -----------------------------------------------------------------

def frozen(version):
    name, folder = "frozen_" + version[-2:], ROOT / f"evaluation/detector-{version}/detector"
    spec = importlib.util.spec_from_file_location(name, folder / "__init__.py", submodule_search_locations=[str(folder)])
    sys.modules[name] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sys.modules[name])
    return importlib.import_module(name + ".detect").detect


def views(rows, seen, need_all):
    """Ways and processes with an alert, for r8 and r3."""
    parts = {"all": rows, **{b: [r for r in rows if r["binary"] == b] for b in ("mshta", "rundll32")},
             "not_seen_before": [r for r in rows if r["pattern"] not in seen]}
    return {name: {"ways": tally(some, ("pattern",), need_all), "ways_r3": tally(some, ("pattern",), need_all, "rules_r3"),
                   "processes": tally(some, ("source", "host", "guid"), False),
                   "processes_r3": tally(some, ("source", "host", "guid"), False, "rules_r3")} for name, some in parts.items()}


def summarize(rows, seen, phases, machine_days):
    """Normal days answer the false-positive question, attack days the detection question."""
    chosen = lambda phase, label: [r for r in rows if phases[r["source"]] == phase and r["label"] == label]
    count = lambda some, field: dict(Counter(x for r in some for x in r[field]).most_common())
    normal, abuse, attack_day = chosen("normal", "benign"), chosen("attack", "abuse"), chosen("attack", "benign")
    alerting = [r for r in normal if r["rules"]]
    return {
        "normal_days": {**views(normal, seen, False), "machine_days": machine_days, "alerting_processes_per_machine_day": len(alerting) / machine_days,
                        "machines_alerting": len({r["host"] for r in alerting}), "rules": count(normal, "rules"), "rules_r3": count(normal, "rules_r3"),
                        "low_only": count([r for r in normal if not r["rules"]], "low")},
        "attack_days": {**views(abuse, seen, True), "runs": tally(abuse, ("source",), False), "rules": count(abuse, "rules"),
                        "low_only": count([r for r in abuse if not r["rules"]], "low")},
        "benign_on_attack_days": views(attack_day, seen, False)["all"],
        "labels": {s: dict(Counter(r["label"] for r in rows if r["source"] == s)) for s in phases}}


def score(folder, selection):
    for line in (REPORT / "freeze.txt").read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"{name} changed after the freeze")
    items, labels = selection["items"], json.loads((REPORT / "labels.json").read_text(encoding="utf-8"))
    missing = [(item["id"], way) for item in items for e in targets(folder, item)[1]
               if (way := pattern(binary_of(e), e["CommandLine"])) not in labels["patterns"].get(item["id"], {})
               and e["ProcessGuid"] not in labels["processes"]]
    if missing:
        raise ValueError(f"{len(missing)} processes have no label, for example {missing[0]}")
    seen = seen_patterns()
    for name in EARLIER:
        seen |= {way for ways in json.loads((REPORT.parent / name / "labels.json").read_text(encoding="utf-8"))["patterns"].values() for way in ways}
    rows, sources, old = [], {}, frozen("26-rules-r3")
    for item in items:
        found, sources[item["id"]] = score_source(folder, item, labels, old)
        rows += [{**{k: v for k, v in r.items() if k != "rules_r2"}, "rules_r3": r["rules_r2"]} for r in found]
    with (folder / "scored.jsonl").open("x", encoding="utf-8") as stream:  # full commands stay local
        stream.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    facts = {item["id"]: json.loads((folder / f"{item['id']}.facts.json").read_text(encoding="utf-8")) for item in items}
    phases, ways = {item["id"]: item["phase"] for item in items}, defaultdict(list)
    for r in rows:
        ways[r["source"], r["label"], r["pattern"]].append(r)
    days = sum(facts[name]["machine_days"] for name, phase in phases.items() if phase == "normal")
    return {"summary": summarize(rows, seen, phases, days), "sources": {name: {**facts[name], **sources[name]} for name in sources}, "patterns": [
        {"source": source, "label": label, "pattern": way, "seen_before": way in seen, "processes": len(some), "machines": len({r["host"] for r in some}),
         "alerted": sum(bool(r["rules"]) for r in some), "alerted_r3": sum(bool(r["rules_r3"]) for r in some),
         "rules": sorted({x for r in some for x in r["rules"]}), "rules_r3": sorted({x for r in some for x in r["rules_r3"]}),
         "low": sorted({x for r in some for x in r["low"]})} for (source, label, way), some in sorted(ways.items())]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("fetch", "extract", "groups", "score"))
    parser.add_argument("folder", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error(f"{args.output} already exists")
    selection = json.loads((REPORT / "selection.json").read_text(encoding="utf-8"))
    if args.action == "extract":
        with ProcessPoolExecutor(8) as pool:
            result = {item["id"]: extract(args.folder, item, pool) for item in selection["items"]}
    elif args.action == "groups":
        result = groups(args.folder, selection["items"])
    else:
        result = {"fetch": fetch, "score": score}[args.action](args.folder, selection)
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=1)
            stream.write("\n")
    print(json.dumps(result.get("summary", result), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
