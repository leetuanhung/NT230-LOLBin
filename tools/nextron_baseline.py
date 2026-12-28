#!/usr/bin/env python3
"""False positives on the Sysmon logs of NextronSystems/evtx-baseline (machines running only good software).

    python3 tools/nextron_baseline.py extract raw/datasets/nextron-v0.8.5
    python3 tools/nextron_baseline.py score raw/datasets/nextron-v0.8.5 --output NEW.json

extract: checks each archive against dataset_benign_rundll32/manifest.json, takes the Sysmon log out of
it and keeps Event ID 1, 3, 7, 11 and 22 of mshta/rundll32 plus the processes they start. No alert is shown.
score: runs the working-tree detector and the frozen 26-rule version. Event ID 1 and 3 of rundll32 on these
machines were used during development, so alerts that need no other event are reported separately.
Needs python-evtx for extract only.
"""
import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import json
import mmap
import ntpath
import os
from pathlib import Path
import re
import struct
import sys
import tarfile
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
WANTED = {1, 3, 7, 11, 22}
TARGETS = {"mshta.exe", "rundll32.exe"}
# EVTX stores strings as UTF-16 in chunks of 64 KiB.
CHUNK, MENTION = 0x10000, re.compile("rundll32|mshta".encode("utf-16-le"), re.IGNORECASE)


def archives():
    files = json.loads((ROOT / "dataset_benign_rundll32/manifest.json").read_text(encoding="utf-8"))["files"]
    return [f for f in files if f["source_dataset"] == "nextron-evtx-baseline-v0.8.5"]


def flatten(xml):
    root = ElementTree.fromstring(xml)
    system = root.find(NS + "System")
    event = {"EventID": int(system.find(NS + "EventID").text), "Computer": system.find(NS + "Computer").text or ""}
    for field in root.iter(NS + "Data"):
        if field.get("Name"):
            event[field.get("Name")] = field.text or ""
    return event


def is_target(event):
    """The LOLBin itself, or a process it started."""
    names = [event.get("Image"), event.get("ParentImage")] + ([event.get("OriginalFileName")] if event["EventID"] == 1 else [])
    return any(ntpath.basename(n or "").casefold() in TARGETS for n in names)


def read_chunks(path, first=0, last=None):
    """Wanted events, record count, damaged count and clock hours with any record, for a range of chunks."""
    from Evtx.Evtx import ChunkHeader, Record
    events, hours, total, damaged = [], set(), 0, 0
    with path.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        offsets = range(0x1000, len(data) - CHUNK + 1, CHUNK)
        for offset in offsets[first:last]:
            if data[offset:offset + 8] != b"ElfChnk\x00":
                continue
            chunk, position = None, offset + 0x200
            # Bytes after the free-space offset are leftovers of older records.
            end = offset + min(CHUNK, struct.unpack_from("<I", data, offset + 0x30)[0])
            while position + 24 <= end:
                magic, size, _, filetime = struct.unpack_from("<IIQQ", data, position)
                if magic != 0x2A2A or size < 24:
                    break
                total += 1
                hours.add(filetime // 36_000_000_000)
                # Field values are stored in the record itself, so other records need no parsing.
                if MENTION.search(data[position:position + size]):
                    chunk = chunk or ChunkHeader(data, offset)
                    try:
                        event = flatten(Record(data, position, chunk).xml())
                    except Exception:  # a damaged record is counted, not guessed at
                        damaged += 1
                    else:
                        if event["EventID"] in WANTED and is_target(event):
                            events.append(event)
                position += size
    return events, total, damaged, hours


def unpack(job):
    folder, item = Path(job[0]), job[1]
    archive, name = folder / item["upstream_archive"], Path(item["file"]).stem
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != item["upstream_archive_sha256"]:
            raise ValueError(f"{archive.name}: SHA-256 differs from the manifest")
    log = folder / "evtx" / f"{name}.evtx"
    log.parent.mkdir(exist_ok=True)
    with tarfile.open(archive) as tar:
        member = next(m for m in tar if m.isfile() and m.name.removeprefix("./") == item["upstream_member"])
        with tar.extractfile(member) as source, log.open("wb") as target:
            while block := source.read(1 << 20):
                target.write(block)
    return name, log


def extract(folder, step=100):
    result, start = {}, datetime(1601, 1, 1, tzinfo=timezone.utc)
    with ProcessPoolExecutor(max(1, (os.cpu_count() or 4) - 4)) as pool:
        logs = dict(pool.map(unpack, [(str(folder), item) for item in archives()]))
        parts = {name: [pool.submit(read_chunks, log, i, i + step) for i in range(0, log.stat().st_size // CHUNK + 1, step)]
                 for name, log in logs.items()}
        for name, futures in parts.items():
            done = [f.result() for f in futures]
            events = [e for part in done for e in part[0]]
            hours = set().union(*(part[3] for part in done))
            with (folder / f"{name}.jsonl").open("w", encoding="utf-8") as stream:
                stream.writelines(json.dumps(e, ensure_ascii=False) + "\n" for e in events)
            result[name] = {"records": sum(p[1] for p in done), "damaged": sum(p[2] for p in done), "active_hours": len(hours),
                            "first_hour": str(start + timedelta(hours=min(hours))), "last_hour": str(start + timedelta(hours=max(hours))),
                            "kept": {str(k): v for k, v in sorted(Counter(e["EventID"] for e in events).items())}}
    return result


def score(folder):
    from compare_dns_evidence import frozen_detect
    from detector.detect import _key, detect, read_jsonl
    from score_heldout import stream_alerts
    facts, rows = json.loads((folder / "extract.json").read_text(encoding="utf-8")), {}
    for name, fact in facts.items():
        events = read_jsonl(folder / f"{name}.jsonl")
        new, old = detect(events), frozen_detect()(events)
        seen = detect([e for e in events if e["EventID"] in (1, 3)])
        flat = lambda results: [(a["rule_id"], r["CommandLine"]) for r in results for a in r["alerts"]]
        offline = {(_key(r), a["rule_id"]): a["level"] for r in new for a in r["alerts"]}
        started = [r for r in new if ntpath.basename(r["Image"]).casefold() in TARGETS]
        rows[name] = {**fact, "processes": dict(Counter(ntpath.basename(r["Image"]).casefold() for r in started)),
                      "distinct_commands": len({r["CommandLine"] for r in started}),
                      "alerting_processes": sum(bool(r["alerts"]) for r in new),
                      "alerting_processes_frozen": sum(bool(r["alerts"]) for r in old),
                      "alerting_processes_event_1_and_3_only": sum(bool(r["alerts"]) for r in seen),
                      "rules": dict(Counter(rule for rule, _ in flat(new))), "rules_frozen": dict(Counter(rule for rule, _ in flat(old))),
                      "low_signals": dict(Counter(a["rule_id"] for r in new for a in r.get("low_signals", []))),
                      "alerting_commands": sorted({f"{rule}: {command}" for rule, command in flat(new)}),
                      "stream_matches_offline": stream_alerts(events) == offline}
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("extract", "score"))
    parser.add_argument("folder", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.action == "extract":
        result = extract(args.folder)
        (args.folder / "extract.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    else:
        result = score(args.folder)
    print(json.dumps(result, ensure_ascii=False, indent=1))
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=1)
            stream.write("\n")


if __name__ == "__main__":
    main()
