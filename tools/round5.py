#!/usr/bin/env python3
"""Round 5: the frozen r3 detector on five public sources that were not used before.

    python3 -I tools/round5.py extract raw/datasets/round5-20261224 [--only R5-MELD]
    python3 -I tools/round5.py groups raw/datasets/round5-20261224
    python3 -I tools/round5.py score raw/datasets/round5-20261224 --output NEW.json

extract: checks each download against selection.json and keeps mshta, rundll32 and the processes they start.
groups: writes the sheet to label, one row for each way a program is used. Neither step runs the detector.
score: needs labels.json next to the protocol, checks every frozen hash, then runs r3 and r2 once.
The rules of the evaluation are in reports/round5-20261224/protocol.md, written before the download.
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import csv
import ctypes
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import importlib.util
import io
import json
import ntpath
from pathlib import Path
import re
import sys
from xml.etree import ElementTree
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from detector.detect import PARENT_ACTOR_RULES, _arguments, _key, detect, read_jsonl
from evaluate_current_detector import wilson
from nextron_baseline import WANTED, is_target
from score_external_attacks import binary_of
from score_heldout import stream_alerts

REPORT = ROOT / "reports/round5-20261224"
EARLIER = ("external-attacks-20261219", "external-attacks2-20261219", "round2-20261219", "round3-20261219", "round4-20261224")
LAYOUT_SAMPLE = "00005ed250d85fc47e4c3883b8e6179a9888b8140acfeb94a40edc36bd523adb"  # its layout was viewed before the freeze

TREE = re.compile(r"Process Execution Tree[^\n]*\n\s*```[^\n]*\n(.*?)\n```", re.DOTALL)
NODE = re.compile(r"^([ |]*)(?:\*|\+-) (.+?) \[\w+=(\d+)\]\s*$")
FIELD = re.compile(r"^[ |]*(CMD|INFO):\s?(.*)$")

SYSMON = re.compile(rb"<Provider[^>]*Microsoft-Windows-Sysmon")
NUMBER = re.compile(rb"<EventID[^>]*>\s*(\d+)")
HOUR = re.compile(rb"SystemTime=['\"](\d{4}-\d\d-\d\d[T ]\d\d)")
HOST = re.compile(rb"<Computer>([^<]*)")
MENTION = re.compile(rb"rundll32|mshta", re.IGNORECASE)
START = re.compile(rb"<Event[\s>]")  # not the <Events> wrapper

SCRIPT = re.compile(r"\b(javascript|vbscript|about):")
URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>|]+")
PATH = re.compile(r'"((?:[a-z]:[\\/]|\\\\|%\w+%|\.{1,2}\\)[^"]*)"|(?<![\w.])((?:[a-z]:[\\/]|\\\\|%\w+%|\.{1,2}\\)[^\s",]*)')
SYSTEM_FILE = re.compile(r"^(?:[a-z]:\\windows|%(?:windir|systemroot)%)\\(?:system32|syswow64|sysnative)\\([^\\]+)$")
PLACES = (("users", r"[a-z]:\\users\\|%(?:temp|tmp|appdata|localappdata|userprofile|public)%"),
          ("programdata", r"[a-z]:\\programdata\\|%(?:programdata|allusersprofile)%"),
          ("windows", r"[a-z]:\\windows\\|%(?:windir|systemroot)%"), ("unc", r"\\\\"), ("relative", r"\."), ("other", ""))
# Any other extension is written as .<ext>: droppers make up random ones.
KNOWN_EXTENSIONS = set("bat bin cmd cpl dat dll dmp doc docx drv exe gif hta htm html inf ini jpg js lnk log msi ocx pdf php png ps1 "
                       "scr sct sys tmp txt url vbe vbs wsf xml".split())
LMD_FIELDS = ("Computer ProcessGuid ProcessId Image OriginalFileName CommandLine CurrentDirectory TerminalSessionId IntegrityLevel "
              "ParentProcessGuid ParentImage ParentCommandLine Initiated DestinationIp DestinationPort ImageLoaded Signed SignatureStatus "
              "TargetFilename QueryName").split()


# --- reading ---------------------------------------------------------------

def image_of(name, command):
    """The report has no image path: take it from the command line when that names the same program."""
    first = re.match(r'\s*(?:"([^"]+)"|(\S+))', command)
    path = (first[1] or first[2]) if first else ""
    return path if "\\" in path and ntpath.basename(path).casefold() == name.casefold() else name


def read_tree(sample, text):
    """Event ID 1 for every process in the tree of one sandbox report. The report has no time and no GUID."""
    rows, stack, reading = [], [], False
    block = TREE.search(text)
    for line in block[1].split("\n") if block else ():
        node, field = NODE.match(line), FIELD.match(line)
        if node:
            while stack and stack[-1][0] >= len(node[1]):
                stack.pop()
            rows.append((node[2], [], stack[-1][1] if stack else None))
            stack.append((len(node[1]), len(rows) - 1))
            reading = False
        elif field and field[1] == "INFO":
            reading = False
        elif field and rows and not reading:
            rows[-1][1].append(field[2])
            reading = True
        elif reading:  # a command line can span lines
            rows[-1][1].append(line)
    events = []
    for index, (name, lines, parent) in enumerate(rows):
        command = "\n".join(lines).strip()
        image = image_of(name, command)
        if sample[:16] in image.casefold():  # the sandbox, not the malware, chose this folder
            image = ntpath.basename(image)
        event = {"EventID": 1, "UtcTime": "", "Computer": sample, "ProcessGuid": f"{sample[:16]}-{index}",
                 "Image": image, "CommandLine": command}
        if parent is not None:
            source = events[parent]
            event.update(ParentProcessGuid=source["ProcessGuid"], ParentImage=source["Image"], ParentCommandLine=source["CommandLine"])
        events.append(event)
    return events


def started_by_sandbox(events):
    """LOLBins that only open the sample: the first process, a command naming the sample, or a respawn of these."""
    found = set()
    for index, event in enumerate(events):
        respawn = (event.get("ParentProcessGuid") in found
                   and _arguments(event["CommandLine"]) == _arguments(event["ParentCommandLine"]))
        if binary_of(event) and (index == 0 or respawn or event["Computer"][:16] in event["CommandLine"].casefold()):
            found.add(event["ProcessGuid"])
    return found


def read_reports(path):
    kept, facts, opened = [], Counter(), []
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            sample = ntpath.basename(name.replace("/", "\\")).removesuffix(".md").casefold()
            if not name.endswith(".md") or sample == LAYOUT_SAMPLE or not re.fullmatch(r"[0-9a-f]{64}", sample):
                facts["skipped_files"] += 1
                continue
            events = read_tree(sample, archive.read(name).decode("utf-8", "replace"))
            targets = [e for e in events if binary_of(e)]
            opened += sorted(started_by_sandbox(events))
            facts.update(reports=1, reports_without_tree=not events, processes=len(events), reports_with_target=bool(targets),
                         commands_missing=sum(not e["CommandLine"] for e in targets))
            kept += [e for e in events if is_target(e)]
    return kept, {**facts, "started_by_sandbox": opened}


def flatten(part):
    """One flat Sysmon event, with or without an XML namespace."""
    event, created = {}, ""
    for node in ElementTree.fromstring(part).iter():
        tag = node.tag.rpartition("}")[2]
        if tag == "EventID":
            event["EventID"] = int(node.text)
        elif tag == "Computer":
            event["Computer"] = node.text or ""
        elif tag == "TimeCreated":
            created = node.get("SystemTime", "")
        elif tag == "Data" and node.get("Name"):
            event[node.get("Name")] = node.text or ""
    event.setdefault("UtcTime", created)
    return event


def read_xml(path):
    kept, ids, hours, rest, damaged = [], Counter(), set(), b"", 0
    with gzip.open(path) as stream:
        while block := stream.read(1 << 24):
            *parts, rest = (rest + block).split(b"</Event>")
            for part in parts:
                number = NUMBER.search(part)
                if not number or not SYSMON.search(part):
                    continue
                ids[int(number[1])] += 1
                host, hour = HOST.search(part), HOUR.search(part)
                hours.add((host and host[1], hour and hour[1]))
                if int(number[1]) in WANTED and MENTION.search(part):
                    try:
                        event = flatten(part[START.search(part).start():] + b"</Event>")
                    except (ElementTree.ParseError, ValueError):  # counted, not guessed at
                        damaged += 1
                    else:
                        if is_target(event):
                            kept.append(event)
    return kept, {"event_ids": {str(k): v for k, v in sorted(ids.items())}, "machines": len({h for h, _ in hours}),
                  "machine_hours": len(hours), "damaged": damaged}


class Member(io.RawIOBase):
    """One file of an archive, read with the installed libarchive: the packaged 7z has no RAR codec."""

    def __init__(self, path, ending):
        self.lib = lib = ctypes.CDLL("libarchive.so.13")
        pointer, text = ctypes.c_void_p, ctypes.c_char_p
        lib.archive_read_new.restype = pointer
        lib.archive_entry_pathname_utf8.restype = lib.archive_error_string.restype = text
        lib.archive_read_data.restype = ctypes.c_ssize_t
        lib.archive_read_data.argtypes = [pointer, pointer, ctypes.c_size_t]
        lib.archive_read_open_filename.argtypes = [pointer, text, ctypes.c_size_t]
        self.archive, entry = pointer(lib.archive_read_new()), pointer()
        lib.archive_read_support_format_all(self.archive)
        if lib.archive_read_open_filename(self.archive, str(path).encode(), 1 << 20):
            raise OSError(lib.archive_error_string(self.archive).decode())
        while lib.archive_read_next_header(self.archive, ctypes.byref(entry)) == 0:
            if (lib.archive_entry_pathname_utf8(entry) or b"").decode().endswith(ending):
                return
        raise OSError(f"{path.name}: no member ends with {ending}")

    def readable(self):
        return True

    def readinto(self, buffer):
        size = self.lib.archive_read_data(self.archive, (ctypes.c_char * len(buffer)).from_buffer(buffer), len(buffer))
        if size < 0:
            raise OSError(self.lib.archive_error_string(self.archive).decode())
        return size


def guid_time(guid):
    """A Sysmon ProcessGuid holds the second its process started."""
    part = guid.strip("{}").split("-")
    return datetime.fromtimestamp(int(part[2] + part[1], 16), timezone.utc)


def real_time(guid, clock):
    """Date and hour from the GUID, minutes and seconds from the event. Assumes less than an hour after the start."""
    start, (minute, second) = guid_time(guid), clock.split(":")
    when = start.replace(minute=int(minute), second=0) + timedelta(seconds=float(second))
    return when if when >= start - timedelta(seconds=2) else when + timedelta(hours=1)


def lmd_number(fields):
    """The EventID column is shifted by one row in places, so the number comes from the fields only that event has."""
    if "CommandLine" in fields and "ParentProcessGuid" in fields:
        return 1
    if "TargetFilename" in fields:  # not a changed file time (2), a stream (15) or a deleted file (23)
        return 11 if "CreationUtcTime" in fields and not {"PreviousCreationUtcTime", "Hash", "Archived"} & fields.keys() else None
    return next((number for name, number in (("DestinationIp", 3), ("ImageLoaded", 7), ("QueryName", 22)) if name in fields), None)


def read_lmd_version(path):
    """The authors re-saved the events as CSV. Empty fields became 0, UtcTime lost its date and hour, SystemTime was made up
    and attack rows were copied many times."""
    csv.field_size_limit(1 << 26)
    kept, counts, hours = {}, Counter(), set()
    with io.TextIOWrapper(io.BufferedReader(Member(path, "[Labelled]checked.csv"), 1 << 20), "utf-8-sig", "replace", newline="") as stream:
        rows = csv.reader(stream)
        at = {name: i for i, name in enumerate(next(rows))}
        guid, host, started, names = at["ProcessGuid"], at["Computer"], at["ParentProcessGuid"], [at[n] for n in ("Image", "ParentImage", "OriginalFileName")]
        for row in rows:
            counts["rows"] += 1
            if len(row) != len(at):
                counts["damaged"] += 1
                continue
            if row[started].startswith("{") and row[guid].startswith("{"):
                hours.add((row[host], guid_time(row[guid]).replace(minute=0, second=0)))
            if not any("rundll32" in (text := row[i].casefold()) or "mshta" in text for i in names):
                continue
            fields = {n: v for n, i in at.items() if (v := row[i]) not in ("0", "0.0", "")}
            number = lmd_number(fields)
            event = {"EventID": number, **{n: fields[n] for n in LMD_FIELDS if n in fields}}
            if number is None or not is_target(event):
                continue
            counts["wrong_event_id"] += number != int(float(fields.get("EventID", 0)))
            event["UtcTime"] = f"{real_time(row[guid], fields['UtcTime']):%Y-%m-%d %H:%M:%S.%f}"
            kept[row[host], fields["EventRecordID"].removesuffix(".0"), row[guid]] = event, row[at["Label"]].removesuffix(".0")
    return kept, counts, hours


def read_lmd(folder):
    """The three versions overlap: a record is kept once, with every label the authors gave it."""
    paths, events, labels, facts = sorted(folder.glob("*.rar")), {}, defaultdict(set), {}
    with ProcessPoolExecutor(3) as pool:
        for path, (kept, counts, hours) in zip(paths, pool.map(read_lmd_version, paths), strict=True):
            facts[path.stem] = {**counts, "machines": len({h for h, _ in hours}),
                                "machine_hours_with_a_new_process": len(hours), "kept_records": len(kept)}
            for record, (event, label) in kept.items():
                events.setdefault(record, event)
                labels[record].add(label)
    return [{**event, "DatasetLabel": "/".join(sorted(labels[record]))} for record, event in events.items()], {"versions": facts}


def extract(folder, item):
    path = folder / item["id"] / ntpath.basename(item["path"].replace("/", "\\"))
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if path.stat().st_size != item["size"] or (item["sha256"] and digest != item["sha256"]):
        raise ValueError(f"{path.name}: size or SHA-256 differs from selection.json")
    reader = {"cape_md": read_reports, "xml_gz": read_xml, "evtx_rar": lambda p: read_lmd(p.parent / "inner")}[item["kind"]]
    events, facts = reader(path)
    unique = {json.dumps(e, ensure_ascii=False, sort_keys=True): e for e in events}
    (folder / f"{item['id']}.jsonl").write_text("".join(line + "\n" for line in unique), encoding="utf-8")
    kept = Counter(e["EventID"] for e in unique.values())
    facts = {"sha256": digest, **facts, "duplicates": len(events) - len(unique), "kept": {str(k): v for k, v in sorted(kept.items())},
             "targets": dict(Counter(binary_of(e) for e in unique.values() if e["EventID"] == 1 and binary_of(e)))}
    (folder / f"{item['id']}.facts.json").write_text(json.dumps(facts, indent=1) + "\n", encoding="utf-8")
    return {**facts, "started_by_sandbox": len(facts.get("started_by_sandbox", []))}


# --- counting each way once --------------------------------------------------

def short_extension(path):
    extension = ntpath.splitext(path)[1]
    return extension if extension[1:] in KNOWN_EXTENSIONS else ".<ext>" if extension else ""


def short_url(match):
    tail = re.sub(r"[?#].*", "", match[0]).split("//", 1)[1]
    return "<url>" + (short_extension(tail) if "/" in tail else "")


def short_path(match):
    path = (match[1] or match[2]).replace("/", "\\")
    if system := SYSTEM_FILE.match(path):
        return system[1]
    if re.match(r"[a-z]:\\program files", path):
        return "<program files>\\" + ntpath.basename(path)
    place = next(name for name, test in PLACES if re.match(test, path))
    return f"<{place}>\\<f>" + short_extension(path)


def pattern(kind, command):
    """The way a program is used, without the names that change per run or sample. Not used by the detector."""
    args = " ".join(_arguments(command).casefold().split())
    if script := SCRIPT.search(args):
        return f"{kind} {script[1]}:<script>"
    args = URL.sub(short_url, args)
    if kind == "rundll32":  # a module path may contain spaces up to the comma
        args = re.sub(r'^([a-z]:\\[^",]+),', r'"\1",', args)
    args = PATH.sub(short_path, args)
    if kind == "rundll32":  # the author of an unknown DLL chose the export and its arguments
        args = re.sub(r"^(<\w+>\\<f>(?:\.<ext>|\.\w+)?)[ ,]+(#?)[^\s,]+( .+)?$",
                      lambda m: f"{m[1]},{'#' if m[2] else '<name>'}{' <args>' if m[3] else ''}", args)
    args = re.sub(r"\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?", "<guid>", args)
    args = re.sub(r"(davsetcookie) \S+", r"\1 <host>", args)
    args = re.sub(r"(runinusercxt) \S+", r"\1 <token>", args)
    args = re.sub(r"\b[\w.]+_[0-9a-z]{13}\b", "<package>", args)
    args = re.sub(r"(?<![#\w])\d+\b", "0", args)
    args = re.sub(r"\b(?=[0-9a-f]*\d)[0-9a-f]{8,}\b", "<x>", args)
    args = re.sub(r"\d{3,}", "0", args)
    return f"{kind} {args}".replace('"', "").strip()[:200]


def seen_patterns():
    """Ways already present in the logs of earlier rounds and the 76 development captures."""
    found = set()
    for name in EARLIER:
        labels = REPORT.parent / name / "labels.json"
        if labels.exists():
            found |= {(x["binary"], x["command"]) for rows in json.loads(labels.read_text(encoding="utf-8")).values() for x in rows}
        for case in json.loads((REPORT.parent / name / "evaluation.json").read_text(encoding="utf-8"))["cases"]:
            found |= {("mshta" if "mshta" in c.casefold().split(" ")[0] else "rundll32", c) for c in case.get("commands", [])}
    for case in json.loads((ROOT / "evaluation/baseline-76-v1/manifest.json").read_text(encoding="utf-8"))["cases"]:
        events = read_jsonl(ROOT / case["path"])
        found |= {(case["binary"], events[i]["CommandLine"]) for i in case["target_event_indices"]}
    return {pattern(kind, command) for kind, command in found}


def targets(folder, item):
    """Events of one source, and its mshta and rundll32 processes that the sandbox did not start itself."""
    events = read_jsonl(folder / f"{item['id']}.jsonl")
    opened = set(json.loads((folder / f"{item['id']}.facts.json").read_text(encoding="utf-8")).get("started_by_sandbox", []))
    return events, [e for e in events if e["EventID"] == 1 and binary_of(e) and e["ProcessGuid"] not in opened]


def groups(folder, selection):
    rows = []
    for item in selection:
        events, found = targets(folder, item)
        children, ways = defaultdict(Counter), defaultdict(list)
        for e in events:
            if e["EventID"] == 1 and _key(e, "ParentProcessGuid"):
                children[_key(e, "ParentProcessGuid")][ntpath.basename(e["Image"]).casefold()] += 1
        for e in found:
            ways[pattern(binary_of(e), e["CommandLine"])].append(e)
        for way, members in sorted(ways.items(), key=lambda x: -len(x[1])):
            rows.append({"source": item["id"], "pattern": way, "processes": len(members), "hosts": len({e["Computer"] for e in members}),
                         "parents": Counter(ntpath.basename(e.get("ParentImage", "")).casefold() for e in members).most_common(8),
                         "children": sum((children[_key(e)] for e in members), Counter()).most_common(8),
                         "dataset_labels": Counter(e.get("DatasetLabel", "") for e in members).most_common(),
                         "commands": Counter(e["CommandLine"] for e in members).most_common()})
    (folder / "groups.json").write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return {item["id"]: {"patterns": sum(r["source"] == item["id"] for r in rows),
                         "processes": sum(r["processes"] for r in rows if r["source"] == item["id"])} for item in selection}


# --- scoring -----------------------------------------------------------------

def frozen_r2():
    folder = ROOT / "evaluation/detector-26-rules-r2/detector"
    spec = importlib.util.spec_from_file_location("frozen_r2", folder / "__init__.py", submodule_search_locations=[str(folder)])
    sys.modules["frozen_r2"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sys.modules["frozen_r2"])
    return importlib.import_module("frozen_r2.detect").detect


def by_owner(events, results, field="alerts"):
    """Rules for each process. An alert raised on a child belongs to the LOLBin that started it."""
    found = defaultdict(set)
    for event, result in zip([e for e in events if e["EventID"] == 1], results, strict=True):
        for alert in result.get(field, []):
            owner = _key(event, "ParentProcessGuid") if alert["rule_id"] in PARENT_ACTOR_RULES else _key(event)
            found[owner].add(alert["rule_id"])
    return found


def score_source(folder, item, labels, old_detect):
    events, found = targets(folder, item)
    results = detect(events)
    new, low, old = by_owner(events, results), by_owner(events, results, "low_signals"), by_owner(events, old_detect(events))
    rows = []
    for e in found:
        way = pattern(binary_of(e), e["CommandLine"])
        label = labels["processes"].get(e["ProcessGuid"]) or labels["patterns"][item["id"]][way]
        rows.append({"source": item["id"], "host": e["Computer"], "guid": e["ProcessGuid"], "binary": binary_of(e), "pattern": way,
                     "label": label["label"], "rules": sorted(new[_key(e)]), "low": sorted(low[_key(e)] - new[_key(e)]),
                     "rules_r2": sorted(old[_key(e)]), "command": e["CommandLine"], "parent": e.get("ParentImage", "")})
    known = {_key(e) for e in events if e["EventID"] == 1 and binary_of(e)}
    unowned = Counter(rule for key, rules in new.items() if key not in known for rule in rules)  # LOLBin start not in the log
    stream = None
    if item["kind"] != "cape_md":  # the reports have no time
        offline = {(_key(r), a["rule_id"]): a["level"] for r in results for a in r["alerts"]}
        stream = stream_alerts(events) == offline
    return rows, {"alerts_without_process_event": dict(unowned), "stream_matches_offline": stream}


def tally(rows, unit, need_all, field="rules"):
    """Units with an alert. need_all: every process of the unit must have one."""
    units = defaultdict(list)
    for r in rows:
        units[tuple(r[name] for name in unit)].append(bool(r[field]))
    hits = sum(map(all if need_all else any, units.values()))
    return {"alerted": hits, "total": len(units), "wilson_95": wilson(hits, len(units))}


def summarize(rows, seen):
    report = {}
    parts = {"MELD": [r for r in rows if r["source"] == "R5-MELD"], "Sysmon": [r for r in rows if r["source"] != "R5-MELD"]}
    parts.update({name: [r for r in rows if r["source"] == name] for name in sorted({r["source"] for r in rows} - {"R5-MELD"})})
    for name, part in parts.items():
        report[name] = {}
        for label in ("abuse", "benign", "unclear"):
            chosen = [r for r in part if r["label"] == label]
            views = {"all": chosen, **{b: [r for r in chosen if r["binary"] == b] for b in ("mshta", "rundll32")}}
            if label == "abuse":
                views["not_seen_before"] = [r for r in chosen if r["pattern"] not in seen]
            report[name][label] = {view: {
                "patterns": tally(some, ("pattern",), label == "abuse"), "patterns_any": tally(some, ("pattern",), False)["alerted"],
                "hosts_or_reports": tally(some, ("source", "host"), False), "processes": tally(some, ("source", "host", "guid"), False),
                "processes_r2": tally(some, ("source", "host", "guid"), False, "rules_r2")["alerted"],
                "patterns_r2": tally(some, ("pattern",), label == "abuse", "rules_r2")["alerted"],
            } for view, some in views.items()}
            report[name][label]["rules"] = dict(Counter(rule for r in chosen for rule in r["rules"]).most_common())
            report[name][label]["only_rule"] = dict(Counter(r["rules"][0] for r in chosen if len(r["rules"]) == 1).most_common())
            report[name][label]["low_only"] = dict(Counter(rule for r in chosen if not r["rules"] for rule in r["low"]).most_common())
    return report


def score(folder, selection):
    for line in (REPORT / "freeze.txt").read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"{name} changed after the freeze")
    labels = json.loads((REPORT / "labels.json").read_text(encoding="utf-8"))
    missing = [(item["id"], pattern(binary_of(e), e["CommandLine"])) for item in selection for e in targets(folder, item)[1]
               if e["ProcessGuid"] not in labels["processes"]
               and pattern(binary_of(e), e["CommandLine"]) not in labels["patterns"].get(item["id"], {})]
    if missing:
        raise ValueError(f"{len(missing)} processes have no label, for example {missing[0]}")
    rows, sources, old, seen = [], {}, frozen_r2(), seen_patterns()
    for item in selection:
        found, sources[item["id"]] = score_source(folder, item, labels, old)
        rows += found
    with (folder / "scored.jsonl").open("x", encoding="utf-8") as stream:  # commands stay local
        stream.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    ways = defaultdict(list)
    for r in rows:
        ways[r["source"], r["label"], r["pattern"]].append(r)
    return {"summary": summarize(rows, seen), "sources": sources, "patterns": [
        {"source": source, "label": label, "pattern": way, "seen_before": way in seen, "processes": len(some),
         "alerted": sum(bool(r["rules"]) for r in some), "alerted_r2": sum(bool(r["rules_r2"]) for r in some),
         "rules": sorted({x for r in some for x in r["rules"]}), "low": sorted({x for r in some for x in r["low"]})}
        for (source, label, way), some in sorted(ways.items())]}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("extract", "groups", "score"))
    parser.add_argument("folder", type=Path)
    parser.add_argument("--only", help="extract one source")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error(f"{args.output} already exists")
    selection = json.loads((REPORT / "selection.json").read_text(encoding="utf-8"))
    if args.action == "extract":
        result = {item["id"]: extract(args.folder, item) for item in selection if args.only in (None, item["id"])}
    else:
        result = {"groups": groups, "score": score}[args.action](args.folder, selection)
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=1)
            stream.write("\n")
    print(json.dumps(result.get("summary", result), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
