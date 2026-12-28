#!/usr/bin/env python3
"""Round 8 (Gói 8B): frozen r8 detector vs r3 on Cerberus, PROVCON, DeceptionPro, and Thcrull CAPEv2 reports.

    python3 -I tools/round8.py fetch raw/datasets/round8-20261225 [--only ID]
    python3 -I tools/round8.py extract raw/datasets/round8-20261225 [--only ID]
    python3 -I tools/round8.py groups raw/datasets/round8-20261225
    python3 -I tools/round8.py score raw/datasets/round8-20261225 --output NEW.json

fetch: downloads non-streaming items (Cerberus, PROVCON + annotations, DeceptionPro) and verifies pinned hashes.
extract: parses EVTX zips, DeceptionPro EDR JSON/GZ, and streams Thcrull CAPEv2 JSON reports in memory (checkpointed).
groups: writes the sheet to label. Neither extract nor groups runs the detector.
score: verifies freeze.txt and labels.json, then runs r8 and r3 once.
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import gzip
import hashlib
import json
import ntpath
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from detector.detect import _arguments
from nextron_baseline import CHUNK, WANTED, flatten as flatten_xml, is_target, read_chunks
from round5 import groups, pattern, score_source, seen_patterns, tally, targets
from round7 import frozen
from score_external_attacks import binary_of

REPORT = ROOT / "reports/round8-20261225"
EARLIER = ("round5-20261224", "round6-20261224", "round7-20261224")
MENTION = (b"rundll32", b"mshta")
HOST_PORT_RE = re.compile(r"^\[?([^\]]+)\]?:(\d+)$")


# --- hash & download ---------------------------------------------------------

def verify_bytes(data, member):
    """Verify exact size and pinned hash (sha256 or git_blob SHA-1)."""
    if len(data) != member["size"]:
        raise ValueError(f"{member['path']}: size {len(data)} != expected {member['size']}")
    kind = member.get("hash_kind", "sha256")
    if kind == "sha256":
        got = hashlib.sha256(data).hexdigest()
    elif kind == "git_blob":
        got = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    else:
        raise ValueError(f"{member['path']}: unsupported hash_kind {kind!r}")
    if got != member["hash"]:
        raise ValueError(f"{member['path']}: {kind} {got} != expected {member['hash']}")


def download_bytes(url, timeout=180, retries=6):
    request = urllib.request.Request(url, headers={"User-Agent": "LOLBin-Round8/1.0"})
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as answer:
                return answer.read()
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == retries - 1:
                raise
            wait = error.headers.get("Retry-After")
            time.sleep(int(wait) if wait and wait.isdigit() else 5 * (attempt + 1))
        except (TimeoutError, OSError, urllib.error.URLError):
            if attempt == retries - 1:
                raise
            time.sleep(3 * (attempt + 1))


def member_url(item, member):
    encoded = urllib.parse.quote(member["path"], safe="/")
    return item["url"].format(path=encoded)


def fetch(folder, selection, download=download_bytes, only=None):
    """Download non-streaming items (and reference annotations) with hash verification."""
    done = {}
    for item in selection["items"]:
        if item["kind"] == "cape_hf_stream" or only not in (None, item["id"]):
            continue
        target = folder / item["id"]
        target.mkdir(parents=True, exist_ok=True)
        files = 0
        total_bytes = 0
        for member in item["members"]:
            rel = Path(member["path"])
            dest = target / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.exists():
                data = download(member_url(item, member))
                verify_bytes(data, member)
                part = dest.with_suffix(dest.suffix + ".part")
                part.write_bytes(data)
                part.rename(dest)
            else:
                if dest.stat().st_size != member["size"]:
                    raise ValueError(f"{dest}: existing size {dest.stat().st_size} != expected {member['size']}")
            files += 1
            total_bytes += dest.stat().st_size
        ann_count = 0
        for ann in item.get("annotations", []):
            dest = target / "annotations" / ann["path"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.exists():
                data = download(member_url(item, ann))
                verify_bytes(data, ann)
                part = dest.with_suffix(dest.suffix + ".part")
                part.write_bytes(data)
                part.rename(dest)
            else:
                if dest.stat().st_size != ann["size"]:
                    raise ValueError(f"{dest}: existing size != expected {ann['size']}")
            ann_count += 1
        done[item["id"]] = {"files": files, "bytes": total_bytes, "annotations": ann_count}
    return done


# --- evtx_zip reader ---------------------------------------------------------

def _read_evtx_via_pyevtx_rs(path):
    """Fallback for EVTX files where python-evtx hits template bugs (e.g. NLME-*.evtx)."""
    script = (
        "import json, sys; from evtx import PyEvtxParser\n"
        "p = PyEvtxParser(sys.argv[1])\n"
        "for r in p.records():\n"
        "    xml = r.get('data', '')\n"
        "    low = xml.lower()\n"
        "    print(json.dumps({'ts': r.get('timestamp', ''), 'xml': xml if ('rundll32' in low or 'mshta' in low) else None}))\n"
    )
    uv = shutil.which("uv")
    if not uv:
        return None
    proc = subprocess.Popen(
        [uv, "run", "--quiet", "--with", "evtx", "python3", "-c", script, str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    events, total, damaged, hours = [], 0, 0, set()
    for line in proc.stdout:
        row = json.loads(line)
        total += 1
        ts = row.get("ts") or ""
        if ts:
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00").replace(" UTC", "+00:00"))
                hours.add(int(dt.astimezone(timezone.utc).timestamp()) // 3600)
            except ValueError:
                pass
        xml = row.get("xml")
        if xml:
            try:
                event = flatten_xml(xml)
            except Exception:
                damaged += 1
            else:
                if event["EventID"] in WANTED and is_target(event):
                    events.append(event)
    stderr = proc.stderr.read()
    code = proc.wait()
    if code != 0:
        raise RuntimeError(f"pyevtx-rs failed on {path.name}: {stderr[:300]}")
    return events, total, damaged, hours


def _read_evtx_file(path, step=100):
    size = path.stat().st_size
    if size < 0x1000 + CHUNK:
        return [], 0, 0, set(), "python-evtx"
    first = range(0, size // CHUNK + 1, step)
    with ProcessPoolExecutor(4) as pool:
        parts = list(pool.map(read_chunks, [path] * len(first), first, [i + step for i in first]))
    events = [e for p in parts for e in p[0]]
    total = sum(p[1] for p in parts)
    damaged = sum(p[2] for p in parts)
    hours = set().union(*(p[3] for p in parts)) if parts else set()
    if damaged > 0:
        alt = _read_evtx_via_pyevtx_rs(path)
        if alt is not None:
            return (*alt, "pyevtx-rs")
    return events, total, damaged, hours, "python-evtx"


def extract_evtx_zip(folder, item):
    events = []
    evtx_files = []
    total_records = 0
    damaged = 0
    machines = set()
    all_hours = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for member in item["members"]:
            zpath = folder / item["id"] / member["path"]
            data = zpath.read_bytes()
            verify_bytes(data, member)
            with zipfile.ZipFile(zpath) as archive:
                names = [n for n in archive.namelist() if n.casefold().endswith(".evtx")]
                chosen = [n for n in names if "sysmon" in n.casefold()] or names
                for name in chosen:
                    out = tmp_path / f"{hashlib.sha1((member['path'] + ':' + name).encode()).hexdigest()[:12]}.evtx"
                    out.write_bytes(archive.read(name))
                    ev, rec, dmg, hrs, parser_name = _read_evtx_file(out)
                    events.extend(ev)
                    total_records += rec
                    damaged += dmg
                    all_hours += len(hrs)
                    machines.update(e.get("Computer", "") for e in ev if e.get("Computer"))
                    evtx_files.append({"zip": member["path"], "member": name, "parser": parser_name, "records": rec, "damaged": dmg, "kept": len(ev)})
    unique = {json.dumps(e, ensure_ascii=False, sort_keys=True): e for e in events}
    (folder / f"{item['id']}.jsonl").write_text("".join(line + "\n" for line in unique), encoding="utf-8")
    kept_counts = Counter(e["EventID"] for e in unique.values())
    facts = {
        "zips": len(item["members"]),
        "evtx_members": len(evtx_files),
        "records": total_records,
        "damaged": damaged,
        "duplicates": len(events) - len(unique),
        "machines": len(machines),
        "hours_sum": all_hours,
        "kept": {str(k): v for k, v in sorted(kept_counts.items())},
        "targets": dict(Counter(binary_of(e) for e in unique.values() if e["EventID"] == 1 and binary_of(e))),
        "evtx_details": evtx_files,
    }
    (folder / f"{item['id']}.facts.json").write_text(json.dumps(facts, indent=1) + "\n", encoding="utf-8")
    return facts


# --- DeceptionPro EDR JSON reader --------------------------------------------

def _split_endpoint(value):
    if isinstance(value, dict):
        ip = str(value.get("IP_ADDRESS") or value.get("ip") or "").strip()
        port = value.get("PORT")
        if port is None:
            port = value.get("port")
        return ip, "" if port is None else str(port).strip()
    text = str(value or "").strip()
    match = HOST_PORT_RE.match(text)
    if match:
        return match.group(1), match.group(2)
    return text, ""


def _decompress_all(data):
    while data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    return data


def _deceptionpro_walk(node, host, parent, out, counts, fallback_pid=None):
    if not isinstance(node, dict):
        return
    pid = str(node.get("pid") or node.get("PID") or node.get("process_id") or fallback_pid or "")
    cmd = str(node.get("cmd") or node.get("command_line") or "")
    when = str(node.get("time") or node.get("timestamp") or "")
    image = str(node.get("file_path") or node.get("image") or node.get("path") or "")
    if not pid and not image and not cmd:
        return
    tag = hashlib.sha1(f"{when}|{cmd}|{image}".encode("utf-8", "replace")).hexdigest()[:8]
    guid = f"{host}-{pid or '0'}-{tag}"
    counts["processes"] += 1

    ev1 = {
        "EventID": 1,
        "UtcTime": when,
        "Computer": host,
        "ProcessGuid": guid,
        "ProcessId": pid,
        "Image": image,
        "CommandLine": cmd,
    }
    if parent is not None:
        ev1["ParentProcessGuid"] = parent["ProcessGuid"]
        ev1["ParentImage"] = parent["Image"]
        ev1["ParentCommandLine"] = parent["CommandLine"]
    if is_target(ev1):
        out.append(ev1)

    net = node.get("network")
    if isinstance(net, dict):
        for conn in net.get("network_connections") or []:
            if not isinstance(conn, dict):
                continue
            activities = conn.get("NETWORK_ACTIVITY")
            items = activities if isinstance(activities, list) else [conn]
            for act in items:
                if not isinstance(act, dict):
                    continue
                src_ip, src_port = _split_endpoint(act.get("SOURCE") or act.get("src"))
                dst_ip, dst_port = _split_endpoint(act.get("DESTINATION") or act.get("dst"))
                if not dst_ip:
                    continue
                outgoing = act.get("IS_OUTGOING")
                initiated = "true" if outgoing in (True, 1) or str(outgoing).casefold() in ("true", "1") else "false"
                ts = act.get("TIMESTAMP")
                ev3_time = ts if isinstance(ts, str) and "-" in ts else when
                ev3 = {
                    "EventID": 3,
                    "UtcTime": ev3_time,
                    "Computer": host,
                    "ProcessGuid": guid,
                    "ProcessId": pid,
                    "Image": image,
                    "Protocol": str(act.get("PROTOCOL") or "").lower(),
                    "Initiated": initiated,
                    "SourceIp": src_ip,
                    "SourcePort": src_port,
                    "DestinationIp": dst_ip,
                    "DestinationPort": dst_port,
                }
                if is_target(ev3):
                    out.append(ev3)
        for req in net.get("dns_requests") or []:
            if not isinstance(req, dict):
                continue
            domain = str(req.get("DOMAIN_NAME") or req.get("domain") or "").strip()
            if not domain:
                continue
            ev22 = {
                "EventID": 22,
                "UtcTime": str(req.get("TIMESTAMP") or when),
                "Computer": host,
                "ProcessGuid": guid,
                "ProcessId": pid,
                "Image": image,
                "QueryName": domain,
                "QueryResults": str(req.get("CNAME") or ""),
            }
            if is_target(ev22):
                out.append(ev22)

    children = node.get("children")
    if isinstance(children, dict):
        for cpid, child in children.items():
            _deceptionpro_walk(child, host, ev1, out, counts, fallback_pid=cpid)
    elif isinstance(children, list):
        for child in children:
            _deceptionpro_walk(child, host, ev1, out, counts)


def parse_deceptionpro_bytes(data, member_path):
    """Parse one DeceptionPro EDR JSON (possibly gzip or double-gzip) file into flat events."""
    raw = _decompress_all(data)
    doc = json.loads(raw)
    name = Path(member_path).name
    host = name.split("_", 1)[0].split(".", 1)[0]
    out, counts = [], Counter()
    plist = doc.get("process_list") if isinstance(doc, dict) else None
    if plist is None and isinstance(doc, dict) and doc and all(
        isinstance(k, str) and k.isdigit() and isinstance(v, dict) for k, v in doc.items()
    ):
        plist = doc
    if isinstance(plist, dict):
        for pid, node in plist.items():
            _deceptionpro_walk(node, host, None, out, counts, fallback_pid=pid)
    elif isinstance(plist, list):
        for node in plist:
            _deceptionpro_walk(node, host, None, out, counts)
    else:
        raise ValueError(f"{member_path}: missing process_list (top keys: {sorted(doc.keys()) if isinstance(doc, dict) else type(doc).__name__})")
    return out, counts


def extract_deceptionpro(folder, item):
    events = []
    counts = Counter()
    damaged = 0
    hosts = set()
    file_facts = []
    for member in item["members"]:
        fpath = folder / item["id"] / member["path"]
        data = fpath.read_bytes()
        verify_bytes(data, member)
        try:
            ev, cnt = parse_deceptionpro_bytes(data, member["path"])
        except (ValueError, KeyError, TypeError, OSError):
            damaged += 1
            file_facts.append({"path": member["path"], "error": True})
            continue
        events.extend(ev)
        counts.update(cnt)
        host = Path(member["path"]).name.split("_", 1)[0].split(".", 1)[0]
        hosts.add(host)
        file_facts.append({"path": member["path"], "host": host, "processes": cnt["processes"], "kept": len(ev)})
    unique = {json.dumps(e, ensure_ascii=False, sort_keys=True): e for e in events}
    (folder / f"{item['id']}.jsonl").write_text("".join(line + "\n" for line in unique), encoding="utf-8")
    kept_counts = Counter(e["EventID"] for e in unique.values())
    facts = {
        "files": len(item["members"]),
        "hosts": len(hosts),
        "total_processes": counts["processes"],
        "damaged": damaged,
        "duplicates": len(events) - len(unique),
        "kept": {str(k): v for k, v in sorted(kept_counts.items())},
        "targets": dict(Counter(binary_of(e) for e in unique.values() if e["EventID"] == 1 and binary_of(e))),
        "file_details": file_facts,
    }
    (folder / f"{item['id']}.facts.json").write_text(json.dumps(facts, indent=1) + "\n", encoding="utf-8")
    return facts


# --- CAPEv2 streaming reader (Thcrull) ---------------------------------------

def _cape_command_line(node):
    env = node.get("environ")
    env_cmd = (env.get("CommandLine") or env.get("command_line")) if isinstance(env, dict) else None
    val = node.get("command_line") or env_cmd
    return str(val) if val not in (None, "") else ""


def _walk_cape_tree(node, parent_pid, info_by_pid, root_pids):
    if not isinstance(node, dict):
        return
    pid = node.get("pid")
    if pid is None:
        pid = node.get("process_id")
    if pid is None:
        return
    pid = str(pid)
    if parent_pid is None:
        root_pids.add(pid)
    entry = info_by_pid.setdefault(pid, {})
    if parent_pid is not None:
        entry.setdefault("parent_id", parent_pid)
    for dst, keys in (
        ("name", ("process_name", "name")),
        ("path", ("module_path", "process_path", "filename")),
        ("first_seen", ("first_seen",)),
    ):
        if not entry.get(dst):
            for k in keys:
                val = node.get(k)
                if val not in (None, ""):
                    entry[dst] = str(val)
                    break
    if not entry.get("command_line"):
        cmd = _cape_command_line(node)
        if cmd:
            entry["command_line"] = cmd
    children = node.get("children")
    if isinstance(children, list):
        for child in children:
            _walk_cape_tree(child, pid, info_by_pid, root_pids)


def _cape_image(name, path, command, sample_id, target_name):
    """Best image path from CAPEv2 fields, stripping sandbox folder for the sample itself."""
    image = path or ""
    if not image and command:
        match = re.match(r'\s*(?:"([^"]+)"|(\S+))', command)
        cand = (match[1] or match[2]) if match else ""
        if cand and "\\" in cand and ntpath.basename(cand).casefold() == name.casefold():
            image = cand
    if not image:
        image = name
    low = image.casefold()
    if len(sample_id) >= 16 and sample_id[:16].casefold() in low:
        image = ntpath.basename(image)
    elif target_name and len(target_name) >= 8 and target_name.casefold() == ntpath.basename(image).casefold():
        image = ntpath.basename(image)
    return image


def parse_cape_report(data, member_path):
    """Parse one CAPEv2 JSON report bytes into (kept_events, opened_guids, had_mention, process_count)."""
    low = data.lower()
    if not any(m in low for m in MENTION):
        return [], [], False, 0
    report = json.loads(data)
    if not isinstance(report, dict):
        raise ValueError(f"{member_path}: report root is not a JSON object")
    stem = Path(member_path).stem
    sample_id = stem.split("_task_", 1)[0]
    target_name = str(((report.get("target") or {}).get("file") or {}).get("name") or "")
    behavior = report.get("behavior") or {}
    info_by_pid = {}
    root_pids = set()

    for proc in behavior.get("processes") or []:
        if not isinstance(proc, dict):
            continue
        pid = proc.get("process_id")
        if pid is None:
            pid = proc.get("pid")
        if pid is None:
            continue
        pid = str(pid)
        entry = info_by_pid.setdefault(pid, {})
        ppid = proc.get("parent_id")
        if ppid is not None and str(ppid) not in ("", "0", "-1"):
            entry["parent_id"] = str(ppid)
        for dst, keys in (
            ("name", ("process_name", "name")),
            ("path", ("module_path", "process_path", "filename")),
            ("first_seen", ("first_seen",)),
        ):
            if not entry.get(dst):
                for k in keys:
                    val = proc.get(k)
                    if val not in (None, ""):
                        entry[dst] = str(val)
                        break
        if not entry.get("command_line"):
            cmd = _cape_command_line(proc)
            if cmd:
                entry["command_line"] = cmd

    raw_tree = behavior.get("processtree")
    roots = raw_tree if isinstance(raw_tree, list) else ([raw_tree] if isinstance(raw_tree, dict) else [])
    for root in roots:
        _walk_cape_tree(root, None, info_by_pid, root_pids)

    # Fallback: any process without a known parent in the map is a root.
    for pid, entry in info_by_pid.items():
        if not entry.get("parent_id") or entry.get("parent_id") not in info_by_pid:
            root_pids.add(pid)

    prefix = sample_id[:16]
    events_by_pid = {}
    for pid, entry in info_by_pid.items():
        name = entry.get("name") or ntpath.basename(entry.get("path") or "")
        command = (entry.get("command_line") or "").strip()
        image = _cape_image(name, entry.get("path") or "", command, sample_id, target_name)
        events_by_pid[pid] = {
            "EventID": 1,
            "UtcTime": str(entry.get("first_seen") or "").replace(",", "."),
            "Computer": sample_id,
            "ProcessGuid": f"{prefix}-{pid}",
            "ProcessId": pid,
            "Image": image,
            "CommandLine": command,
        }

    for pid, entry in info_by_pid.items():
        ppid = entry.get("parent_id")
        if ppid and ppid in events_by_pid:
            parent = events_by_pid[ppid]
            events_by_pid[pid].update(
                ParentProcessGuid=parent["ProcessGuid"],
                ParentImage=parent["Image"],
                ParentCommandLine=parent["CommandLine"],
            )

    # Exclude sandbox-launched LOLBins opening the sample itself (same rule as round5.py).
    opened = set()
    ordered_pids = sorted(events_by_pid, key=lambda p: (events_by_pid[p]["UtcTime"], int(p) if p.isdigit() else 0, p))
    changed = True
    while changed:
        changed = False
        for pid in ordered_pids:
            ev = events_by_pid[pid]
            if ev["ProcessGuid"] in opened or not binary_of(ev):
                continue
            is_root = pid in root_pids
            names_sample = len(prefix) >= 16 and prefix.casefold() in ev["CommandLine"].casefold()
            parent_guid = ev.get("ParentProcessGuid")
            respawn = (
                parent_guid in opened
                and _arguments(ev["CommandLine"]) == _arguments(ev.get("ParentCommandLine", ""))
            )
            if is_root or names_sample or respawn:
                opened.add(ev["ProcessGuid"])
                changed = True

    kept = [ev for ev in (events_by_pid[p] for p in ordered_pids) if is_target(ev)]
    return kept, sorted(opened), True, len(events_by_pid)


def extract_cape_stream(folder, item, download=download_bytes, workers=6):
    folder.mkdir(parents=True, exist_ok=True)
    cache_path = folder / f"{item['id']}.cache.jsonl"
    cached = {}
    if cache_path.exists():
        for line in cache_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                cached[rec["path"]] = rec

    pending = [m for m in item["members"] if m["path"] not in cached]
    lock = threading.Lock()

    def process_one(member):
        data = download(member_url(item, member))
        verify_bytes(data, member)
        try:
            kept, opened, had_mention, n_procs = parse_cape_report(data, member["path"])
            damaged = 0
        except (ValueError, KeyError, TypeError):
            kept, opened, had_mention, n_procs, damaged = [], [], True, 0, 1
        return {
            "path": member["path"],
            "events": kept,
            "opened": opened,
            "had_mention": had_mention,
            "processes": n_procs,
            "damaged": damaged,
        }

    if pending:
        with cache_path.open("a", encoding="utf-8") as stream, ThreadPoolExecutor(workers) as pool:
            futures = {pool.submit(process_one, m): m for m in pending}
            done_now = 0
            for fut in as_completed(futures):
                rec = fut.result()
                with lock:
                    stream.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    stream.flush()
                    cached[rec["path"]] = rec
                    done_now += 1
                    if done_now % 50 == 0 or done_now == len(pending):
                        print(f"[{item['id']}] streamed {done_now}/{len(pending)} (total {len(cached)}/{len(item['members'])})", flush=True)

    events = []
    opened = []
    mentions = 0
    damaged = 0
    total_procs = 0
    reports_with_target = 0
    for m in item["members"]:
        rec = cached[m["path"]]
        events.extend(rec["events"])
        opened.extend(rec["opened"])
        mentions += bool(rec["had_mention"])
        damaged += rec["damaged"]
        total_procs += rec["processes"]
        if any(e["EventID"] == 1 and binary_of(e) for e in rec["events"]):
            reports_with_target += 1

    unique = {json.dumps(e, ensure_ascii=False, sort_keys=True): e for e in events}
    (folder / f"{item['id']}.jsonl").write_text("".join(line + "\n" for line in unique), encoding="utf-8")
    kept_counts = Counter(e["EventID"] for e in unique.values())
    facts = {
        "reports": len(item["members"]),
        "reports_with_mention": mentions,
        "reports_with_target": reports_with_target,
        "total_processes": total_procs,
        "damaged": damaged,
        "duplicates": len(events) - len(unique),
        "kept": {str(k): v for k, v in sorted(kept_counts.items())},
        "targets": dict(Counter(binary_of(e) for e in unique.values() if e["EventID"] == 1 and binary_of(e))),
        "started_by_sandbox": sorted(set(opened)),
    }
    (folder / f"{item['id']}.facts.json").write_text(json.dumps(facts, indent=1) + "\n", encoding="utf-8")
    return {k: (len(v) if k == "started_by_sandbox" else v) for k, v in facts.items()}


def extract(folder, selection, only=None):
    out = {}
    for item in selection["items"]:
        if only not in (None, item["id"]):
            continue
        if item["kind"] == "evtx_zip":
            out[item["id"]] = extract_evtx_zip(folder, item)
        elif item["kind"] == "deceptionpro":
            out[item["id"]] = extract_deceptionpro(folder, item)
        elif item["kind"] == "cape_hf_stream":
            out[item["id"]] = extract_cape_stream(folder, item)
        else:
            raise ValueError(f"Unsupported kind: {item['kind']}")
    return out


# --- scoring -----------------------------------------------------------------

def _views(rows, seen, need_all):
    parts = {
        "all": rows,
        **{b: [r for r in rows if r["binary"] == b] for b in ("mshta", "rundll32")},
        "not_seen_before": [r for r in rows if r["pattern"] not in seen],
    }
    return {
        name: {
            "ways": tally(some, ("pattern",), need_all),
            "ways_r3": tally(some, ("pattern",), need_all, "rules_r3"),
            "processes": tally(some, ("source", "host", "guid"), False),
            "processes_r3": tally(some, ("source", "host", "guid"), False, "rules_r3"),
            "hosts_or_samples": tally(some, ("source", "host"), False),
        }
        for name, some in parts.items()
    }


def summarize(rows, seen, group_of):
    """Report Sysmon_EDR and CAPE separately, plus each source, for r8 and r3."""
    buckets = {
        "Sysmon_EDR": [r for r in rows if group_of[r["source"]] == "Sysmon_EDR"],
        "CAPE": [r for r in rows if group_of[r["source"]] == "CAPE"],
    }
    for source in sorted(group_of):
        buckets[source] = [r for r in rows if r["source"] == source]

    count = lambda some, field: dict(Counter(x for r in some for x in r[field]).most_common())
    report = {}
    for name, some in buckets.items():
        section = {}
        for label in ("abuse", "benign", "unclear"):
            chosen = [r for r in some if r["label"] == label]
            section[label] = {
                **_views(chosen, seen, label == "abuse"),
                "rules": count(chosen, "rules"),
                "rules_r3": count(chosen, "rules_r3"),
                "only_rule": dict(Counter(r["rules"][0] for r in chosen if len(r["rules"]) == 1).most_common()),
                "low_only": count([r for r in chosen if not r["rules"]], "low"),
            }
        report[name] = section
    return report


def score(folder, selection):
    for line in (REPORT / "freeze.txt").read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"{name} changed after the freeze")
    items = selection["items"]
    labels = json.loads((REPORT / "labels.json").read_text(encoding="utf-8"))
    missing = [
        (item["id"], way)
        for item in items
        for e in targets(folder, item)[1]
        if (way := pattern(binary_of(e), e["CommandLine"])) not in labels["patterns"].get(item["id"], {})
        and e["ProcessGuid"] not in labels["processes"]
    ]
    if missing:
        raise ValueError(f"{len(missing)} processes have no label, for example {missing[0]}")

    seen = seen_patterns()
    for name in EARLIER:
        seen |= {
            way
            for ways in json.loads((REPORT.parent / name / "labels.json").read_text(encoding="utf-8"))["patterns"].values()
            for way in ways
        }

    rows, sources, old = [], {}, frozen("26-rules-r3")
    for item in items:
        events, _ = targets(folder, item)
        score_item = item
        if item["kind"] == "cape_hf_stream" and any(not e.get("UtcTime") for e in events):
            score_item = {**item, "kind": "cape_md"}
        found, sources[item["id"]] = score_source(folder, score_item, labels, old)
        rows += [{**{k: v for k, v in r.items() if k != "rules_r2"}, "rules_r3": r["rules_r2"]} for r in found]

    with (folder / "scored.jsonl").open("x", encoding="utf-8") as stream:
        stream.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)

    facts = {item["id"]: json.loads((folder / f"{item['id']}.facts.json").read_text(encoding="utf-8")) for item in items}
    for f in facts.values():
        if "started_by_sandbox" in f:
            f["started_by_sandbox"] = len(f["started_by_sandbox"])
    group_of = {item["id"]: item["group"] for item in items}
    ways = defaultdict(list)
    for r in rows:
        ways[r["source"], r["label"], r["pattern"]].append(r)

    return {
        "summary": summarize(rows, seen, group_of),
        "sources": {name: {**facts[name], **sources[name]} for name in sources},
        "patterns": [
            {
                "source": source,
                "label": label,
                "pattern": way,
                "seen_before": way in seen,
                "processes": len(some),
                "hosts_or_samples": len({r["host"] for r in some}),
                "alerted": sum(bool(r["rules"]) for r in some),
                "alerted_r3": sum(bool(r["rules_r3"]) for r in some),
                "rules": sorted({x for r in some for x in r["rules"]}),
                "rules_r3": sorted({x for r in some for x in r["rules_r3"]}),
                "low": sorted({x for r in some for x in r["low"]}),
            }
            for (source, label, way), some in sorted(ways.items())
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("fetch", "extract", "groups", "score"))
    parser.add_argument("folder", type=Path)
    parser.add_argument("--only", help="fetch/extract one source id")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error(f"{args.output} already exists")
    selection = json.loads((REPORT / "selection.json").read_text(encoding="utf-8"))
    if args.action == "fetch":
        result = fetch(args.folder, selection, only=args.only)
    elif args.action == "extract":
        result = extract(args.folder, selection, only=args.only)
    elif args.action == "groups":
        result = groups(args.folder, selection["items"])
    else:
        result = score(args.folder, selection)
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, indent=1)
            stream.write("\n")
    print(json.dumps(result.get("summary", result), ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
