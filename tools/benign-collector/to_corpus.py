#!/usr/bin/env python3
"""Chuyen output an danh cua benign-collector ve schema JSONL phang ma detector
(detector/detect.py) dang doc: moi dong la 1 event Sysmon phang, gan
label=benign, tier=organic.

Kiem tra schema:
- Loi (record bi bo, bao ro file:dong): EventID khong hop le/khac 1,3,
  UtcTime thieu hoac khong parse duoc, ProcessGuid thieu.
- Canh bao (van ghi, detector se danh dau incomplete): thieu field can cho
  PROCESS_FIELDS voi EID1 (Image, OriginalFileName, CommandLine,
  ParentProcessGuid, ParentImage, ParentCommandLine) hoac field EID3 cot loi.

Cach dung:
  python to_corpus.py --in collected-anon --out corpus_benign_organic.jsonl
  python to_corpus.py --in collected-anon --out out.jsonl --force
  python to_corpus.py --in collected-anon --out out.jsonl \
      --reference ..\\..\\dataset_benign_mshta\\logs\\BEN-M01-01-sysmon.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

VERSION = "1.0"
COMPUTER_PLACEHOLDER = "ANONYMIZED"
LABEL = "benign"
TIER = "organic"

# Thu tu field giu trong record corpus (giong corpus cu dataset_benign_mshta).
FIELD_ORDER = {
    1: (
        "UtcTime", "RuleName", "ProcessGuid", "ProcessId", "Image", "FileVersion",
        "Description", "Product", "Company", "OriginalFileName", "CommandLine",
        "CurrentDirectory", "User", "TerminalSessionId", "IntegrityLevel", "Hashes",
        "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine",
        "ParentUser",
    ),
    3: (
        "UtcTime", "RuleName", "ProcessGuid", "ProcessId", "Image", "User", "Protocol",
        "Initiated", "SourceIsIpv6", "SourceIp", "SourceIpClass", "SourceHostname",
        "SourcePort", "SourcePortName", "DestinationIsIpv6", "DestinationIp",
        "DestinationIpClass", "DestinationHostname", "DestinationPort",
        "DestinationPortName",
    ),
}

HARD_REQUIRED = ("UtcTime", "ProcessGuid")
SOFT_REQUIRED = {
    1: ("Image", "OriginalFileName", "CommandLine", "ParentProcessGuid",
        "ParentImage", "ParentCommandLine"),
    3: ("Image", "Protocol", "Initiated", "DestinationIpClass", "DestinationPort"),
}


def parse_utc(value):
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


def flatten(envelope: dict):
    """Tra ve (record, error, warnings)."""
    fields = envelope.get("fields") or {}
    try:
        event_id = int(envelope.get("event_id", fields.get("EventID")))
    except (TypeError, ValueError):
        return None, "thieu/sai event_id", []
    if event_id not in (1, 3):
        return None, f"EventID {event_id} khong ho tro (chi 1,3)", []
    problems = []
    utc = fields.get("UtcTime")
    if not utc or parse_utc(utc) is None:
        problems.append("UtcTime thieu hoac khong parse duoc")
    if not fields.get("ProcessGuid"):
        problems.append("ProcessGuid thieu")
    if problems:
        return None, "; ".join(problems), []
    record: dict = {
        "EventID": event_id,
        "UtcTime": utc,
        "Computer": COMPUTER_PLACEHOLDER,
    }
    for name in FIELD_ORDER[event_id]:
        if name in fields:
            record[name] = fields[name]
    warnings = [f"thieu {k}" for k in SOFT_REQUIRED[event_id] if k not in record]
    record["label"] = LABEL
    record["tier"] = TIER
    return record, None, warnings


def load_reference_keys(path: Path) -> set[str] | None:
    """Doc dai cot key cua mot file corpus cu de doi chieu."""
    keys: set[str] = set()
    try:
        with path.open("r", encoding="utf-8-sig") as stream:
            for line in stream:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    keys.update(obj.keys())
    except OSError as error:
        print(f"[!] Khong doc duoc reference: {error}")
        return None
    return keys


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--in", dest="inp", type=Path, required=True,
                        help="File/thu muc JSONL da an danh (output cua anonymize.py)")
    parser.add_argument("--out", dest="out", type=Path, required=True,
                        help="File corpus JSONL dau ra")
    parser.add_argument("--force", action="store_true",
                        help="Ghi de file output neu da ton tai")
    parser.add_argument("--strict", action="store_true",
                        help="Thoat voi exit code != 0 neu co loi schema")
    parser.add_argument("--reference", type=Path,
                        help="File corpus cu dung de doi chieu bo key")
    args = parser.parse_args(argv)

    inp = args.inp.expanduser().resolve()
    if inp.is_file():
        files = [inp]
    elif inp.is_dir():
        files = [p for p in sorted(inp.glob("*.jsonl"))
                 if p.name not in {"dropped.jsonl"}]
    else:
        raise SystemExit(f"[!] Duong dan input khong ton tai: {inp}")
    if not files:
        raise SystemExit(f"[!] Khong thay file .jsonl nao trong {inp}")

    reference_keys = load_reference_keys(args.reference) if args.reference else None
    if reference_keys is not None and reference_keys:
        print(f"[i] Doi chieu voi reference: {args.reference.name} "
              f"({len(reference_keys)} key)")

    records: list[tuple[datetime, dict]] = []
    errors: list[str] = []
    warnings: list[str] = []
    seen: set = set()
    duplicates = 0

    for path in files:
        with path.open("r", encoding="utf-8-sig") as stream:
            for line_no, raw_line in enumerate(stream, 1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    envelope = json.loads(line)
                except json.JSONDecodeError as error:
                    errors.append(f"{path.name}:{line_no}: JSON khong hop le ({error.msg})")
                    continue
                if not isinstance(envelope, dict):
                    errors.append(f"{path.name}:{line_no}: dong phai la JSON object")
                    continue
                record, error, warns = flatten(envelope)
                if error:
                    errors.append(f"{path.name}:{line_no}: {error}")
                    continue
                for warn in warns:
                    warnings.append(f"{path.name}:{line_no}: {warn}")
                if reference_keys:
                    unknown = [k for k in record if k not in reference_keys
                               and k not in {"label", "tier"}]
                    if unknown:
                        warnings.append(f"{path.name}:{line_no}: key ngoai schema corpus cu: "
                                        + ", ".join(sorted(unknown)))
                rid = envelope.get("record_id")
                if rid is not None:
                    key = ("rid", record["EventID"], rid)
                else:
                    key = ("hash", hashlib.sha256(json.dumps(record, sort_keys=True).encode()).hexdigest())
                if key in seen:
                    duplicates += 1
                    continue
                seen.add(key)
                when = parse_utc(record["UtcTime"])
                records.append((when, record))

    if not records:
        print("[!] Khong ghi duoc record nao tu input.")
        for message in errors[:10]:
            print(f"    LOI: {message}")
        return 1

    records.sort(key=lambda item: (item[0], json.dumps(item[1], sort_keys=True)))
    out_path = args.out.expanduser().resolve()
    if out_path.exists() and not args.force:
        raise SystemExit(f"[!] File output da ton tai: {out_path} (dung --force de ghi de)")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("x" if not args.force else "w", encoding="utf-8", newline="\n") as stream:
        for _, record in records:
            stream.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")

    eid1 = sum(1 for _, r in records if r["EventID"] == 1)
    eid3 = sum(1 for _, r in records if r["EventID"] == 3)
    print()
    print("== TO_CORPUS HOAN TAT ==")
    print(f"  Ghi: {len(records)} record ({eid1} EID1, {eid3} EID3) -> {out_path}")
    print(f"  Label: label={LABEL}, tier={TIER} | Computer={COMPUTER_PLACEHOLDER}")
    print(f"  Trung lap bo qua: {duplicates}")
    print(f"  Canh bao schema (van ghi): {len(warnings)}")
    for message in warnings[:10]:
        print(f"    CHU Y: {message}")
    print(f"  Loi schema (bi bo): {len(errors)}")
    for message in errors[:10]:
        print(f"    LOI: {message}")
    if errors and args.strict:
        return 2
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
