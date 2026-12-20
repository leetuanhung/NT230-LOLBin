#!/usr/bin/env python3
"""Bang tom tat output da an danh cua benign-collector - XEM TRUOC KHI GUI.

In: so event, top Image, top ParentImage, ti le co network, phan lop IP,
port, cac dong bi loc (kem ly do), va cac redaction da thuc hien.

Cach dung:
  python preview.py --in collected-anon
"""
from __future__ import annotations

import argparse
import json
import ntpath
from collections import Counter
from pathlib import Path

VERSION = "1.0"
LOLBIN_NAMES = {"mshta.exe", "rundll32.exe"}


def win_basename(path) -> str:
    return ntpath.basename(str(path).strip().strip('"')).casefold()


def read_report(inp: Path) -> dict | None:
    report_path = inp / "anonymize-report.json" if inp.is_dir() else None
    if report_path and report_path.exists():
        try:
            return json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--in", dest="inp", type=Path, required=True,
                        help="Thu muc output da an danh (hoac 1 file .jsonl)")
    parser.add_argument("--top", type=int, default=15, help="So dong cho cac bang Top")
    args = parser.parse_args(argv)

    inp = args.inp.expanduser().resolve()
    if inp.is_file():
        files = [inp]
    elif inp.is_dir():
        files = [p for p in sorted(inp.glob("*.jsonl")) if p.name != "dropped.jsonl"]
    else:
        raise SystemExit(f"[!] Khong ton tai: {inp}")
    if not files:
        raise SystemExit(f"[!] Khong thay file .jsonl nao trong {inp}")

    total = eid1 = eid3 = 0
    images: Counter = Counter()
    parents: Counter = Counter()
    ip_classes: Counter = Counter()
    ports: Counter = Counter()
    protocols: Counter = Counter()
    lolbin: Counter = Counter()
    times: list[str] = []

    for path in files:
        with path.open("r", encoding="utf-8-sig") as stream:
            for line in stream:
                line = line.strip()
                if not line:
                    continue
                try:
                    envelope = json.loads(line)
                except json.JSONDecodeError:
                    continue
                fields = envelope.get("fields") or {}
                event_id = envelope.get("event_id")
                total += 1
                if event_id == 1:
                    eid1 += 1
                elif event_id == 3:
                    eid3 += 1
                when = fields.get("UtcTime")
                if when:
                    times.append(str(when))
                if fields.get("Image"):
                    images[str(fields["Image"])] += 1
                if fields.get("ParentImage"):
                    parents[str(fields["ParentImage"])] += 1
                if event_id == 3:
                    if fields.get("DestinationIpClass"):
                        ip_classes[str(fields["DestinationIpClass"])] += 1
                    if fields.get("DestinationPort"):
                        ports[str(fields["DestinationPort"])] += 1
                    if fields.get("Protocol"):
                        protocols[str(fields["Protocol"]).casefold()] += 1
                name = win_basename(fields.get("Image", ""))
                if name in LOLBIN_NAMES:
                    lolbin[name] += 1

    print("=" * 66)
    print("PREVIEW - KIEM TRA TRUOC KHI GUI")
    print("=" * 66)
    print(f"Nguon: {inp} ({len(files)} file)")
    net_share = (100.0 * eid3 / total) if total else 0.0
    print(f"Tong event: {total}  (EID1={eid1}, EID3={eid3} -> ti le co network: {net_share:.1f}%)")
    if times:
        print(f"Thoi gian: {min(times)} -> {max(times)}")
    if lolbin:
        print("LOLBin theo doi: " + ", ".join(f"{k}={v}" for k, v in sorted(lolbin.items())))

    def print_top(counter: Counter, title: str, limit: int) -> None:
        print(f"\n{title}:")
        if not counter:
            print("  (khong co)")
            return
        for value, count in counter.most_common(limit):
            print(f"  {count:>6}  {value}")
        if len(counter) > limit:
            print(f"  ... ({len(counter) - limit} gia tri khac)")

    print_top(images, f"Top Image ({min(args.top, len(images))}/{len(images)})", args.top)
    print_top(parents, f"Top ParentImage ({min(args.top, len(parents))}/{len(parents)})",
              min(args.top, 10))
    if ip_classes:
        print("\nDestinationIpClass: " + ", ".join(
            f"{k}={v}" for k, v in ip_classes.most_common()))
    print_top(ports, "DestinationPort (top 10)", 10)
    if protocols:
        print("\nProtocol: " + ", ".join(f"{k}={v}" for k, v in protocols.most_common()))

    report = read_report(inp)
    if report:
        dropped_fields = report.get("dropped_fields") or {}
        if dropped_fields:
            top = ", ".join(f"{k}={v}" for k, v in
                            Counter(dropped_fields).most_common(8))
            print(f"\nField da bo khi an danh: {top}")
        redactions = report.get("redactions") or {}
        if redactions:
            print("So dong co username/hostname/... bi thay: "
                  + json.dumps(redactions, ensure_ascii=False))
        if report.get("keep_public_ip"):
            print("(Che do --keep-public-ip: IP public duoc giu nguyen)")

    dropped_count = 0
    dropped_path = inp / "dropped.jsonl" if inp.is_dir() else None
    dropped_samples: list[str] = []
    if dropped_path and dropped_path.exists():
        with dropped_path.open("r", encoding="utf-8") as stream:
            for line in stream:
                line = line.strip()
                if not line:
                    continue
                dropped_count += 1
                if len(dropped_samples) < 10:
                    try:
                        entry = json.loads(line)
                        dropped_samples.append(
                            "{file}:{line_no} [{reason}] {preview}".format(**entry))
                    except (json.JSONDecodeError, KeyError):
                        dropped_samples.append(line[:160])
    print(f"\nDong bi loc (drop): {dropped_count}")
    for sample in dropped_samples:
        print(f"  - {sample}")

    print("=" * 66)
    print("NHAC: gui ZIP gom thu muc nay + corpus_benign_organic.jsonl.")
    print("KHONG gui: benign-salt.txt, collected-raw/ (log tho), setup-info.json.")
    print("=" * 66)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
