"""Summarize a captured VM run; never infer ground-truth labels or success."""

import argparse
from collections import Counter
import json
from pathlib import Path

from detector.detect import detect, read_jsonl


def main() -> None:
    parser = argparse.ArgumentParser(description="Review a Sysmon run before journaling")
    parser.add_argument("telemetry", type=Path)
    args = parser.parse_args()
    events = read_jsonl(args.telemetry)
    results = detect(events)
    counts = Counter(int(event["EventID"]) for event in events)
    print(json.dumps({
        "events": len(events),
        "event_ids": dict(counts),
        "processes": len(results),
        "alerts": sum(len(item["alerts"]) for item in results),
        "incomplete_processes": sum(bool(item["missing_fields"]) for item in results),
    }, ensure_ascii=False, indent=2))
    for item in results:
        image = item["Image"].replace("/", "\\").rsplit("\\", 1)[-1].lower()
        if image in {"mshta.exe", "rundll32.exe", "notepad.exe", "msedge.exe"} and (
            item["alerts"] or image in {"mshta.exe", "rundll32.exe", "notepad.exe"}
        ):
            print(json.dumps({key: item[key] for key in ("UtcTime", "Image", "ProcessGuid", "status", "alerts")}, ensure_ascii=False))
    print("Review timestamps and intended processes before creating the journal; no label is inferred from alerts.")


if __name__ == "__main__":
    main()
