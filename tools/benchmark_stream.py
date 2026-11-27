"""Evaluate interleaved Sysmon captures as data without executing their contents."""

from argparse import ArgumentParser
from collections import Counter
from datetime import datetime, timezone
from itertools import islice
import json
from math import ceil
from pathlib import Path
import sys
from time import perf_counter
import tracemalloc
from uuid import NAMESPACE_URL, uuid5

from replay_rule_baseline import MANIFEST, capture_inputs
from detector.detect import _key, _utc, detect, read_jsonl
from detector.stream import StreamDetector


def prepare(captures, background_copies):
    events, cases = [], []
    epoch = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    for case, path in captures:
        copies = background_copies if case["label"] == "benign" else 1
        if not copies:
            continue
        source = read_jsonl(path)
        times = [_utc(event["UtcTime"]) for event in source]
        start = min(time.timestamp() for time in times)
        for copy in range(copies):
            group = f"{case['id']}:{copy}"
            mapped = []
            for original, time in zip(source, times):
                event = dict(original, Computer="REPLAY-VM")
                for field in ("ProcessGuid", "ParentProcessGuid"):
                    key = _key(original, field)
                    if key:
                        event[field] = str(uuid5(NAMESPACE_URL, f"{group}:{key}"))
                timestamp = epoch + time.timestamp() - start
                event["UtcTime"] = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
                mapped.append(event)
            events.extend(mapped)
            roots = {_key(mapped[index]) for index in case["target_event_indices"]}
            if case["label"] == "simulated_abuse":
                while True:
                    descendants = {_key(e) for e in mapped if e["EventID"] == 1
                                   and _key(e, "ParentProcessGuid") in roots}
                    if descendants <= roots:
                        break
                    roots.update(descendants)
            cases.append((case["label"], roots))
    return sorted(events, key=lambda event: event["UtcTime"]), cases


def counts(positive_keys, cases):
    result = Counter(TP=0, FP=0, TN=0, FN=0)
    for label, keys in cases:
        alerted = bool(keys & positive_keys)
        if label == "simulated_abuse":
            result["TP" if alerted else "FN"] += 1
        else:
            result["FP" if alerted else "TN"] += 1
    return dict(result)


def experiment(captures, copies):
    events, cases = prepare(captures, copies)
    return {"benign_copies": copies, **evaluate_replay(events, cases)}


def replay_arrivals(events):
    arrivals = []
    for index, event in enumerate(events):
        time = _utc(event["UtcTime"]).timestamp()
        delay = 2 if index % 7 == 0 else 0
        arrivals.append((time + delay, index, event))
        if index % 17 == 0:
            arrivals.append((time + delay + 0.25, index, event))
    arrivals.sort(key=lambda entry: entry[:2])
    return [event for _, _, event in arrivals]


def evaluate_replay(events, cases, *, include_cases=False):
    expected = {(_key(row), alert["rule_id"]): alert["level"] for row in detect(events)
                for alert in row["alerts"]}
    arrivals = replay_arrivals(events)
    engine = StreamDetector()
    active, revisions, latencies = {}, Counter(), []
    peak_records = 0
    stream = iter(arrivals)
    tracemalloc.start()
    while batch := list(islice(stream, 13)):
        started = perf_counter()
        changes = engine.ingest(batch)
        elapsed_ms = (perf_counter() - started) * 1000
        peak_records = max(peak_records, len(engine.records))
        for change in changes:
            key = (_key(change), change["rule_id"])
            previous = active.get(key)
            if change["action"] == "upsert":
                current = change["alert"]
                active[key] = current
                revisions["identical_alert_repeats" if previous == current else
                          "updates" if previous else "new_alerts"] += 1
                latencies.append(elapsed_ms)
            else:
                active.pop(key, None)
                revisions["retractions"] += 1
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    observed = {key: alert["level"] for key, alert in active.items()}
    latencies.sort()
    report = {
        "events": len(events), "arrivals": len(arrivals),
        "offline": counts({key for key, _ in expected}, cases),
        "stream": counts({key for key, _ in observed}, cases),
        "missing_rule_matches": len(expected.keys() - observed.keys()),
        "extra_rule_matches": len(observed.keys() - expected.keys()),
        "level_mismatches": sum(expected[k] != observed[k] for k in expected.keys() & observed.keys()),
        "identical_alert_repeats": revisions["identical_alert_repeats"],
        "updates": revisions["updates"], "retractions": revisions["retractions"],
        "p95_alert_batch_processing_ms": round(latencies[ceil(len(latencies) * .95) - 1], 3) if latencies else None,
        "peak_retained_records_at_batch_end": peak_records, "stream_peak_python_bytes": peak_bytes,
        "stream_stats": dict(engine.stats),
        "matched_rule_counts": dict(Counter(rule for _, rule in observed)),
    }
    if include_cases:
        report["case_rules"] = []
        rules_by_process = {}
        for key, rule in observed:
            rules_by_process.setdefault(key, set()).add(rule)
        for _, keys in cases:
            report["case_rules"].append(sorted({rule for key in keys for rule in rules_by_process.get(key, ())}))
    return report


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--public-only", action="store_true")
    parser.add_argument("--recovered-capture", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_bytes())
    captures = capture_inputs(manifest["cases"], args.recovered_capture, args.public_only)
    results = [experiment(captures, copies) for copies in (0, 1, 4)]
    report = {"input_captures": len(captures), "experiments": results}
    encoded = json.dumps(report, indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as handle:
            handle.write(encoded)
    print(encoded, end="")
    return int(any(result[field] for result in results for field in (
        "missing_rule_matches", "extra_rule_matches", "level_mismatches", "identical_alert_repeats"
    )))


if __name__ == "__main__":
    raise SystemExit(main())
