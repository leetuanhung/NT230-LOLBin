"""Run one mixed-stream trial using labeled benign records and inert Sysmon fixtures."""

from argparse import ArgumentParser
from datetime import datetime, timezone
import json
from pathlib import Path
from time import sleep

from benchmark_stream import evaluate_replay, prepare, replay_arrivals
from replay_rule_baseline import MANIFEST, capture_inputs
from run_vm_stream_trial import prepare_trial
from detector.detect import _key, _utc
from detector.stream import DEMO_END

ROOT = Path(__file__).resolve().parents[1]
BACKGROUND = ROOT / "samples/dataset-mixed-benign.json"
RUNDLL_CAPTURES = {
    "nextron_win10-client", "nextron_win7-x86",
    "socbed_host1_bestpractice_it02", "socbed_host1_bestpractice_it08",
}
LOOPBACK_CAPTURES = {"BEN-M-URL01-01", "BEN-M-URL02-01", "BEN-M-URL03-01"}
EXPECTED = {
    "mshta-url-and-child": ["M1", "M2"],
    "rundll32-network": ["R2"],
    "rundll32-user-path": ["R1"],
    "mshta-inline-html": ["M3"],
    "mshta-relative-hta": ["M4"],
}


def background_scope(events, labels):
    roots = {(row["computer"], row["process_guid"]) for row in labels}
    parents = {_key(event, "ParentProcessGuid") for event in events
               if event["EventID"] == 1 and _key(event) in roots}
    return [event for event in events if _key(event) in roots
            or (event["EventID"] == 1 and _key(event) in parents)]


def build_background():
    manifest = json.loads(MANIFEST.read_bytes())
    selected = [case for case in manifest["cases"] if case["label"] == "benign"
                and (case["binary"] == "mshta" or case["id"] in RUNDLL_CAPTURES)]
    captures = capture_inputs(selected, None, False)
    events, scopes = prepare(captures, 1)
    labels = []
    for case, (_, keys) in zip(selected, scopes):
        labels.extend({"computer": host, "process_guid": guid, "capture": case["id"],
                       "binary": case["binary"]} for host, guid in sorted(keys))
    roots = {(row["computer"], row["process_guid"]) for row in labels}
    if len(roots) != 120 or len(labels) != 120:
        raise ValueError("Expected exactly 120 distinct benign processes")
    return {"labels": labels, "events": background_scope(events, labels)}


def write_json(path, value):
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def prepare_trial_events(background, *, exclude_loopback_benign=False):
    labels, events = background["labels"], background["events"]
    roots = {(row["computer"], row["process_guid"]) for row in labels}
    if len(roots) != 120 or len(labels) != 120:
        raise ValueError("Expected exactly 120 distinct benign processes")
    target_events = [event for event in events if event["EventID"] == 1 and _key(event) in roots]
    if len(target_events) != 120 or {_key(event) for event in target_events} != roots:
        raise ValueError("Background data does not contain all labeled process events")
    if exclude_loopback_benign:
        labels = [row for row in labels if row["capture"] not in LOOPBACK_CAPTURES]
        if len(labels) != 117:
            raise ValueError("Expected exactly three benign loopback processes to exclude")
        events = background_scope(events, labels)
        roots = {(row["computer"], row["process_guid"]) for row in labels}
        target_events = [event for event in target_events if _key(event) in roots]
    # Anchor the short simulated chains in the densest ten seconds of benign activity.
    timestamps = sorted(_utc(event["UtcTime"]).timestamp() for event in target_events)
    start = max(timestamps, key=lambda t: sum(t <= other <= t + 10.05 for other in timestamps))
    stamp = lambda seconds: datetime.fromtimestamp(start + seconds, timezone.utc).isoformat()
    signals, cases = prepare_trial([])
    first = min(_utc(event["UtcTime"]).timestamp() for event in signals)
    for event in signals:
        event["UtcTime"] = stamp(_utc(event["UtcTime"]).timestamp() - first)
    mshta = signals[0]
    for guid, seconds, command in (
        ("{TRIAL-HTML}", 0.5, 'mshta.exe "about:<script>void(0)</script>"'),
        ("{TRIAL-RELATIVE}", 1.0, "mshta.exe fixture.hta"),
    ):
        signal = dict(mshta, ProcessGuid=guid, UtcTime=stamp(seconds), CommandLine=command)
        signals.append(signal)
        cases.append(("simulated_abuse", {_key(signal)}))
    if roots & {_key(event) for event in signals}:
        raise ValueError("Synthetic and benign process identities overlap")
    mixed = sorted(events + signals, key=lambda event: _utc(event["UtcTime"]))
    cases.extend(("benign", {(row["computer"], row["process_guid"])}) for row in labels)
    overlap = sum(start <= t <= start + 10.05 for t in timestamps)
    return mixed, cases, overlap


def run_trial(background, *, exclude_loopback_benign=False):
    mixed, cases, overlap = prepare_trial_events(
        background, exclude_loopback_benign=exclude_loopback_benign
    )
    labels = background["labels"]
    known_fps = LOOPBACK_CAPTURES
    if exclude_loopback_benign:
        labels = [row for row in labels if row["capture"] not in LOOPBACK_CAPTURES]
        known_fps = set()
    report = evaluate_replay(mixed, cases, include_cases=True)
    rules = report.pop("case_rules")
    report["chains"] = [{"case": name, "matched_rules": actual, "expected_rules": expected}
                        for (name, expected), actual in zip(EXPECTED.items(), rules)]
    report["benign_alerts"] = [{"capture": row["capture"], "rules": matched}
                              for row, matched in zip(labels, rules[len(EXPECTED):]) if matched]
    report["benign_processes"] = len(labels)
    report["benign_processes_during_chains"] = overlap
    report["passed"] = (
        report["stream"] == {"TP": 5, "FP": len(known_fps), "TN": 117, "FN": 0}
        and all(row["matched_rules"] == row["expected_rules"] for row in report["chains"])
        and {row["capture"] for row in report["benign_alerts"]} == known_fps
        and all(row["rules"] == ["M1"] for row in report["benign_alerts"])
        and not any(report[field] for field in ("missing_rule_matches", "extra_rule_matches",
                                               "level_mismatches", "identical_alert_repeats"))
        and not any(report["stream_stats"].get(field) for field in ("too_late", "capacity_evictions"))
    )
    return report


def send_demo(database, path, interval_ms, *, exclude_loopback_benign=False):
    events, _, _ = prepare_trial_events(database, exclude_loopback_benign=exclude_loopback_benign)
    arrivals = replay_arrivals(events)
    with path.open("r+b") as feed:
        if feed.seek(0, 2):
            raise ValueError("Replay feed already used. Choose a new filename in both windows.")
        print(f"Đang gửi {len(arrivals)} bản ghi đến cửa sổ detector.", flush=True)
        for event in arrivals:
            feed.write(json.dumps(event).encode("utf-8") + b"\n")
            feed.flush()
            sleep(interval_ms / 1000)
        feed.write(json.dumps(DEMO_END).encode("ascii") + b"\n")
    print("Đã gửi xong. Xem alert trong cửa sổ detector.", flush=True)


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--background", type=Path, default=BACKGROUND)
    parser.add_argument("--output", type=Path, default=Path("trial-dataset-mixed.json"))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prepare-background", action="store_true", help="Build the subset from the audited repo")
    mode.add_argument("--send", type=Path, help="Send events to the demo detector instead of scoring them")
    parser.add_argument("--interval-ms", type=int, default=80, help="Delay between records in the demo")
    parser.add_argument("--exclude-loopback-benign", action="store_true",
                        help="Omit the three labeled benign loopback captures for the recording")
    args = parser.parse_args()
    try:
        if args.prepare_background:
            if args.exclude_loopback_benign:
                parser.error("--exclude-loopback-benign applies to playback or scoring")
            write_json(args.background, build_background())
            return 0
        database = json.loads(args.background.read_bytes()) if args.background.is_file() else build_background()
        if args.send:
            if args.interval_ms < 0:
                raise ValueError("--interval-ms must be nonnegative")
            send_demo(database, args.send, args.interval_ms,
                      exclude_loopback_benign=args.exclude_loopback_benign)
            return 0
        report = run_trial(database, exclude_loopback_benign=args.exclude_loopback_benign)
        write_json(args.output, report)
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    raise SystemExit(main())
