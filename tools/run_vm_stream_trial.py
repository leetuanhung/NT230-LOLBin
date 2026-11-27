"""Run the two VM trials with inert fixture records and optional benign Sysmon data."""

from argparse import ArgumentParser
from datetime import datetime, timezone
import json
from pathlib import Path

from benchmark_stream import evaluate_replay
from detector.detect import _key, _utc, read_jsonl

ROOT = Path(__file__).resolve().parents[1]


def prepare_trial(background):
    sample = read_jsonl(ROOT / "samples/sysmon-synthetic.jsonl")
    fixtures = {event["ProcessGuid"]: event for event in sample if event["EventID"] == 1}
    network = next(event for event in sample
                   if event["EventID"] == 3 and event["ProcessGuid"] == "{NETWORK-R}")
    # Align the starts while preserving the M2 parent edge and R2's ten-second delay.
    fixture_schedule = [("{REMOTE-M}", 0.00), ("{NETWORK-R}", 0.05),
                        ("{USER-R}", 0.10), ("{CHILD-R}", 2.00)]
    if background:
        epoch = min(_utc(event["UtcTime"]).timestamp() for event in background)
        computer = background[0]["Computer"]
    else:
        epoch = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
        computer = "REPLAY-VM"
    signals = [dict(fixtures[guid], Computer=computer,
                    UtcTime=datetime.fromtimestamp(epoch + offset, timezone.utc).isoformat())
               for guid, offset in fixture_schedule]
    signals.append(dict(network, Computer=computer,
                        UtcTime=datetime.fromtimestamp(epoch + 10.05, timezone.utc).isoformat()))
    mshta, network_root, module, child = map(_key, signals[:4])
    cases = [("simulated_abuse", {mshta, child}), ("simulated_abuse", {network_root}),
             ("simulated_abuse", {module})]
    cases.extend(("benign", {_key(event)}) for event in background)
    return sorted(signals + background, key=lambda event: _utc(event["UtcTime"])), cases


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--background", type=Path, help="Sysmon Event ID 1 records from the benign trial")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        background = read_jsonl(args.background) if args.background else []
        if args.background and not background:
            raise ValueError("No benign Sysmon records were collected")
        keys = {_key(event) for event in background}
        if (None in keys or len(keys) != len(background)
                or any(event["EventID"] != 1 or _utc(event["UtcTime"]) is None for event in background)):
            raise ValueError("Expected unique, timestamped benign Sysmon process events")
        events, cases = prepare_trial(background)
        result = evaluate_replay(events, cases)
        result["mode"] = "mixed_vm_benign" if args.background else "interleaved_simulations"
        result["vm_benign_process_events"] = len(background)
        first_time = _utc(events[0]["UtcTime"]).timestamp()
        overlap = sum(_utc(event["UtcTime"]).timestamp() <= first_time + 10.05 for event in background)
        result["vm_benign_events_during_simulated_chains"] = overlap
        expected_rules = {"M1": 1, "M2": 1, "R1": 1, "R2": 1}
        result["passed"] = (
            result["stream"] == {"TP": 3, "FP": 0, "TN": len(background), "FN": 0}
            and (not background or overlap > 0)
            and result["matched_rule_counts"] == expected_rules
            and not any(result[field] for field in ("missing_rule_matches", "extra_rule_matches",
                                                   "level_mismatches", "identical_alert_repeats"))
            and not any(result["stream_stats"].get(field) for field in ("too_late", "capacity_evictions"))
        )
        encoded = json.dumps(result, indent=2) + "\n"
        with args.output.open("x", encoding="utf-8") as handle:
            handle.write(encoded)
        print(encoded, end="")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
