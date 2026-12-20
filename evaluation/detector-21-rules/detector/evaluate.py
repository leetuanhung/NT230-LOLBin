"""Evaluate detector results against a separate experiment journal by run."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def evaluate(results: list[dict[str, Any]], journal: list[dict[str, Any]]) -> dict[str, Any]:
    """Count one outcome per eligible run; exclude missing or incomplete telemetry."""
    by_process: dict[tuple[str, str], dict[str, Any]] = {}
    for result in results:
        key = (str(result.get("Computer", "")).casefold(),
               str(result.get("ProcessGuid", "")).casefold())
        if not all(key):
            raise ValueError("Detector result thiếu Computer hoặc ProcessGuid")
        if key in by_process:
            raise ValueError(f"Detector result trùng process: {key}")
        by_process[key] = result

    counts = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    details: list[dict[str, Any]] = []
    seen_runs: set[str] = set()
    seen_processes: set[tuple[str, str]] = set()
    for run in journal:
        run_id = str(run.get("run_id", "")).strip()
        host = str(run.get("Computer", "")).strip().casefold()
        label = run.get("label")
        guids = run.get("process_guids")
        if not run_id or run_id in seen_runs:
            raise ValueError("run_id thiếu hoặc trùng trong journal")
        seen_runs.add(run_id)
        if not host or label not in {"benign", "simulated_abuse"}:
            raise ValueError(f"{run_id}: Computer/label không hợp lệ")
        if not isinstance(guids, list) or not guids or not all(isinstance(g, str) and g for g in guids):
            raise ValueError(f"{run_id}: process_guids phải là danh sách GUID không rỗng")
        keys = [(host, guid.casefold()) for guid in guids]
        if len(set(keys)) != len(keys) or any(key in seen_processes for key in keys):
            raise ValueError(f"{run_id}: process GUID bị lặp trong hoặc giữa các run")
        seen_processes.update(keys)

        reason = None
        if run.get("run_status") != "success":
            reason = "run_not_successful"
        elif run.get("telemetry_status") != "complete":
            reason = "telemetry_not_complete"
        elif any(key not in by_process for key in keys):
            reason = "process_result_missing"
        elif any(by_process[key].get("missing_fields") for key in keys):
            reason = "required_field_missing"
        if reason:
            details.append({"run_id": run_id, "label": label, "outcome": "excluded", "reason": reason})
            continue

        rule_ids = sorted({alert["rule_id"] for key in keys for alert in by_process[key].get("alerts", [])})
        alerted = bool(rule_ids)
        outcome = ("TP" if label == "simulated_abuse" else "FP") if alerted else (
            "FN" if label == "simulated_abuse" else "TN"
        )
        counts[outcome] += 1
        details.append({"run_id": run_id, "label": label, "outcome": outcome,
                        "alerted": alerted, "rule_ids": rule_ids})

    tp, fp, tn, fn = (counts[name] for name in ("TP", "FP", "TN", "FN"))
    return {
        "counts": counts,
        "eligible_runs": tp + fp + tn + fn,
        "excluded_runs": sum(row["outcome"] == "excluded" for row in details),
        "metrics": {
            "precision": _ratio(tp, tp + fp),
            "recall": _ratio(tp, tp + fn),
            "f1": _ratio(2 * tp, 2 * tp + fp + fn),
            "fpr": _ratio(fp, fp + tn),
        },
        "runs": details,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate LOLBin alerts by experiment run")
    parser.add_argument("--results", type=Path, required=True, help="JSONL produced by detector.detect")
    parser.add_argument("--journal", type=Path, required=True, help="Separate JSONL ground-truth journal")
    args = parser.parse_args(argv)
    try:
        report = evaluate(read_jsonl_results(args.results), read_jsonl_results(args.journal))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    json.dump(report, sys.stdout, ensure_ascii=False, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


def read_jsonl_results(path: Path) -> list[dict[str, Any]]:
    """Read result/journal JSONL; these files do not contain Sysmon EventID."""
    records = []
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{path}:{number}: JSON không hợp lệ") from error
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{number}: mỗi dòng phải là JSON object")
            records.append(value)
    return records


if __name__ == "__main__":
    raise SystemExit(main())

