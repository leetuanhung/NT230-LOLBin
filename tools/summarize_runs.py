"""Aggregate completed automated lab runs into one evaluation report."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from detector.evaluate import evaluate, read_jsonl_results


def main() -> None:
    parser = argparse.ArgumentParser(description="Aggregate reports/runs run results")
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "pilot-evaluation.json")
    args = parser.parse_args()
    results = []
    journals = []
    for run_dir in sorted((ROOT / "reports" / "runs").iterdir()):
        if not run_dir.is_dir():
            continue
        results_path = run_dir / f"{run_dir.name}-results.jsonl"
        journal_path = run_dir / f"{run_dir.name}-journal.jsonl"
        if results_path.exists() and journal_path.exists():
            results.extend(read_jsonl_results(results_path))
            journals.extend(read_jsonl_results(journal_path))
    report = evaluate(results, journals)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
