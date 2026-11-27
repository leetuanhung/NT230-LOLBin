"""Replay the published scenario evaluation against two pinned Git revisions."""

from argparse import ArgumentParser
from collections import defaultdict
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "evaluation/baseline-76-v1/manifest.json"
sys.path.insert(0, str(REPO))
from detector.evaluate import evaluate


def capture_inputs(cases, recovered_capture, public_only):
    captures = []
    for case in cases:
        if case.get("private_copy") and public_only:
            continue
        path = recovered_capture if case.get("private_copy") and recovered_capture else REPO / case["path"]
        if case.get("private_copy") and not path.is_file():
            raise ValueError("Thiếu Rundll32 #14. Dùng --recovered-capture PATH hoặc --public-only để chạy 75 capture.")
        data = path.read_bytes()
        if case.get("private_copy") and sha256(data).hexdigest() != case["original_sha256"]:
            raise ValueError(f"SHA-256 tệp gốc không khớp: {path}")
        if sha256(data.replace(b"\r\n", b"\n")).hexdigest() != case["sha256_lf"]:
            raise ValueError(f"SHA-256 nội dung capture không khớp: {path}")
        captures.append((case, path))
    return captures


def process_key(event, guid_field="ProcessGuid"):
    return (event.get("Computer", "").strip().casefold(), event.get(guid_field, "").strip().casefold())


def evaluate_capture(detector, case, path):
    events = detector.read_jsonl(path)
    processes = {process_key(event): event for event in events if str(event["EventID"]) == "1"}
    roots = {process_key(events[index]) for index in case["target_event_indices"]}
    if len(roots) != len(case["target_event_indices"]) or not roots <= processes.keys():
        raise ValueError(f"Annotation mục tiêu không hợp lệ: {case['id']}")

    related = set(roots)
    if case["label"] == "simulated_abuse":
        children = defaultdict(set)
        for key, event in processes.items():
            children[process_key(event, "ParentProcessGuid")].add(key)
        pending = list(roots)
        while pending:
            for child in children[pending.pop()] - related:
                related.add(child)
                pending.append(child)

    results = {process_key(row): row for row in detector.detect(events)}
    if not related <= results.keys() or any(results[key]["missing_fields"] for key in roots):
        raise ValueError(f"Kết quả trên chuỗi hoặc trường bắt buộc của tiến trình mục tiêu bị thiếu: {case['id']}")

    # The evaluator counts one outcome per run. A capture can include multiple
    # hosts, so aggregate its selected alerts after resolving actual ancestry.
    alerts = [{"rule_id": rule_id} for rule_id in sorted({
        alert["rule_id"] for key in related for alert in results[key]["alerts"]
    })]
    return {
        "Computer": "capture",
        "ProcessGuid": case["id"],
        "alerts": alerts,
    }


def replay(versions, captures):
    reports = {}
    with TemporaryDirectory(prefix="lolbin-rule-replay-") as directory:
        sys.path.insert(0, directory)
        try:
            for phase, commit in versions.items():
                package = Path(directory) / f"rule_baseline_{phase}"
                package.mkdir()
                for filename in ("__init__.py", "detect.py", "mshta_rules.py"):
                    blob = subprocess.check_output(["git", "show", f"{commit}:detector/{filename}"], cwd=REPO)
                    (package / filename).write_bytes(blob)
                detector = import_module(f"{package.name}.detect")
                by_binary = defaultdict(list)
                journals = defaultdict(list)
                for case, path in captures:
                    binary = case["binary"]
                    by_binary[binary].append(evaluate_capture(detector, case, path))
                    journals[binary].append({
                        "run_id": case["id"],
                        "label": case["label"],
                        "Computer": "capture",
                        "process_guids": [case["id"]],
                        "run_status": "success",
                        "telemetry_status": "complete",
                    })
                reports[phase] = {
                    binary: evaluate(results, journals[binary]) for binary, results in by_binary.items()
                }
        finally:
            sys.path.remove(directory)
    return reports


def main():
    parser = ArgumentParser(description=__doc__)
    capture = parser.add_mutually_exclusive_group()
    capture.add_argument("--recovered-capture", type=Path, help="Tệp riêng RUNDLL-BASE-03-sysmon.jsonl")
    capture.add_argument("--public-only", action="store_true", help="Chỉ chạy 75 capture đã có trong Git")
    parser.add_argument("--output", type=Path, help="Ghi JSON kết quả vào tệp mới")
    args = parser.parse_args()
    try:
        manifest = json.loads(MANIFEST.read_bytes())
        captures = capture_inputs(manifest["cases"], args.recovered_capture, args.public_only)
        expected_count = 75 if args.public_only else 76
        if len(captures) != expected_count or len({case["id"] for case, _ in captures}) != expected_count:
            raise ValueError("Danh mục capture có số lượng hoặc ID không hợp lệ")
        reports = replay(manifest["versions"], captures)
        actual = {
            phase: {binary: report["counts"] for binary, report in binaries.items()}
            for phase, binaries in reports.items()
        }
        if not args.public_only and actual != manifest["published_counts"]:
            raise ValueError(f"Kết quả khác bảng đã công bố: {actual}")
        if args.output:
            report = {
                "dataset": manifest["dataset"],
                "capture_count": len(captures),
                "public_only": args.public_only,
                "snapshot_manifest_sha256": manifest["snapshot_manifest_sha256"],
                "versions": manifest["versions"],
                "matches_published_counts": None if args.public_only else True,
                "reports": reports,
            }
            with args.output.open("x", encoding="utf-8") as handle:
                handle.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    except (OSError, ValueError, IndexError, subprocess.CalledProcessError) as error:
        parser.error(str(error))

    print(f"{manifest['dataset']}: {len(captures)} capture")
    if args.public_only:
        print("Tập 75 capture đã công khai, thiếu Rundll32 #14.")
    print(f"{'Version':<8} {'Binary':<9} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'Precision':>10} {'Recall':>9} {'F1':>9} {'FPR':>9}")
    for phase, binaries in reports.items():
        for binary, report in binaries.items():
            counts = " ".join(f"{report['counts'][name]:>3}" for name in ("TP", "FP", "FN", "TN"))
            metrics = " ".join(f"{report['metrics'][name]:>9.2%}" for name in ("precision", "recall", "f1", "fpr"))
            print(f"{phase:<8} {binary:<9} {counts} {metrics}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
