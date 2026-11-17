"""Audit Mshta additions and preserve legacy rule behavior; offline only.

Requires PyYAML for reference selectors. No command lines are executed, no VM
or network is contacted, and previous raw/results/audits are never overwritten.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from detector.detect import detect, read_jsonl


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def legacy_rundll_block(text: str) -> str:
    start = text.index('        if kind == "rundll32" and command:')
    return text[start:text.index('        item["alerts"] = alerts', start)]


def matches(row: dict, selection: dict) -> bool:
    for field, expected in selection.items():
        actual = row
        for part in field.split("."):
            actual = actual.get(part) if isinstance(actual, dict) else None
        if isinstance(expected, list):
            if actual not in expected:
                return False
        elif actual != expected:
            return False
    return True


def validate(before_path: Path, output: Path) -> dict:
    import yaml

    if output.exists():
        raise ValueError("Output already exists; use a new audit directory")
    assert digest(before_path) == "2294baed5a860384ae278d292706af316caa10e9758efeee3db421a4660cf93a"
    spec = importlib.util.spec_from_file_location("before_mshta_rule_set", before_path)
    before = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(before)
    old_text = before_path.read_text(encoding="utf-8-sig")
    new_text = (ROOT / "detector/detect.py").read_text(encoding="utf-8-sig")
    assert legacy_rundll_block(old_text) == legacy_rundll_block(new_text), "R1-R7 code changed"
    old_mshta = old_text[old_text.index('        if kind == "mshta" and command:'):old_text.index('        if kind == "rundll32" and command:')].rstrip()
    new_mshta = new_text[new_text.index('        if kind == "mshta" and command:'):new_text.index('        for rule_id, reason, evidence in supplementary_alerts')].rstrip()
    assert old_mshta == new_mshta, "M1/M2 code changed"

    documents = {}
    seen_ids = []
    for path in sorted((ROOT / "rules").glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
        seen_ids.append(str(uuid.UUID(data["id"])))
        if path.name[:2].upper() in {"M3", "M4", "M5"}:
            documents[path.name[:2].upper()] = data
    assert len(seen_ids) == len(set(seen_ids))
    assert set(documents) == {"M3", "M4", "M5"}
    for data in documents.values():
        assert data["detection"]["condition"] == "selection"
    checked_selectors = 0

    def check_selectors(rows):
        nonlocal checked_selectors
        for row in rows:
            ids = {a["rule_id"] for a in row["alerts"]}
            for rule, data in documents.items():
                assert matches(row, data["detection"]["selection"]) == (rule in ids), (rule, row)
                checked_selectors += 1

    fixture_path = ROOT / "tests/fixtures/mshta-atomic-10-commands.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    matrix = []
    for case in fixture["cases"]:
        rows = detect([case["root_event"], case["hypothetical_child_event"]])
        assert [a["rule_id"] for a in rows[0]["alerts"]] == case["expected_root_rules"]
        assert [a["rule_id"] for a in rows[1]["alerts"]] == case["expected_child_rules"]
        check_selectors(rows)
        matrix.append({"case_id": case["case_id"], "atomic_guid": case.get("atomic_guid"),
                       "qualification": case["qualification"],
                       "root_rules": [a["rule_id"] for a in rows[0]["alerts"]],
                       "conditional_child_rules": [a["rule_id"] for a in rows[1]["alerts"]]})

    frozen_path = ROOT / "tests/fixtures/rundll32-before-mshta-rules.json"
    frozen = json.loads(frozen_path.read_text(encoding="utf-8"))
    assert len(frozen["cases"]) == 17
    for case in frozen["cases"]:
        actual = detect([case["event"]])[0]
        assert actual == case["expected_before_result"]
        check_selectors([actual])

    legacy_ids = {"M1", "M2", "R1", "R2", "R3", "R4", "R5", "R6", "R7"}
    replay, skipped = [], []
    rundll_records = 0
    all_records = 0
    extensions = []
    telemetry_paths = sorted((ROOT / "raw/runs").rglob("*.jsonl"))
    telemetry_paths += sorted((ROOT / "dataset_benign_rundll32/logs").glob("*.jsonl"))
    for path in telemetry_paths:
        try:
            events = read_jsonl(path)
        except (ValueError, UnicodeError) as error:
            skipped.append({"file": str(path.relative_to(ROOT)), "reason": str(error)})
            continue
        old_rows, new_rows = before.detect(events), detect(events)
        assert len(old_rows) == len(new_rows)
        current_rundll = 0
        for old, new in zip(old_rows, new_rows):
            # Entire old alerts/evidence/levels stay equal, including M2 on a
            # Rundll32 child of mshta. New review rules are additional only.
            assert old["alerts"] == [a for a in new["alerts"] if a["rule_id"] in legacy_ids], path
            for key, value in old["features"].items():
                assert new["features"][key] == value, (path, key)
            if old["features"]["binary_kind"] == "rundll32":
                current_rundll += 1
                if old != new:
                    assert {a["rule_id"] for a in new["alerts"]} - legacy_ids == {"M3"}, path
                    extensions.append({"file": str(path.relative_to(ROOT)), "guid": old["ProcessGuid"]})
        check_selectors(new_rows)
        all_records += len(old_rows)
        rundll_records += current_rundll
        replay.append({"file": str(path.relative_to(ROOT)), "sha256": digest(path),
                       "process_records": len(old_rows), "rundll_records": current_rundll,
                       "legacy_alerts_unchanged": True, "legacy_features_unchanged": True})

    report = {
        "evidence_kind": "Source-derived offline fixtures and historical telemetry replay, not live VM execution or held-out metrics",
        "before_detector_sha256": digest(before_path),
        "validator_sha256": digest(Path(__file__)),
        "after_detector_sha256": digest(ROOT / "detector/detect.py"),
        "supplementary_module_sha256": digest(ROOT / "detector/mshta_rules.py"),
        "fixture_sha256": digest(fixture_path), "frozen_rundll_fixture_sha256": digest(frozen_path),
        "legacy_r1_r7_code_identical": True, "legacy_m1_m2_code_identical": True,
        "frozen_rundll_outputs_identical": 17,
        "matrix": matrix, "yaml_documents_parsed": len(seen_ids),
        "new_selector_comparisons": checked_selectors,
        "replay_process_records": all_records, "replay_rundll_records": rundll_records,
        "replay_files": replay, "skipped_non_sysmon_files": skipped,
        "new_about_rundll_extensions_in_historical_data": extensions,
        "limitations": [
            "10 test shapes include source-derived assumptions, not actual ATH native command lines",
            "ATH module/version and source master commits not pinned against VM",
            "M5 is a process-only COM review signal, not proof of remote lateral movement",
            "M4 path/extension do not prove polyglot bytes or actual ACLs",
            "Selector checks use Python-preprocessed features; no Sigma backend validation",
            "No new benign-run FPR or general detection-rate claim",
        ],
    }
    output.mkdir(parents=True)
    (output / "validation.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = validate(args.before, args.output)
    print(json.dumps({key: report[key] for key in (
        "legacy_r1_r7_code_identical", "frozen_rundll_outputs_identical",
        "replay_process_records", "replay_rundll_records", "yaml_documents_parsed",
        "new_selector_comparisons", "new_about_rundll_extensions_in_historical_data",
    )}, ensure_ascii=False))


if __name__ == "__main__":
    main()
