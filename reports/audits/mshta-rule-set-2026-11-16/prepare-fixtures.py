"""Preserve pre-change outputs and source-derived shapes as test fixtures."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("before_mshta_rules", HERE / "detector-before.py")
before = importlib.util.module_from_spec(spec)
spec.loader.exec_module(before)

audit = json.loads((ROOT / "reports/audits/mshta-10-test-review-2026-11-16/coverage.json").read_text(encoding="utf-8"))
guids = [
    "1483fab9-4f52-4217-a9ce-daa9d7747cae", "906865c3-e05f-4acc-85c4-fbc185455095",
    "c4b97eeb-5249-4455-a607-59f95485cb45", "007e5672-2088-4853-a562-7490ddc19447",
    "58a193ec-131b-404e-b1ca-b35cf0b18c33", "39ceed55-f653-48ac-bd19-aceceaf525db",
    "e7e3a525-7612-4d68-a5d3-c4649181b8af", "d3eaaf6a-cdb1-44a9-9ede-b6c337d0d840",
    "b8a8bdb2-7eae-490d-8251-d5e0295b2362", "8707a805-2b76-4f32-b1c0-14e558205772",
]
expectations = {
    "01": ["M1"], "02": ["M1"], "03": ["M1"], "04": ["M5"],
    "05": ["M1"], "06": ["M1"], "07": ["M3"], "08": ["M3"],
    "09": ["M1"], "10": ["M3"], "04-unc-visible-control": ["M1"],
    "05-relative-control": ["M4"], "09-exe-control": ["M4"],
}
cases = []
for source in audit["cases"]:
    case = {key: source[key] for key in ("case_id", "qualification", "root_event", "hypothetical_child_event")}
    case["expected_root_rules"] = expectations[case["case_id"]]
    case["expected_child_rules"] = source["conditional_child_rules"]
    if case["case_id"].isdigit():
        number = int(case["case_id"])
        case.update(atomic_test=number, atomic_guid=guids[number - 1])
        if number == 4:
            case["root_event"]["ParentImage"] = r"C:\Windows\System32\svchost.exe"
        if number == 5:
            case["root_event"]["ParentImage"] = r"C:\Windows\explorer.exe"
    cases.append(case)
fixture = {
    "provenance": "Source-derived representative command shapes from the prior review; NOT captured VM events. About schemes are modeled from ATH source. Children are conditional. #4 COM activation is a conservative shape; #9 includes default .hta and alternate .exe control.",
    "sources": audit["sources"], "cases": cases,
}
destination = ROOT / "tests/fixtures/mshta-atomic-10-commands.json"
with destination.open("x", encoding="utf-8") as stream:
    json.dump(fixture, stream, ensure_ascii=False, indent=2)
    stream.write("\n")

legacy = json.loads((ROOT / "tests/fixtures/rundll32-atomic-16-commands.json").read_text(encoding="utf-8"))
frozen = []
for case in legacy["cases"]:
    event = {
        "EventID": 1, "UtcTime": "2026-11-16 00:00:00.000", "Computer": "OFFLINE-REGRESSION",
        "Image": r"C:\Windows\System32\rundll32.exe", "OriginalFileName": "RUNDLL32.EXE",
        "CommandLine": case["command_line"], "ProcessGuid": "{REGRESSION}",
        "ParentProcessGuid": "{PARENT}", "ParentImage": r"C:\Windows\System32\cmd.exe",
        "ParentCommandLine": "cmd.exe",
    }
    frozen.append({"test_number": case["test_number"], "subcase": case["subcase"],
                   "event": event, "expected_before_result": before.detect([event])[0]})
with (ROOT / "tests/fixtures/rundll32-before-mshta-rules.json").open("x", encoding="utf-8") as stream:
    json.dump({"before_sha256": audit["detector_sha256"], "cases": frozen}, stream, ensure_ascii=False, indent=2)
    stream.write("\n")
print("Created 10 Mshta shapes + 3 controls, and 17 frozen Rundll32 outputs.")
