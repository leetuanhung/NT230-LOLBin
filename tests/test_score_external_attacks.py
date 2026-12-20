import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from score_external_attacks import read_case, read_events, score, summarize


def event(number, provider="Microsoft-Windows-Sysmon", **fields):
    data = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in fields.items())
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
            f"<Provider Name='{provider}'/><EventID>{number}</EventID>"
            "<TimeCreated SystemTime='2026-01-01T00:00:00Z'/><Computer>lab</Computer></System>"
            f"<EventData>{data}</EventData></Event>")


def run(command, image="C:\\Windows\\System32\\rundll32.exe"):
    return event(1, ProcessGuid="{A}", Image=image, CommandLine=command, UtcTime="2026-01-01 00:00:00.000")


class ExternalAttackScorerTests(unittest.TestCase):
    def score(self, *parts):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "X.log").write_text("\n".join(parts), encoding="utf-8")
            return score({"id": "X", "repo": "r", "path": "p"}, Path(folder))

    def test_outcomes(self):
        self.assertEqual(self.score(run("rundll32.exe C:\\Users\\Public\\x.dll,Run"))["outcome"], "TP")
        self.assertEqual(self.score(run("rundll32.exe shell32.dll,Control_RunDLL"))["outcome"], "FN")
        self.assertEqual(self.score(run("notepad.exe", "C:\\Windows\\notepad.exe"))["outcome"], "excluded")

    def test_reader_keeps_only_sysmon_and_drops_duplicates(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "X.log"
            path.write_text("alert text\n" + run("a") * 2 + event(1, provider="Other") + event(10), encoding="utf-8")
            self.assertEqual([e["CommandLine"] for e in read_events(path)], ["a"])
            path.write_text("<!DOCTYPE x>" + run("a"), encoding="utf-8")
            with self.assertRaises(ValueError):
                read_events(path)

    def test_published_result_matches_its_cases(self):
        for name in ("external-attacks-20261219", "external-attacks2-20261219", "round2-20261219"):
            report = json.loads((ROOT / "reports" / name / "evaluation.json").read_text(encoding="utf-8"))
            self.assertEqual(summarize(report["cases"]), report["all"])
            self.assertTrue(all(c["stream_matches_offline"] for c in report["cases"] if c["outcome"] != "excluded"))

    def test_archive_reader_tolerates_damaged_records(self):
        source = {"SourceName": "Microsoft-Windows-Sysmon", "Hostname": "lab", "UtcTime": "2026-01-01 00:00:00.000"}
        rows = [{**source, "EventID": 1, "ProcessGuid": "{A}", "Image": "x"}, {**source, "EventID": 1},
                {**source, "EventID": 10}, {"SourceName": "Security", "EventID": 1, "Note": "Sysmon"}]
        with tempfile.TemporaryDirectory() as folder:
            with zipfile.ZipFile(Path(folder) / "X.zip", "w") as archive:
                archive.writestr("x.json", "\n".join(map(json.dumps, rows)) + "\n{Sysmon broken")
            events = read_case(Path(folder), "X")
        self.assertEqual([(e["ProcessGuid"], e["Computer"]) for e in events], [("{A}", "lab"), ("", "lab")])

    def test_labels_limit_the_targets(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "X.log").write_text(run("rundll32.exe C:\\Users\\Public\\x.dll,Run"), encoding="utf-8")
            case = {"id": "X", "repo": "r", "path": "p"}
            for label, outcome in (("abuse", "TP"), ("benign", "excluded"), ("unclear", "excluded")):
                labels = {"X": [{"guid": "{A}", "label": label}]}
                self.assertEqual(score(case, Path(folder), labels)["outcome"], outcome)


if __name__ == "__main__":
    unittest.main()
