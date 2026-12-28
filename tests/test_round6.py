import csv
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from detector.detect import detect
from round5 import by_owner
from round6 import NORMAL, com_calls, extract, false_alerts, frozen_r3, read_csv

SYSTEM = "C:\\Windows\\System32\\"


def xml(number, provider="Microsoft-Windows-Sysmon", **fields):
    data = "\n".join(f'    <Data Name="{k}">{v}</Data>' for k, v in fields.items())
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">\n  <System>\n    <Provider Name="{provider}"/>\n'
            f"    <EventID>{number}</EventID>\n    <TimeCreated SystemTime=\"2026-01-01T05:00:00Z\"/>\n    <Computer>lab</Computer>\n"
            f"  </System>\n  <EventData>\n{data}\n  </EventData>\n</Event>")


def row(command, rules=(), low=(), rules_r3=(), source=NORMAL, label="benign", way=None, guid="1"):
    return {"source": source, "host": "h", "guid": guid, "binary": "rundll32", "pattern": way or command, "label": label, "command": command,
            "parent": "C:\\Windows\\System32\\DllHost.exe", "rules": list(rules), "low": list(low), "rules_r3": list(rules_r3)}


class Round6Tests(unittest.TestCase):
    def test_csv_rows_are_read_from_their_xml_column(self):
        call = f'"{SYSTEM}RUNDLL32.EXE" -localserver {{B5F8350B-0548-48B1-A6EE-88BD00B4A5E7}}'
        rows = [["EventID", "CommandLine", "xml"],
                ["1", "wrong column", xml(1, Image=SYSTEM + "rundll32.exe", CommandLine=call, ProcessGuid="{1}")],
                ["1", "", xml(1, Image=SYSTEM + "calc.exe", ParentImage=SYSTEM + "rundll32.exe", ProcessGuid="{2}")],
                ["1", "", xml(1, Image=SYSTEM + "cmd.exe", ProcessGuid="{3}")], ["13", "", xml(13, Image=SYSTEM + "rundll32.exe")],
                ["1", "", xml(1, provider="Microsoft-Windows-Security-Auditing", Image=SYSTEM + "rundll32.exe")],
                ["1", "", '<Event><Provider Name="Microsoft-Windows-Sysmon"/><broken']]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.csv"
            with path.open("w", encoding="utf-8", newline="") as stream:
                csv.writer(stream).writerows(rows)
            kept, facts = read_csv(path)
        self.assertEqual([e["ProcessGuid"] for e in kept], ["{1}", "{2}"])
        self.assertEqual((kept[0]["CommandLine"], kept[0]["Computer"], kept[0]["UtcTime"]), (call, "lab", "2026-01-01T05:00:00Z"))
        self.assertEqual(facts, {"event_ids": {"1": 3, "13": 1}, "damaged": 1})
        self.assertEqual(by_owner(kept, detect(kept))["lab", "{1}"], {"R17"})

    def test_a_changed_download_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "A").mkdir()
            (Path(folder) / "A/a.csv").write_bytes(b"x\n")
            item = {"id": "A", "kind": "csv", "path": "d/a.csv", "size": 2, "git_blob": hashlib.sha1(b"blob 2\0x\n").hexdigest()}
            self.assertEqual(extract(Path(folder), item)["kept"], {})
            for change in ({"size": 3}, {"git_blob": "0" * 40}):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    extract(Path(folder), {**item, **change})

    def test_each_switch_is_compared_with_the_level_it_should_get(self):
        found = com_calls([
            row('"C:\\Windows\\system32\\rundll32.exe" -sta AtomicTest', rules=["R17", "R11"]), row("rundll32.exe -localserver 22d8c27b-47a1", low=["R17"]),
            row("rundll32.exe /d -sta {B5F8350B-0548}"), row("rundll32.exe shell32.dll,Control_RunDLL a.cpl -sta x")])
        self.assertEqual([(c["switch"], c["server"], c["R17"], c["as_expected"], c["other_rules"]) for c in found],
                         [("sta", "AtomicTest", "alert", True, ["R11"]), ("localserver", "22d8c27b-47a1", "low", True, []),
                          ("sta", "B5F8350B-0548", None, False, [])])
        self.assertEqual({c["parent"] for c in found}, {"dllhost.exe"})

    def test_only_benign_processes_of_the_normal_log_count_as_false_alerts(self):
        report = false_alerts([row("rundll32 a", rules=["R15"], way="a"), row("rundll32 a", way="a", guid="2"), row("rundll32 b", way="b", guid="3", rules_r3=["R1"]),
                               row("rundll32 c", rules=["R1"], label="abuse", guid="4"), row("rundll32 d", rules=["R1"], source="R6-FAYAD", guid="5")], {"a"})
        self.assertEqual((report["all"]["ways"]["alerted"], report["all"]["ways"]["total"], report["all"]["ways_r3"]["alerted"]), (1, 2, 1))
        self.assertEqual((report["all"]["processes"]["alerted"], report["all"]["processes"]["total"]), (1, 3))
        self.assertEqual((report["not_seen_before"]["ways"]["total"], report["mshta"]["ways"]["total"], report["rules"]), (1, 0, {"R15": 1}))

    def test_r3_has_no_r17(self):
        event = {"EventID": 1, "Computer": "lab", "ProcessGuid": "{1}", "Image": SYSTEM + "rundll32.exe", "CommandLine": "rundll32.exe -sta {X}"}
        self.assertEqual(frozen_r3()([event])[0]["alerts"], [])
        self.assertEqual([a["rule_id"] for a in detect([event])[0]["alerts"]], ["R17"])


if __name__ == "__main__":
    unittest.main()
