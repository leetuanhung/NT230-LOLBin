import csv
import ctypes.util
import gzip
import io
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from detector.detect import detect
from round5 import LMD_FIELDS, by_owner, frozen_r2, pattern, read_lmd_version, read_tree, read_xml, started_by_sandbox, summarize, tally

SAMPLE = "ab12" * 16
REPORT = f"""# Report
### Process Execution Tree (ASCII)
```
* {SAMPLE[:20]}.exe [PID=10]
   CMD: "C:\\Users\\u\\AppData\\Local\\Temp\\{SAMPLE[:20]}.exe"
   INFO: API calls=5
  +- mshta.exe [PID=11]
     CMD: mshta https://a.test/x
     INFO: API calls=1
    +- powershell.exe [PID=12]
       CMD: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -c "a
b"
       INFO: API calls=1
  +- rundll32.exe [PID=13]
     CMD: C:\\Windows\\SysWOW64\\rundll32.exe C:\\ProgramData\\q.dll,Go
     INFO: API calls=1
```
## Next
"""


def xml(number, provider="Microsoft-Windows-Sysmon", namespace=True, **fields):
    data = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in fields.items())
    head = " xmlns='http://schemas.microsoft.com/win/2004/08/events/event'" if namespace else ""
    return (f"<Event{head}><System><Provider Name='{provider}'/><EventID>{number}</EventID>"
            "<TimeCreated SystemTime='2026-01-01T05:00:00Z'/><Computer>lab</Computer></System>"
            f"<EventData>{data}</EventData></Event>\n")


def row(way, label, rules, guid="1", source="R5-MELD", rules_r2=None):
    return {"source": source, "host": "h" + guid, "guid": guid, "binary": way.split()[0], "pattern": way, "label": label,
            "rules": rules, "low": [], "rules_r2": rules if rules_r2 is None else rules_r2}


class Round5Tests(unittest.TestCase):
    def test_report_tree_becomes_process_events(self):
        events = read_tree(SAMPLE, REPORT)
        self.assertEqual([e["Image"].rpartition("\\")[2] for e in events],
                         [SAMPLE[:20] + ".exe", "mshta.exe", "powershell.exe", "rundll32.exe"])
        self.assertEqual(events[0]["Image"], SAMPLE[:20] + ".exe")  # folder chosen by the sandbox is dropped
        self.assertEqual(events[3]["Image"], "C:\\Windows\\SysWOW64\\rundll32.exe")
        self.assertTrue(events[2]["CommandLine"].endswith('-c "a\nb"'))
        self.assertEqual([e.get("ParentProcessGuid") for e in events[1:]],
                         [events[0]["ProcessGuid"], events[1]["ProcessGuid"], events[0]["ProcessGuid"]])
        self.assertEqual(started_by_sandbox(events), set())
        rules = by_owner(events, detect(events))
        self.assertEqual({k[1][-1]: v for k, v in rules.items()}, {"1": {"M1", "M2"}, "3": {"R1"}})
        self.assertEqual(read_tree(SAMPLE, "no tree"), [])

    def test_processes_that_only_open_the_sample_are_left_out(self):
        node = "{}{} rundll32.exe [PID={}]\n{}   CMD: rundll32.exe {}\n{}   INFO: x=1\n"
        def tree(*rows):
            return "Process Execution Tree\n```\n" + "".join(
                node.format(" " * d, "+-" if d else "*", i, " " * d, args, " " * d) for i, (d, args) in enumerate(rows)) + "```\n"
        events = read_tree(SAMPLE, tree((0, "x.dll,#1"), (2, "x.dll,#1"), (4, "C:\\ProgramData\\y.dll,A"),
                                        (0, f"C:\\T\\{SAMPLE[:20].upper()}.dll,B"), (0, "shell32.dll,C")))
        self.assertEqual({g[-1] for g in started_by_sandbox(events)}, {"0", "1", "3"})

    def test_ways_merge_names_but_keep_the_method(self):
        same = (
            ("mshta <url>.hta", "mshta http://a.test/1/x.hta", '"C:\\Windows\\System32\\mshta.exe" "https://b.test/y.hta?z=1"'),
            ("mshta <url>", "mshta.exe https://b.test", "mshta https://c.test/abc"),
            ("mshta vbscript:<script>", 'mshta vbscript:Execute("a")', "mshta.exe vbscript:close(1)"),
            ("mshta <users>\\<f>.hta", 'mshta "C:\\Users\\a b\\x y.hta"', "mshta.exe %TEMP%\\q.hta"),
            ("rundll32 <users>\\<f>.dll,<name>", "rundll32 C:\\Users\\a\\x.dll,Go", 'rundll32.exe "C:\\Users\\b c\\y.dll",Run',
             "rundll32.exe C:\\Users\\b c\\y.dll,Run", "rundll32 C:\\Users\\a\\x.dll Go"),
            ("rundll32 <users>\\<f>.dll,#", "rundll32 C:\\Users\\a\\x.dll,#1", "rundll32 C:\\Users\\a\\x.dll,#277"),
            ("rundll32 <programdata>\\<f>.dll,<name> <args>", "rundll32 C:\\ProgramData\\x.dll,Go /i 5"),
            ("rundll32 shell32.dll,control_rundll <users>\\<f>.cpl", "rundll32.exe shell32.dll,Control_RunDLL C:\\Users\\a\\x.cpl",
             'rundll32 C:\\Windows\\System32\\shell32.dll,Control_RunDLL "C:\\Users\\b\\1.cpl"'),
            ("rundll32 comsvcs.dll,#24 0 <users>\\<f>.dmp full", "rundll32 comsvcs.dll,#24 612 C:\\Users\\a\\1.dmp full"),
            ("rundll32 davclnt.dll,davsetcookie <host> <url>", "rundll32.exe C:\\Windows\\system32\\davclnt.dll,DavSetCookie a.test@80 http://a.test/x"),
            ("rundll32 <program files>\\a.dll,go", 'rundll32 "C:\\Program Files\\V\\a.dll",Go'),
            ("rundll32 shell32.dll,control_rundll <relative>\\<f>.<ext>", "rundll32 Shell32.dll,Control_RunDLL .\\UUIz.s7",
             'rundll32 Shell32.dll,Control_RunDLL ".\\~MxCG.A0Q"'),
            ("mshta <users>\\<f>.hta <guid><guid>", 'mshta "C:\\Users\\a\\x.hta" {1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}'),
            ("rundll32 url.dll,openurl tg://a", "rundll32 url.dll,OpenURL tg://a"),
            ("rundll32", "rundll32.exe", '"C:\\Windows\\SysWOW64\\rundll32.exe"'),
            ("rundll32 generaltel.dll,runinusercxt <token> <guid> isadmin", "rundll32 GeneralTel.dll,RunInUserCxt pG9z/tv2B+k.1.3.2 {2B982774-C1F7-4EEA-A5FC-795DC338E570} IsAdmin",
             "rundll32 GeneralTel.dll,RunInUserCxt RYjkiDiET0q.1.1.2 {CEADC69F-4288-4C74-A0E2-2C3EAAF3C264} IsAdmin"),
            ("rundll32 inetcpl.cpl,clearmytracksbyprocess flags:0 ieframe:0", "rundll32 inetcpl.cpl,ClearMyTracksByProcess Flags:276824072 IEFrame:0000000000000000",
             "rundll32 inetcpl.cpl,ClearMyTracksByProcess Flags:8388616 IEFrame:0"),
            ("rundll32 edgehtml.dll,#0 <package>", 'rundll32 "C:\\Windows\\SYSTEM32\\EDGEHTML.dll",#141 Microsoft.Advertising.Xaml_8wekyb3d8bbwe'),
            ("rundll32 a.dll,go <x>", "rundll32 a.dll,Go 1f3a9c77b2", "rundll32 a.dll,Go 9c77b21f3a"),
        )
        for wanted, *commands in same:
            for command in commands:
                with self.subTest(command=command):
                    self.assertEqual(pattern(wanted.split()[0], command), wanted)
        self.assertNotEqual(pattern("rundll32", "rundll32 user32.dll,LockWorkStation"), pattern("rundll32", "rundll32 url.dll,OpenURL"))

    def test_xml_reader_keeps_sysmon_lolbins_and_counts_hours(self):
        run = {"ProcessGuid": "{A}", "Image": "C:\\Windows\\System32\\rundll32.exe", "CommandLine": "rundll32 a &amp; b"}
        text = ("<Events>\n" + xml(1, **run) + xml(7, namespace=False, ProcessGuid="{A}", Image=run["Image"], ImageLoaded="x.dll") + xml(3, Image="C:\\a.exe")
                + xml(1, provider="Security", **run) + xml(1, Image="C:\\n.exe", CommandLine="rundll32.exe"))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "x.gz"
            path.write_bytes(gzip.compress(text.encode()) + gzip.compress(xml(5).encode()))
            events, facts = read_xml(path)
        self.assertEqual([(e["EventID"], e["UtcTime"]) for e in events], [(1, "2026-01-01T05:00:00Z"), (7, "2026-01-01T05:00:00Z")])
        self.assertEqual(events[0]["CommandLine"], "rundll32 a & b")
        self.assertEqual(facts, {"event_ids": {"1": 2, "3": 1, "5": 1, "7": 1}, "machines": 1, "machine_hours": 1, "damaged": 0})

    @unittest.skipUnless(ctypes.util.find_library("archive"), "libarchive is not installed")
    def test_lmd_rows_are_repaired(self):
        guid, extra = "{B81B27B7-911A-619D-9439-01000000CC01}", ["CreationUtcTime", "PreviousCreationUtcTime", "Hash", "Archived", "Contents"]
        base = {"Computer": "pc", "ProcessGuid": guid, "Image": "C:\\Windows\\System32\\rundll32.exe", "SystemTime": "2020-01-01 00:00:00.1"}
        start = {**base, "EventID": "13.0", "UtcTime": "10:50.9", "EventRecordID": "7.0", "CommandLine": 'rundll32 "a",b',  # really a 1
                 "ParentProcessGuid": guid, "Label": "1", "Contents": "x\ny"}
        rows = [start, start, {**base, "EventID": "1.0", "UtcTime": "10:55.0", "EventRecordID": "8.0", "DestinationIp": "8.8.8.8"},
                {**base, "EventID": "11.0", "UtcTime": "05:00.5", "EventRecordID": "9.0", "TargetFilename": "C:\\a.dll", "CreationUtcTime": "1"},
                {**base, "EventID": "23.0", "UtcTime": "05:00.5", "EventRecordID": "11.0", "TargetFilename": "C:\\a.dll", "Archived": "False"},
                {**base, "EventID": "13.0", "UtcTime": "05:00.5", "EventRecordID": "12.0"},
                {**start, "EventRecordID": "10.0", "Image": "C:\\a.exe", "CommandLine": "rundll32"}]
        text = io.StringIO()
        writer = csv.DictWriter(text, ["SystemTime", "Label", "EventID", "UtcTime", "EventRecordID", *LMD_FIELDS, *extra], restval="0")
        writer.writeheader()
        writer.writerows(rows)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "x.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("a/other.csv", "x")
                archive.writestr("a/v[Labelled]checked.csv", "\ufeff" + text.getvalue() + "short,row\n")
            kept, counts, hours = read_lmd_version(path)
        self.assertEqual([(e["EventID"], e["UtcTime"], e.get("CommandLine"), label) for e, label in kept.values()],
                         [(1, "2021-11-24 01:10:50.900000", 'rundll32 "a",b', "1"), (3, "2021-11-24 01:10:55.000000", None, "0"),
                          (11, "2021-11-24 02:05:00.500000", None, "0")])
        self.assertEqual((dict(counts), len(hours)), ({"rows": 8, "wrong_event_id": 3, "damaged": 1}, 1))

    def test_a_way_counts_as_caught_only_when_every_process_alerts(self):
        rows = [row("mshta <url>", "abuse", ["M1"], "1"), row("mshta <url>", "abuse", [], "2", rules_r2=["M1"]),
                row("rundll32", "abuse", ["R14"], "3"), row("rundll32 a.dll,b", "benign", ["R1"], "4", "R5-PAWS"),
                row("rundll32 a.dll,b", "benign", [], "5", "R5-PAWS")]
        attack, benign = [r for r in rows if r["label"] == "abuse"], [r for r in rows if r["label"] == "benign"]
        self.assertEqual([tally(attack, ("pattern",), True)[k] for k in ("alerted", "total")], [1, 2])
        self.assertEqual([tally(benign, ("pattern",), False)[k] for k in ("alerted", "total")], [1, 1])
        report = summarize(rows, {"rundll32"})
        self.assertEqual(report["MELD"]["abuse"]["not_seen_before"]["patterns"]["total"], 1)
        self.assertEqual(report["MELD"]["abuse"]["all"]["patterns_r2"], 2)
        self.assertEqual((report["Sysmon"]["benign"]["all"]["processes"]["alerted"], report["R5-PAWS"]["benign"]["rules"]), (1, {"R1": 1}))

    def test_r2_copy_loads_next_to_the_working_detector(self):
        event = {"EventID": 1, "Computer": "h", "ProcessGuid": "g", "Image": "C:\\Windows\\System32\\rundll32.exe",
                 "ParentImage": "C:\\a.exe", "CommandLine": "rundll32 davclnt.dll,DavSetCookie a http://a.test/"}
        self.assertEqual([[a["rule_id"] for a in found([event])[0]["alerts"]] for found in (frozen_r2(), detect)], [[], ["R5"]])


if __name__ == "__main__":
    unittest.main()
