"""Behavioral tests using synthetic, non-executable Sysmon records."""

import json
from pathlib import Path
import tempfile
import unittest

from detector.detect import detect, features, read_jsonl


def process(guid, image, command, *, host="LAB-VM", parent="C:\\Windows\\explorer.exe",
            parent_guid="{EXPLORER}", time="2026-11-05 08:00:00.000", original=None):
    return {
        "EventID": 1, "UtcTime": time, "Computer": host, "Image": image,
        "OriginalFileName": original or image.rsplit("\\", 1)[-1].upper(),
        "CommandLine": command, "ProcessGuid": guid,
        "ParentProcessGuid": parent_guid, "ParentImage": parent,
        "ParentCommandLine": parent,
    }


def network(guid, ip, *, host="LAB-VM", time="2026-11-05 08:00:10.000"):
    return {"EventID": 3, "UtcTime": time, "Computer": host,
            "ProcessGuid": guid, "Image": "C:\\Windows\\System32\\rundll32.exe",
            "Initiated": "true", "Protocol": "tcp", "DestinationIp": ip,
            "DestinationPort": "443"}


def rule_ids(row):
    return {alert["rule_id"] for alert in row["alerts"]}


class DetectorRulesTest(unittest.TestCase):
    def test_synthetic_fixture_has_three_nonmatches_and_four_alerts(self):
        sample = Path(__file__).resolve().parents[1] / "samples" / "sysmon-synthetic.jsonl"
        rows = detect(read_jsonl(sample))
        self.assertEqual(len(rows), 7)
        self.assertEqual(sum(row["status"] == "no_match" for row in rows), 3)
        self.assertEqual(sum(len(row["alerts"]) for row in rows), 4)

    def test_mshta_remote_and_local_benign(self):
        remote = process("{M1}", "C:\\Windows\\System32\\mshta.exe",
                         "mshta.exe https://lab.example.invalid/admin.hta")
        benign = process("{B1}", "C:\\Windows\\System32\\mshta.exe",
                         'mshta.exe "C:\\Program Files\\Vendor\\admin.hta"')
        rows = detect([remote, benign])
        self.assertIn("M1", rule_ids(rows[0]))
        self.assertEqual(rows[1]["status"], "no_match")
        self.assertEqual(features(benign)["target_path_class"], "program_files")

    def test_mshta_local_user_path_is_context_and_inline_still_alerts(self):
        hta = r'C:\Users\Student\Downloads\demo.hta'
        local = process("{M2}", "C:\\Windows\\System32\\mshta.exe",
                        f'mshta.exe "{hta}"')
        inline = process("{M3}", "C:\\Windows\\System32\\mshta.exe",
                         f'mshta.exe javascript:demo "{hta}"')
        local_row, inline_row = detect([local, inline])
        self.assertEqual(local_row["status"], "no_match")
        self.assertEqual(local_row["features"]["target_path"], hta)
        self.assertEqual(local_row["features"]["target_path_class"], "user_writable")
        self.assertEqual(rule_ids(inline_row), {"M1"})
        self.assertEqual(inline_row["alerts"][0]["match_reason"], "inline script protocol")

    def test_mshta_child_guid_and_fallback(self):
        parent = process("{PARENT}", "C:\\Windows\\System32\\mshta.exe",
                         'mshta.exe "C:\\Program Files\\Vendor\\admin.hta"')
        child = process("{CHILD}", "C:\\Windows\\System32\\rundll32.exe",
                        "rundll32.exe C:\\Windows\\System32\\shell32.dll,Control_RunDLL",
                        parent="C:\\Windows\\System32\\mshta.exe", parent_guid="{PARENT}")
        rows = detect([parent, child])
        alert = next(a for a in rows[1]["alerts"] if a["rule_id"] == "M2")
        self.assertEqual(alert["evidence"]["relationship"], "verified_guid")
        fallback = detect([child])[0]
        alert = next(a for a in fallback["alerts"] if a["rule_id"] == "M2")
        self.assertEqual(alert["evidence"]["relationship"], "parent_field_only")

    def test_parent_guid_cannot_cross_hosts(self):
        parent = process("{PARENT}", "C:\\Windows\\System32\\mshta.exe",
                         "mshta.exe C:\\Program Files\\Vendor\\admin.hta", host="OTHER-VM")
        child = process("{CHILD}", "C:\\Windows\\System32\\rundll32.exe",
                        "rundll32.exe C:\\Windows\\System32\\shell32.dll,Control_RunDLL",
                        parent="C:\\Windows\\System32\\mshta.exe", parent_guid="{PARENT}")
        alert = next(a for a in detect([parent, child])[1]["alerts"] if a["rule_id"] == "M2")
        self.assertEqual(alert["evidence"]["relationship"], "parent_field_only")

    def test_renamed_child_original_filename(self):
        child = process("{RENAMED-CHILD}", "C:\\Lab\\renamed.exe",
                        "renamed.exe benign-arguments", parent="C:\\Windows\\System32\\mshta.exe",
                        original="RUNDLL32.EXE")
        self.assertIn("M2", rule_ids(detect([child])[0]))

    def test_rundll32_user_path_ordinal_and_benign(self):
        local = process("{R1}", "C:\\Windows\\System32\\rundll32.exe",
                        'rundll32.exe "C:\\Users\\Student\\Downloads\\demo.dll",ShowMarker')
        ordinal = process("{R2}", "C:\\Windows\\System32\\rundll32.exe",
                          "rundll32.exe C:\\Windows\\System32\\shell32.dll,#1")
        benign = process("{R3}", "C:\\Windows\\System32\\rundll32.exe",
                         "rundll32.exe C:\\Windows\\System32\\shell32.dll,Control_RunDLL")
        rows = detect([local, ordinal, benign])
        self.assertIn("R1", rule_ids(rows[0]))
        self.assertEqual(rows[1]["status"], "no_match")
        self.assertEqual(rows[1]["features"]["rundll_export_style"], "ordinal")
        self.assertEqual(rows[2]["status"], "no_match")

    def test_rundll32_network_requires_same_host_guid_and_time(self):
        bare = process("{BARE}", "C:\\Windows\\System32\\rundll32.exe", "rundll32.exe")
        good = detect([bare, network("{BARE}", "8.8.8.8")])[0]
        self.assertIn("R2", rule_ids(good))
        for bad in (
            network("{BARE}", "8.8.8.8", host="OTHER-VM"),
            network("{OTHER}", "8.8.8.8"),
            network("{BARE}", "127.0.0.1"),
            network("{BARE}", "8.8.8.8", time="2026-11-05 08:02:00.000"),
            dict(network("{BARE}", "8.8.8.8"), Initiated="false"),
        ):
            self.assertNotIn("R2", rule_ids(detect([bare, bad])[0]))

    def test_rundll32_module_calls_do_not_require_a_dll_extension(self):
        cases = (
            (r'rundll32.exe  C:\Users\Student\lab\library.init,krnl',
             r'C:\Users\Student\lab\library.init', "named"),
            (r'"C:\Windows\System32\rundll32.exe" C:\Users\Student\lab\library.init,krnl',
             r'C:\Users\Student\lab\library.init', "named"),
            (r'rundll32.exe "C:\Users\Student\lab folder\module.data",Open extra-argument',
             r'C:\Users\Student\lab folder\module.data', "named"),
            (r'rundll32.exe "C:\Users\Student\lab, folder\module.bin",Open',
             r'C:\Users\Student\lab, folder\module.bin', "named"),
            (r'rundll32.exe C:\Users\Student\lab\module,#1',
             r'C:\Users\Student\lab\module', "ordinal"),
            (r'rundll32.exe \\lab-server\share\module.data,Open',
             r'\\lab-server\share\module.data', "named"),
            (r'rundll32.exe \\lab-server\share\module.data,#1',
             r'\\lab-server\share\module.data', "ordinal"),
        )
        for command, target, style in cases:
            with self.subTest(command=command):
                row = detect([process("{MODULE}", r'C:\Windows\System32\rundll32.exe', command)])[0]
                self.assertEqual(row["features"]["target_path"], target)
                self.assertEqual(row["features"]["rundll_export_style"], style)
                self.assertEqual(rule_ids(row), {"R1"})
                if style == "ordinal":
                    alert = row["alerts"][0]
                    self.assertEqual(alert["evidence"]["export_style"], "ordinal")
                    self.assertIn("gọi export bằng ordinal", alert["match_reason"])

    def test_rundll32_named_module_controls_and_malformed_calls(self):
        controls = (
            r'rundll32.exe C:\Windows\System32\support.init,Open',
            r'rundll32.exe "C:\Program Files\Vendor\support.data",Open',
        )
        for command in controls:
            with self.subTest(control=command):
                row = detect([process("{CONTROL}", r'C:\Windows\System32\rundll32.exe', command)])[0]
                self.assertEqual(row["status"], "no_match")
                self.assertEqual(row["features"]["rundll_export_style"], "named")
        # The module remains a Windows module (no R1). R6 now separately reviews
        # a non-CPL Control_RunDLL target, regardless of its apparent extension.
        command = r'rundll32.exe C:\Windows\System32\shell32.dll,Control_RunDLL C:\Users\Student\document.txt'
        row = detect([process("{CONTROL}", r'C:\Windows\System32\rundll32.exe', command)])[0]
        self.assertEqual(rule_ids(row), {"R6"})
        self.assertEqual(row["features"]["target_path_class"], "windows")
        malformed = (
            r'rundll32.exe C:\Users\Student\module.init',
            r'rundll32.exe C:\Users\Student\module.init,',
            r'rundll32.exe C:\Users\Student\module.init,#1junk',
            r'rundll32.exe "C:\Users\Student\module.init,Open',
        )
        for command in malformed:
            with self.subTest(malformed=command):
                row = detect([process("{MALFORMED}", r'C:\Windows\System32\rundll32.exe', command)])[0]
                self.assertIsNone(row["features"]["target_path"])
                self.assertEqual(row["status"], "no_match")

    def test_rundll32_inline_script_remains_a_separate_signal(self):
        command = r'rundll32.exe javascript:C:\Users\Student\module.data,#1'
        row = detect([process("{INLINE}", r'C:\Windows\System32\rundll32.exe', command)])[0]
        self.assertEqual(rule_ids(row), {"R1"})
        self.assertIsNone(row["features"]["target_path"])
        self.assertEqual(row["alerts"][0]["match_reason"], "inline script protocol")

    def test_mshta_atomic3_shape_keeps_source_context_and_alerts_on_cmd_child(self):
        hta = r'C:\Users\Student\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\example.hta'
        parent = process("{HTA}", r'C:\Windows\System32\mshta.exe', f'mshta.exe "{hta}"',
                         parent=r'C:\Windows\System32\powershell.exe')
        child = process("{CMD}", r'C:\Windows\System32\cmd.exe', 'cmd.exe /c calc.exe',
                        parent=r'C:\Windows\System32\mshta.exe', parent_guid="{HTA}")
        marker = process("{CALC}", r'C:\Windows\System32\calc.exe', 'calc.exe',
                         parent=r'C:\Windows\System32\cmd.exe', parent_guid="{CMD}")
        rows = detect([parent, child, marker])
        self.assertEqual(rows[0]["status"], "no_match")
        self.assertEqual(rows[0]["features"]["target_path"], hta)
        self.assertEqual(rule_ids(rows[1]), {"M2"})
        self.assertEqual(rows[1]["alerts"][0]["evidence"]["relationship"], "verified_guid")
        self.assertEqual(rows[2]["status"], "no_match")

    def test_original_filename_and_missing_fields(self):
        renamed = process("{RENAMED}", "C:\\Lab\\renamed.exe",
                          "renamed.exe https://lab.example.invalid/admin.hta", original="MSHTA.EXE")
        self.assertIn("M1", rule_ids(detect([renamed])[0]))
        incomplete = dict(renamed, CommandLine="", ParentCommandLine="")
        result = detect([incomplete])[0]
        self.assertEqual(result["status"], "incomplete")
        self.assertIn("CommandLine", result["missing_fields"])
        self.assertNotIn("M1", rule_ids(result))

    def test_labels_are_not_used_and_jsonl_is_validated(self):
        event = process("{NO-LABEL}", "C:\\Windows\\System32\\mshta.exe",
                        "mshta.exe https://lab.example.invalid/admin.hta")
        event["label"] = "benign"
        result = detect([event])[0]
        self.assertIn("M1", rule_ids(result))
        self.assertNotIn("label", result)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(json.dumps(event) + "\n", encoding="utf-8")
            self.assertEqual(len(read_jsonl(path)), 1)
            path.write_text("{invalid}\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                read_jsonl(path)
            path.write_text('{"Image":"mshta.exe"}\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "EventID"):
                read_jsonl(path)


if __name__ == "__main__":
    unittest.main()

