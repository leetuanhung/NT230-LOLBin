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

    def test_mshta_user_writable_and_inline(self):
        local = process("{M2}", "C:\\Windows\\System32\\mshta.exe",
                        'mshta.exe "C:\\Users\\Student\\Downloads\\demo.hta"')
        inline = process("{M3}", "C:\\Windows\\System32\\mshta.exe",
                         "mshta.exe javascript:demo")
        self.assertTrue(all("M1" in rule_ids(r) for r in detect([local, inline])))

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
        self.assertIn("R1", rule_ids(rows[1]))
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

