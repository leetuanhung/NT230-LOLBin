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
    def test_synthetic_fixture_has_three_nonmatches_and_five_alerts(self):
        sample = Path(__file__).resolve().parents[1] / "samples" / "sysmon-synthetic.jsonl"
        rows = detect(read_jsonl(sample))
        self.assertEqual(len(rows), 7)
        self.assertEqual(sum(row["status"] == "no_match" for row in rows), 3)
        self.assertEqual(sum(len(row["alerts"]) for row in rows), 5)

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

    def test_mshta_loopback_and_local_host_urls_require_context(self):
        cases = (
            ("http://127.0.0.1:8765/app.hta", "loopback"),
            ("http://localhost:8765/app.hta", "loopback"),
            ("http://[::1]:8765/app.hta", "loopback"),
            ("http://DESKTOP-BA846HL:8765/app.hta", "local_hostname"),
            ("http://lab-vm:8765/app.hta", "local_hostname"),
        )
        for url, scope in cases:
            with self.subTest(url=url):
                row = detect([process("{LOCAL-URL}", "C:\\Windows\\System32\\mshta.exe",
                                      f"mshta.exe {url}")])[0]
                self.assertEqual(row["status"], "no_match")
                self.assertEqual(row["features"]["mshta_url_scope"], scope)
                self.assertTrue(row["features"]["mshta_url_requires_context"])

        public = detect([process("{PUBLIC-URL}", "C:\\Windows\\System32\\mshta.exe",
                                 "mshta.exe https://example.com/admin.hta")])[0]
        self.assertIn("M1", rule_ids(public))
        self.assertEqual(public["features"]["mshta_url_scope"], "public")
        self.assertFalse(public["features"]["mshta_url_requires_context"])

    def test_mshta_local_url_is_corroborated_by_suspicious_child(self):
        parent = process("{LOCAL-PARENT}", "C:\\Windows\\System32\\mshta.exe",
                         "mshta.exe http://127.0.0.1:8765/app.hta")
        child = process("{SUSPICIOUS-CHILD}", "C:\\Windows\\System32\\cmd.exe",
                        "cmd.exe /c calc.exe", parent="C:\\Windows\\System32\\mshta.exe",
                        parent_guid="{LOCAL-PARENT}")
        rows = detect([parent, child])
        self.assertIn("M1", rule_ids(rows[0]))
        corroboration = rows[0]["alerts"][0]["evidence"]["corroboration"]
        self.assertTrue(corroboration["corroborated"])
        self.assertEqual(corroboration["suspicious_children"][0]["Image"],
                         "C:\\Windows\\System32\\cmd.exe")
        self.assertIn("M2", rule_ids(rows[1]))

        unrelated = dict(child, Computer="OTHER-VM")
        self.assertNotIn("M1", rule_ids(detect([parent, unrelated])[0]))

        notepad = process("{ORDINARY-CHILD}", "C:\\Windows\\System32\\notepad.exe",
                          "notepad.exe", parent="C:\\Windows\\System32\\mshta.exe",
                          parent_guid="{LOCAL-PARENT}")
        self.assertNotIn("M1", rule_ids(detect([parent, notepad])[0]))

        parent["TerminalSessionId"] = "1"
        child["TerminalSessionId"] = "2"
        self.assertNotIn("M1", rule_ids(detect([parent, child])[0]))

    def test_mshta_local_url_is_corroborated_by_external_eid3_only(self):
        parent = process("{LOCAL-NET}", "C:\\Windows\\System32\\mshta.exe",
                         "mshta.exe http://127.0.0.1:8765/app.hta")
        external = network("{LOCAL-NET}", "8.8.8.8")
        row = detect([parent, external])[0]
        self.assertIn("M1", rule_ids(row))
        connections = row["alerts"][0]["evidence"]["corroboration"]["external_connections"]
        self.assertEqual([item["DestinationIp"] for item in connections], ["8.8.8.8"])

        for foreign in (
            network("{OTHER-PROCESS}", "8.8.8.8"),
            network("{LOCAL-NET}", "10.0.0.5"),
            network("{LOCAL-NET}", "8.8.8.8", host="OTHER-VM"),
            network("{LOCAL-NET}", "8.8.8.8", time="2026-11-05 07:59:00.000"),
            dict(network("{LOCAL-NET}", "8.8.8.8"), Computer=""),
            dict(network("{LOCAL-NET}", "8.8.8.8"), ProcessGuid=""),
        ):
            with self.subTest(connection=foreign):
                self.assertNotIn("M1", rule_ids(detect([parent, foreign])[0]))

    def test_private_ip_url_is_low_until_corroborated(self):
        # P03 has only the mshta EventID 1 in its captured telemetry: no child
        # EventID 1 and no EventID 3. A literal private IP is kept as a low
        # signal, so P03 no longer alerts. This is the documented trade-off.
        row = detect([process("{P03-LIKE}", "C:\\Windows\\System32\\mshta.exe",
                              'mshta.exe http://10.88.0.1:18080/poc.hta')])[0]
        self.assertEqual((rule_ids(row), row["status"]), (set(), "no_match"))
        self.assertEqual([(a["rule_id"], a["level"]) for a in row["low_signals"]], [("M1", "low")])
        self.assertEqual(row["features"]["mshta_url_scope"], "private")
        self.assertFalse(row["features"]["mshta_url_requires_context"])
        self.assertFalse(row["low_signals"][0]["evidence"]["url_context_required"])

    def test_eid1_eid3_join_requires_exact_nonempty_process_key(self):
        bare = process("{BARE-KEY}", "C:\\Windows\\System32\\rundll32.exe", "rundll32.exe")
        good = detect([bare, network("{BARE-KEY}", "8.8.8.8")])[0]
        self.assertIn("R2", rule_ids(good))
        for bad in (
            dict(network("{BARE-KEY}", "8.8.8.8"), ProcessGuid=""),
            dict(network("{BARE-KEY}", "8.8.8.8"), Computer=""),
            network("{BARE-KEY}", "8.8.8.8", host="OTHER-VM"),
        ):
            with self.subTest(connection=bad):
                self.assertNotIn("R2", rule_ids(detect([bare, bad])[0]))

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
        # A suspicious module path is reviewed even when the export is unreadable.
        for tail in ('', ',', ',#1junk', ',1'):
            with self.subTest(unreadable_export=tail):
                command = r'rundll32.exe C:\Users\Student\module.init' + tail
                row = detect([process("{UNREADABLE}", r'C:\Windows\System32\rundll32.exe', command)])[0]
                self.assertIsNone(row["features"]["target_path"])
                self.assertEqual(rule_ids(row), {"R1"})
        malformed = (
            r'rundll32.exe "C:\Users\Student\module.init,Open',
            r'rundll32.exe C:\Windows\System32\module.init',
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
        incomplete = dict(renamed, Image="C:\\Windows\\System32\\mshta.exe", CommandLine="", ParentCommandLine="")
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

