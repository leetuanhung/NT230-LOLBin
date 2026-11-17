"""Executable proxy behavior, near-matches and benign ambiguity; no execution."""

import unittest

from detector.detect import detect


def event(command, *, image=r"C:\Windows\System32\rundll32.exe", original="RUNDLL32.EXE"):
    return {
        "EventID": 1, "UtcTime": "2026-11-14 00:00:00.000", "Computer": "FIXTURE-VM",
        "ProcessGuid": "{PROXY}", "Image": image, "OriginalFileName": original,
        "CommandLine": command, "ParentProcessGuid": "{PARENT}",
        "ParentImage": r"C:\Windows\System32\cmd.exe", "ParentCommandLine": "cmd.exe",
    }


def r3(row):
    return next((alert for alert in row["alerts"] if alert["rule_id"] == "R3"), None)


class ExecutableProxyTest(unittest.TestCase):
    def test_both_pairs_support_bare_and_quoted_paths(self):
        cases = (
            (r'rundll32.exe pcwutl.dll,LaunchApplication C:\Windows\System32\notepad.exe',
             "pcwutl.dll", "LaunchApplication", r'C:\Windows\System32\notepad.exe'),
            (r'"C:\Windows\System32\rundll32.exe" "C:\Windows\System32\pcwutl.dll",LaunchApplication "C:\Program Files\Vendor\app.exe" /quiet',
             "pcwutl.dll", "LaunchApplication", r'C:\Program Files\Vendor\app.exe'),
            (r'rundll32.exe zipfldr.dll,RouteTheCall "C:\Windows\System32\calc.exe"',
             "zipfldr.dll", "RouteTheCall", r'C:\Windows\System32\calc.exe'),
            (r'RUNDLL32.EXE "C:/Windows/System32/ZIPFLDR.DLL" , routethecall "C:\Lab\utility.bin"',
             "zipfldr.dll", "routethecall", r'C:\Lab\utility.bin'),
        )
        for command, module, export, target in cases:
            with self.subTest(command=command):
                row = detect([event(command)])[0]
                self.assertEqual(row["features"]["rundll_module_name"], module)
                self.assertEqual(row["features"]["rundll_export_name"], export)
                self.assertEqual(row["features"]["rundll_proxy_target"], target)
                self.assertEqual(row["features"]["rundll_proxy_target_parse_status"], "parsed")
                self.assertEqual(r3(row)["evidence"]["proxy_target"], target)
                self.assertEqual(row["status"], "alert")

    def test_module_and_export_must_be_the_correct_pair(self):
        commands = (
            r'rundll32.exe pcwutl.dll,RouteTheCall calc.exe',
            r'rundll32.exe zipfldr.dll,LaunchApplication calc.exe',
            r'rundll32.exe evilpcwutl.dll,LaunchApplication calc.exe',
            r'rundll32.exe pcwutl.dll,LaunchApplicationExtra calc.exe',
            r'rundll32.exe other.dll,LaunchApplication calc.exe',
            r'rundll32.exe shell32.dll,Control_RunDLL pcwutl.dll,LaunchApplication calc.exe',
        )
        for command in commands:
            with self.subTest(command=command):
                row = detect([event(command)])[0]
                self.assertIsNone(r3(row))
                self.assertEqual(row["features"]["rundll_proxy_target_parse_status"], "not_applicable")

    def test_missing_or_unparsed_target_does_not_trigger_r3(self):
        cases = (
            ('rundll32.exe pcwutl.dll,LaunchApplication', "missing"),
            ('rundll32.exe zipfldr.dll,RouteTheCall   ', "missing"),
            ('rundll32.exe pcwutl.dll,LaunchApplication ""', "unparsed"),
            ('rundll32.exe pcwutl.dll,LaunchApplication "   "', "unparsed"),
            ('rundll32.exe pcwutl.dll,LaunchApplication "C:\\Lab\\app.exe', "unparsed"),
            ('rundll32.exe pcwutl.dll,LaunchApplication "app.exe"suffix', "unparsed"),
        )
        for command, status in cases:
            with self.subTest(command=command):
                row = detect([event(command)])[0]
                self.assertIsNone(r3(row))
                self.assertIsNone(row["features"]["rundll_proxy_target"])
                self.assertEqual(row["features"]["rundll_proxy_target_parse_status"], status)

    def test_benign_other_handlers_and_direct_launch_remain_unmatched(self):
        commands = (
            r'rundll32.exe shell32.dll,Control_RunDLL',
            r'rundll32.exe url.dll,FileProtocolHandler https://example.invalid/',
            r'rundll32.exe zipfldr.dll,OtherExport C:\Windows\System32\notepad.exe',
        )
        for command in commands:
            with self.subTest(command=command):
                self.assertEqual(detect([event(command)])[0]["status"], "no_match")
        direct = event('notepad.exe', image=r'C:\Windows\System32\notepad.exe', original='NOTEPAD.EXE')
        self.assertEqual(detect([direct])[0]["status"], "no_match")

    def test_authorized_same_api_is_still_a_review_signal_not_a_label_exception(self):
        command = r'rundll32.exe pcwutl.dll,LaunchApplication "C:\Program Files\Vendor\approved.exe"'
        for label in ("benign", "simulated_abuse"):
            with self.subTest(label=label):
                record = dict(event(command), label=label)
                row = detect([record])[0]
                self.assertIsNotNone(r3(row))
                self.assertEqual(row["features"]["rundll_proxy_target_path_class"], "program_files")
                self.assertNotIn("label", row)

    def test_module_path_and_target_path_are_distinct(self):
        command = r'rundll32.exe C:\Windows\System32\pcwutl.dll,LaunchApplication "C:\Users\Student\lab\app.exe" --example'
        row = detect([event(command)])[0]
        self.assertEqual(row["features"]["target_path_class"], "windows")
        self.assertEqual(row["features"]["rundll_proxy_target_path_class"], "user_writable")
        self.assertEqual({alert["rule_id"] for alert in row["alerts"]}, {"R3"})
        self.assertTrue(row["features"]["rundll_export_arguments"].endswith('--example'))

    def test_literal_environment_and_single_quotes_are_not_resolved_on_host(self):
        target = "'%windir%\\System32\\calc.exe'"
        row = detect([event(f'rundll32.exe zipfldr.dll,RouteTheCall "{target}"')])[0]
        self.assertEqual(row["features"]["rundll_proxy_target"], target)
        self.assertEqual(row["features"]["rundll_proxy_target_path_class"], "other")
        self.assertIsNotNone(r3(row))

    def test_original_filename_and_missing_fields_keep_existing_contract(self):
        command = r'renamed.exe pcwutl.dll,LaunchApplication notepad.exe'
        row = detect([event(command, image=r'C:\Lab\renamed.exe')])[0]
        self.assertIsNotNone(r3(row))
        partial = dict(event(command, image=r'C:\Lab\renamed.exe'), ParentCommandLine='')
        row = detect([partial])[0]
        self.assertIsNotNone(r3(row))
        self.assertIn('ParentCommandLine', row['missing_fields'])


if __name__ == "__main__":
    unittest.main()
