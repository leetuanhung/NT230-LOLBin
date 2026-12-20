"""Source-derived HTA shapes, negative controls and frozen Rundll32 regression."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from detector.detect import detect
from test_detector import process, rule_ids


FIXTURES = Path(__file__).parent / "fixtures"
MSHTA = r"C:\Windows\System32\mshta.exe"
RUNDLL = r"C:\Windows\System32\rundll32.exe"


class MshtaSupplementaryRulesTest(unittest.TestCase):
    def test_doubled_percent_about_markers_and_normalization_evidence(self):
        for binary, command in (
            (MSHTA, 'mshta.exe about:%%3Cscript%%20language="JScript"%%3Eclose();%%3C/script%%3E'),
            (RUNDLL, r'rundll32.exe about:"\..\mshtml,RunHTMLApplication "%%3Cscript%%20language="JScript"%%3Eclose();%%3C/script%%3E'),
        ):
            with self.subTest(binary=binary):
                row = detect([process("{DOUBLED}", binary, command)])[0]
                self.assertEqual(rule_ids(row), {"M3"})
                self.assertEqual(row["alerts"][0]["evidence"]["normalization"],
                                 "doubled_percent_tokens_then_single_percent_decode_html_markers")

    def test_doubled_percent_does_not_relax_host_or_script_boundaries(self):
        for body in (
            'about:%%3Cscripture%%3Edocumentation',
            'about:%%3C!--%%3Cscript%%3Eexample%%3C/script%%3E--%%3E',
            'about:%%253Cscript%%253Eexample',
            'about:%%%3Cscript%%%20language="JScript"%%%3E',
            '"C:\\Program Files\\Vendor\\admin.hta" about:%%3Cscript%%3E',
        ):
            with self.subTest(body=body):
                self.assertNotIn("M3", rule_ids(detect([process("{CONTROL}", MSHTA, "mshta.exe " + body)])[0]))
        command = r'rundll32.exe about:"\..\other.dll,RunHTMLApplication "%%3Cscript%%3E'
        self.assertNotIn("M3", rule_ids(detect([process("{OTHER}", RUNDLL, command)])[0]))

    def test_captured_m07_command_alerts_without_rewriting_telemetry(self):
        root = Path(__file__).resolve().parents[1]
        event = json.loads((root / "raw/runs/POC-M07-01/POC-M07-01-sysmon.jsonl").read_text(encoding="utf-8-sig"))
        original = json.dumps(event, sort_keys=True)
        row = detect([event])[0]
        # The lab started this run through WMI, so R15 matches its launcher as well.
        self.assertEqual(rule_ids(row), {"M3", "R15"})
        self.assertEqual(row["CommandLine"], event["CommandLine"])
        self.assertEqual(json.dumps(event, sort_keys=True), original)

    def test_direct_script_cli_remains_usable_outside_project_cwd(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            completed = subprocess.run(
                [sys.executable, "-X", "utf8", str(root / "detector/detect.py"), "--input", str(root / "samples/sysmon-synthetic.jsonl")],
                cwd=directory, capture_output=True, text=True, encoding="utf-8",
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        rows = [json.loads(line) for line in completed.stdout.splitlines()]
        self.assertEqual(len(rows), 7)
        self.assertEqual(sum(len(row["alerts"]) for row in rows), 5)

    def test_ten_source_shapes_and_alternative_path_controls(self):
        fixture = json.loads((FIXTURES / "mshta-atomic-10-commands.json").read_text(encoding="utf-8"))
        self.assertEqual({case["atomic_test"] for case in fixture["cases"] if "atomic_test" in case}, set(range(1, 11)))
        for case in fixture["cases"]:
            with self.subTest(case=case["case_id"]):
                root_only = detect([case["root_event"]])[0]
                self.assertEqual(rule_ids(root_only), set(case["expected_root_rules"]))
                self.assertFalse(root_only["missing_fields"])
                paired = detect([case["root_event"], case["hypothetical_child_event"]])
                self.assertEqual(paired[0], root_only)
                self.assertEqual(rule_ids(paired[1]), set(case["expected_child_rules"]))

    def test_about_script_is_recognized_without_child_or_atomic_marker(self):
        bodies = (
            'about:<script language="JScript">window.close();</script>',
            '"AbOuT:<hta:application><SCRIPT>window.close();</SCRIPT>"',
            'about:%3Cscript%20language="VBScript"%3Ewindow.close()%3C/script%3E',
        )
        for body in bodies:
            with self.subTest(body=body):
                row = detect([process("{ABOUT}", MSHTA, "mshta.exe " + body)])[0]
                self.assertIn("M3", rule_ids(row))
                self.assertEqual(row["features"]["html_host_kind"], "mshta")
                alert = next(a for a in row["alerts"] if a["rule_id"] == "M3")
                self.assertTrue(alert["evidence"]["html_script_tag"])

    def test_about_blank_static_html_comments_and_marker_decoys_do_not_alert(self):
        bodies = (
            'about:blank',
            '"about:<html><title>Admin help</title></html>"',
            '"about:<scripture>documentation</scripture>"',
            '"about:<!-- <script>example only</script> -->"',
            '"about:<!-- <script>unclosed comment"',
            '"about:%253Cscript%253Eexample%253C/script%253E"',
            '"C:\\Program Files\\Vendor\\admin.hta" "about:<script>decoy</script>"',
        )
        for body in bodies:
            with self.subTest(body=body):
                self.assertEqual(rule_ids(detect([process("{CONTROL}", MSHTA, "mshta.exe " + body)])[0]), set())

    def test_about_rundll_requires_exact_mshtml_host_pair_and_script(self):
        commands = (
            r'rundll32.exe about:"\..\mshtml,RunHTMLApplication "%3Cscript%3Ewindow.close();%3C/script%3E',
            r'rundll32.exe ABOUT:"\..\MSHTML.DLL,RunHTMLApplication "%3Cscript%3Ewindow.close();%3C/script%3E',
        )
        for command in commands:
            with self.subTest(command=command):
                row = detect([process("{ABOUT-RUNDLL}", RUNDLL, command)])[0]
                self.assertEqual(rule_ids(row), {"M3"})
                self.assertEqual(row["features"]["html_host_kind"], "rundll32_mshtml")
        controls = (
            r'rundll32.exe about:blank',
            r'rundll32.exe about:"\..\mshtml,RunHTMLApplication "<html>help</html>',
            r'rundll32.exe about:"\..\other.dll,RunHTMLApplication "<script>example</script>',
            r'rundll32.exe about:"\..\mshtml,OtherExport "<script>example</script>',
            r'rundll32.exe C:\Windows\System32\example.dll,Open about:<script>decoy</script>',
        )
        for command in controls:
            with self.subTest(control=command):
                self.assertNotIn("M3", rule_ids(detect([process("{CONTROL-RUNDLL}", RUNDLL, command)])[0]))

    def test_alternate_file_extension_and_unc_are_not_content_claims(self):
        targets = (
            r'C:\Users\Student\Downloads\document.png',
            r'\\server\approved-share\program.exe',
            r'C:\ProgramData\Deployment\application.bin',
            r'%TEMP%\template.dat',
        )
        for target in targets:
            with self.subTest(target=target):
                row = detect([process("{ALTERNATE}", MSHTA, f'mshta.exe "{target}"')])[0]
                self.assertEqual(rule_ids(row), {"M4"})
                self.assertEqual(row["features"]["mshta_source_target"], target)
                self.assertFalse(row["alerts"][0]["evidence"]["content_format_verified"])

    def test_relative_hta_unc_hta_and_protected_file_controls(self):
        row = detect([process("{RELATIVE}", MSHTA, 'mshta.exe "sub folder\\admin.hta"')])[0]
        self.assertEqual(rule_ids(row), {"M4"})
        self.assertEqual(row["features"]["mshta_source_path_class"], "relative")
        unc = detect([process("{UNC}", MSHTA, r'mshta.exe "\\server\share\admin.hta"')])[0]
        self.assertEqual((rule_ids(unc), [a["rule_id"] for a in unc["low_signals"]]), (set(), ["M1"]))
        controls = (
            r'mshta.exe "C:\Program Files\Vendor\admin.hta"',
            r'mshta.exe "C:\Windows\System32\vendor.bin"',
            r'mshta.exe --help',
            r'mshta.exe "unclosed',
            r'mshta.exe "C:\Program Files\Vendor\admin.hta" "\\server\share\decoy.exe"',
        )
        for command in controls:
            with self.subTest(control=command):
                self.assertNotIn("M4", rule_ids(detect([process("{FILE-CONTROL}", MSHTA, command)])[0]))

    def test_embedding_first_argument_is_a_review_signal_not_remote_proof(self):
        for flag in ('-Embedding', '/Embedding', '"-eMbEdDiNg"'):
            with self.subTest(flag=flag):
                row = detect([process("{COM}", MSHTA, "mshta.exe " + flag,
                                      parent=r'C:\Windows\System32\svchost.exe')])[0]
                self.assertEqual(rule_ids(row), {"M5"})
                self.assertFalse(row["alerts"][0]["evidence"]["remote_lateral_movement_verified"])
        for command in (
            'mshta.exe -EmbeddingFake',
            r'mshta.exe "C:\Program Files\Vendor\Embedding.hta"',
            r'mshta.exe "C:\Program Files\Vendor\admin.hta" -Embedding',
        ):
            self.assertNotIn("M5", rule_ids(detect([process("{NOT-COM}", MSHTA, command)])[0]))

    def test_additions_do_not_match_other_binaries_or_need_atomic_labels(self):
        controls = (
            process("{BROWSER}", r'C:\Program Files\Vendor\browser.exe', 'browser.exe "about:<script>example</script>"'),
            process("{OTHER-COM}", r'C:\Windows\System32\other.exe', 'other.exe -Embedding'),
        )
        self.assertTrue(all(not row["alerts"] for row in detect(controls)))
        renamed = process("{RENAMED}", r'C:\Lab\renamed.exe', 'renamed.exe "about:<script>window.close();</script>"', original="MSHTA.EXE")
        renamed.update(label="benign", run_id="unrelated", scenario_id="not-an-atomic-test")
        self.assertEqual(rule_ids(detect([renamed])[0]), {"M3", "M6"})

    def test_all_seventeen_rundll32_outputs_equal_pre_change_snapshot(self):
        frozen = json.loads((FIXTURES / "rundll32-before-mshta-rules.json").read_text(encoding="utf-8"))
        self.assertEqual(len(frozen["cases"]), 17)
        for case in frozen["cases"]:
            with self.subTest(test=case["test_number"], subcase=case["subcase"]):
                self.assertEqual(detect([case["event"]])[0], case["expected_before_result"])


if __name__ == "__main__":
    unittest.main()
