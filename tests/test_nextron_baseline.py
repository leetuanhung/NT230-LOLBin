from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from nextron_baseline import MENTION, archives, flatten, is_target


class NextronBaselineTests(unittest.TestCase):
    def test_keeps_lolbins_and_their_children_only(self):
        system = "C:\\Windows\\System32\\"
        for event, wanted in (({"EventID": 1, "Image": system + "RunDll32.exe"}, True),
                              ({"EventID": 1, "Image": "C:\\Temp\\a.exe", "OriginalFileName": "MSHTA.EXE"}, True),
                              ({"EventID": 1, "Image": system + "cmd.exe", "ParentImage": system + "mshta.exe"}, True),
                              ({"EventID": 7, "Image": system + "rundll32.exe", "ImageLoaded": "x.dll"}, True),
                              ({"EventID": 7, "Image": system + "svchost.exe", "OriginalFileName": "RUNDLL32.EXE"}, False),
                              ({"EventID": 1, "Image": system + "notepad.exe", "CommandLine": "rundll32.exe"}, False)):
            with self.subTest(event=event):
                self.assertEqual(is_target(event), wanted)

    def test_reads_flat_fields_and_finds_utf16_names_in_any_case(self):
        event = flatten("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>22</EventID>"
                        "<Computer>lab</Computer></System><EventData><Data Name='QueryName'>a.test</Data><Data Name='Image'/></EventData></Event>")
        self.assertEqual(event, {"EventID": 22, "Computer": "lab", "QueryName": "a.test", "Image": ""})
        self.assertTrue(MENTION.search("\\RunDLL32.exe".encode("utf-16-le")))
        self.assertFalse(MENTION.search(b"rundll32"))

    def test_seven_pinned_archives(self):
        self.assertEqual(len({a["upstream_archive_sha256"] for a in archives()}), 7)


if __name__ == "__main__":
    unittest.main()
